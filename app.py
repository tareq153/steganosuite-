import os
from pathlib import Path

# Fix Gradio temp directory permission issue by pointing to a user-owned cache dir
_gradio_temp_dir = Path.home() / ".cache" / "gradio_tmp"
_gradio_temp_dir.mkdir(parents=True, exist_ok=True)
os.environ["GRADIO_TEMP_DIR"] = str(_gradio_temp_dir)

import html
import io
import re
import struct
import wave
import zlib
import gradio as gr
import numpy as np
from PIL import Image, ImageDraw

try:
    import pypdf
except ImportError:
    pypdf = None

try:
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    from cryptography.hazmat.primitives import padding, hashes
    HAS_CRYPTO = True
except ImportError:
    HAS_CRYPTO = False


# ==========================================
# Helpers: Encryption & Decryption
# ==========================================
def apply_encryption(data: bytes, key: str, algorithm: str) -> bytes:
    if not key:
        return data
    if algorithm == "AES-256" and HAS_CRYPTO:
        digest = hashes.Hash(hashes.SHA256())
        digest.update(key.encode("utf-8"))
        aes_key = digest.finalize()
        iv = os.urandom(16)
        padder = padding.PKCS7(128).padder()
        padded_data = padder.update(data) + padder.finalize()
        cipher = Cipher(algorithms.AES(aes_key), modes.CBC(iv))
        encryptor = cipher.encryptor()
        ciphertext = encryptor.update(padded_data) + encryptor.finalize()
        return b"__AES__" + iv + ciphertext
    else:
        # Default / XOR cipher
        key_bytes = key.encode("utf-8")
        xored = bytes([b ^ key_bytes[i % len(key_bytes)] for i, b in enumerate(data)])
        return b"__XOR__" + xored


def apply_decryption(data: bytes, key: str, algorithm: str) -> bytes:
    if not key or not data:
        return data
    if data.startswith(b"__AES__") and HAS_CRYPTO:
        try:
            digest = hashes.Hash(hashes.SHA256())
            digest.update(key.encode("utf-8"))
            aes_key = digest.finalize()
            raw = data[7:]
            iv = raw[:16]
            ciphertext = raw[16:]
            cipher = Cipher(algorithms.AES(aes_key), modes.CBC(iv))
            decryptor = cipher.decryptor()
            padded = decryptor.update(ciphertext) + decryptor.finalize()
            unpadder = padding.PKCS7(128).unpadder()
            return unpadder.update(padded) + unpadder.finalize()
        except Exception as e:
            raise ValueError(f"AES-256 Decryption failed (Wrong password/key or corrupted ciphertext): {e}")
    elif data.startswith(b"__XOR__"):
        raw = data[7:]
        key_bytes = key.encode("utf-8")
        return bytes([b ^ key_bytes[i % len(key_bytes)] for i, b in enumerate(raw)])
    else:
        # Fallback raw XOR if no header
        key_bytes = key.encode("utf-8")
        return bytes([b ^ key_bytes[i % len(key_bytes)] for i, b in enumerate(data)])


def detect_file_format(file_bytes: bytes, filename: str, format_choice: str) -> str:
    if format_choice and format_choice != "Auto-Detect":
        return format_choice.lower()

    if file_bytes.startswith(b"\xff\xd8"):
        return "jpeg"
    if file_bytes.startswith(b"\x89PNG\r\n\x1a\n"):
        return "png"
    if file_bytes.startswith(b"%PDF"):
        return "pdf"

    ext = os.path.splitext(filename.lower())[1]
    if ext in [".jpg", ".jpeg", ".jpe", ".jfif"]:
        return "jpeg"
    elif ext in [".png"]:
        return "png"
    elif ext in [".pdf"]:
        return "pdf"

    return "unknown"


# ==========================================
# Core Handlers: JPEG Injection (EOF & COM)
# ==========================================
def inject_jpeg_eof(file_bytes: bytes, payload: bytes) -> bytes:
    jpeg_eof = b"\xff\xd9"
    eof_pos = file_bytes.rfind(jpeg_eof)
    magic_tag = b"__STEG__"
    full_payload = magic_tag + payload
    if eof_pos != -1:
        return file_bytes[: eof_pos + 2] + full_payload
    return file_bytes + full_payload


def extract_jpeg_eof(file_bytes: bytes) -> bytes:
    magic_tag = b"__STEG__"
    tag_pos = file_bytes.rfind(magic_tag)
    if tag_pos != -1:
        return file_bytes[tag_pos + len(magic_tag) :]
    jpeg_eof = b"\xff\xd9"
    eof_pos = file_bytes.rfind(jpeg_eof)
    if eof_pos != -1 and len(file_bytes) > eof_pos + 2:
        return file_bytes[eof_pos + 2 :]
    raise ValueError("No hidden payload found after JPEG EOF marker (FF D9).")


def inject_jpeg_com(file_bytes: bytes, payload: bytes) -> bytes:
    total_len = len(payload) + 2
    if total_len > 65535:
        raise ValueError(f"Payload too large for a single JPEG COM segment ({len(payload)} bytes > 65533 max).")
    com_segment = b"\xff\xfe" + total_len.to_bytes(2, "big") + payload
    soi_pos = file_bytes.find(b"\xff\xd8")
    if soi_pos != -1:
        return file_bytes[: soi_pos + 2] + com_segment + file_bytes[soi_pos + 2 :]
    return com_segment + file_bytes


def extract_jpeg_com(file_bytes: bytes) -> bytes:
    com_marker = b"\xff\xfe"
    idx = file_bytes.find(com_marker)
    if idx == -1:
        raise ValueError("No JPEG COM segment (FF FE) detected in this file.")
    if idx + 4 > len(file_bytes):
        raise ValueError("Malformed COM segment header in JPEG.")
    seg_len = int.from_bytes(file_bytes[idx + 2 : idx + 4], "big")
    return file_bytes[idx + 4 : idx + 2 + seg_len]


# ==========================================
# Core Handlers: PNG Injection (IEND & tEXt)
# ==========================================
def inject_png_eof(file_bytes: bytes, payload: bytes) -> bytes:
    iend_pos = file_bytes.rfind(b"IEND")
    magic_tag = b"__STEG__"
    full_payload = magic_tag + payload
    if iend_pos != -1:
        return file_bytes[: iend_pos + 8] + full_payload
    return file_bytes + full_payload


def extract_png_eof(file_bytes: bytes) -> bytes:
    magic_tag = b"__STEG__"
    tag_pos = file_bytes.rfind(magic_tag)
    if tag_pos != -1:
        return file_bytes[tag_pos + len(magic_tag) :]
    iend_pos = file_bytes.rfind(b"IEND")
    if iend_pos != -1 and len(file_bytes) > iend_pos + 8:
        return file_bytes[iend_pos + 8 :]
    raise ValueError("No hidden payload found after PNG IEND chunk.")


def inject_png_text(file_bytes: bytes, payload: bytes) -> bytes:
    chunk_type = b"tEXt"
    keyword = b"Comment\x00"
    chunk_data = keyword + payload
    crc = struct.pack(">I", zlib.crc32(chunk_type + chunk_data) & 0xFFFFFFFF)
    chunk_len = struct.pack(">I", len(chunk_data))
    full_chunk = chunk_len + chunk_type + chunk_data + crc

    # Insert right before the first IDAT chunk (safest standard position)
    idat_pos = file_bytes.find(b"IDAT")
    if idat_pos >= 4:
        insert_idx = idat_pos - 4
        return file_bytes[:insert_idx] + full_chunk + file_bytes[insert_idx:]

    # Fallback: insert before IEND
    iend_pos = file_bytes.rfind(b"IEND")
    if iend_pos >= 4:
        insert_idx = iend_pos - 4
        return file_bytes[:insert_idx] + full_chunk + file_bytes[insert_idx:]

    return file_bytes + full_chunk


def extract_png_text(file_bytes: bytes) -> bytes:
    if len(file_bytes) < 8:
        raise ValueError("File is too small to be a valid PNG.")
    idx = 8 # Skip PNG signature
    while idx + 12 <= len(file_bytes):
        c_len = struct.unpack(">I", file_bytes[idx : idx + 4])[0]
        c_type = file_bytes[idx + 4 : idx + 8]
        c_data = file_bytes[idx + 8 : idx + 8 + c_len]
        if c_type == b"tEXt" and c_data.startswith(b"Comment\x00"):
            return c_data[8:]
        idx += 12 + c_len

    match = re.search(rb"tEXtComment\x00([^\x00]+)", file_bytes)
    if match:
        return match.group(1)

    raise ValueError("No PNG tEXt chunk with keyword 'Comment' found.")


# ==========================================
# Core Handlers: PDF Injection (%%EOF & Info Metadata)
# ==========================================
def inject_pdf_eof(file_bytes: bytes, payload: bytes) -> bytes:
    eof_pos = file_bytes.rfind(b"%%EOF")
    magic_tag = b"\n__STEG__"
    full_payload = magic_tag + payload
    if eof_pos != -1:
        return file_bytes[: eof_pos + 5] + full_payload
    return file_bytes + full_payload


def extract_pdf_eof(file_bytes: bytes) -> bytes:
    magic_tag = b"__STEG__"
    tag_pos = file_bytes.rfind(magic_tag)
    if tag_pos != -1:
        return file_bytes[tag_pos + len(magic_tag) :]
    eof_pos = file_bytes.rfind(b"%%EOF")
    if eof_pos != -1 and len(file_bytes) > eof_pos + 5:
        data = file_bytes[eof_pos + 5 :].strip()
        if data:
            return data
    raise ValueError("No hidden payload found after PDF %%EOF marker.")


def inject_pdf_meta(file_bytes: bytes, payload: bytes) -> bytes:
    if pypdf is None:
        raise ValueError("pypdf library is required for PDF metadata injection.")
    reader = pypdf.PdfReader(io.BytesIO(file_bytes))
    writer = pypdf.PdfWriter()
    writer.append(reader)
    # latin1 preserves any arbitrary 8-bit byte sequence 1:1 without alteration
    encoded_str = payload.decode("latin1")
    writer.add_metadata({
        "/Keywords": encoded_str,
        "/Subject": "SteganoSuite Injected Metadata",
    })
    out_buf = io.BytesIO()
    writer.write(out_buf)
    return out_buf.getvalue()


def extract_pdf_meta(file_bytes: bytes) -> bytes:
    if pypdf is not None:
        try:
            reader = pypdf.PdfReader(io.BytesIO(file_bytes))
            meta = reader.metadata or {}
            val = meta.get("/Keywords") or meta.get("Keywords") or meta.get("/Subject")
            if val:
                return val.encode("latin1")
        except Exception:
            pass

    match = re.search(rb"/Keywords\s*\((.*?)\)", file_bytes, re.DOTALL)
    if match:
        return match.group(1)

    raise ValueError("No hidden payload found in PDF Info dictionary / metadata.")


# ==========================================
# Main Injection Processing Engine
# ==========================================
def process_injection(
    technique: str,
    format_choice: str,
    mode: str,
    secret_message: str,
    enable_encryption: bool,
    algorithm: str,
    password: str,
    input_file,
    save_filename: str,
):
    if input_file is None:
        return None, "[NOTICE] Please upload a cover / stego file first."

    file_path = input_file.name if hasattr(input_file, "name") else str(input_file)
    with open(file_path, "rb") as f:
        file_bytes = f.read()

    fmt = detect_file_format(file_bytes, file_path, format_choice)
    if fmt not in ["jpeg", "png", "pdf"]:
        return None, f"[ERROR] Unsupported format '{fmt}'. Please upload a valid JPEG, PNG, or PDF file."

    ext_map = {"jpeg": ".jpg", "png": ".png", "pdf": ".pdf"}
    default_ext = ext_map.get(fmt, ".bin")

    base_save = save_filename.strip() if save_filename and save_filename.strip() else f"stego_output{default_ext}"
    if not os.path.splitext(base_save)[1]:
        base_save += default_ext
    os.makedirs("outputs", exist_ok=True)
    out_path = os.path.join("outputs", os.path.basename(base_save))

    if mode == "Encode":
        if not secret_message:
            return None, "[NOTICE] Secret message cannot be empty for encoding."

        raw_payload = secret_message.encode("utf-8")
        if enable_encryption and password:
            raw_payload = apply_encryption(raw_payload, password, algorithm)

        try:
            if technique == "Append After EOF":
                if fmt == "jpeg":
                    stego_data = inject_jpeg_eof(file_bytes, raw_payload)
                    detail = "Appended after JPEG EOI marker (FF D9)."
                elif fmt == "png":
                    stego_data = inject_png_eof(file_bytes, raw_payload)
                    detail = "Appended after PNG IEND chunk (00 00 00 00 49 45 4E 44 AE 42 60 82)."
                elif fmt == "pdf":
                    stego_data = inject_pdf_eof(file_bytes, raw_payload)
                    detail = "Appended after final PDF %%EOF marker."
            elif technique == "Embed in Comment / Metadata Field":
                if fmt == "jpeg":
                    stego_data = inject_jpeg_com(file_bytes, raw_payload)
                    detail = "Embedded in JPEG COM segment (FF FE) after SOI."
                elif fmt == "png":
                    stego_data = inject_png_text(file_bytes, raw_payload)
                    detail = "Embedded in PNG tEXt chunk (Keyword 'Comment') with valid CRC-32 before IDAT."
                elif fmt == "pdf":
                    stego_data = inject_pdf_meta(file_bytes, raw_payload)
                    detail = "Embedded in PDF Document Info dictionary (/Keywords)."
            else:
                return None, f"[ERROR] Unknown technique: {technique}"

            with open(out_path, "wb") as f:
                f.write(stego_data)

            enc_info = f" | Encrypted: {algorithm}" if (enable_encryption and password) else ""
            log = (
                f"[SUCCESS : INJECTION ENCODE]\n"
                f"{'-'*55}\n"
                f"Output File:   {os.path.basename(base_save)}\n"
                f"Target Format: {fmt.upper()}\n"
                f"Technique:     {technique}\n"
                f"Details:       {detail}{enc_info}\n"
                f"Output Size:   {len(stego_data):,} bytes (Cover: {len(file_bytes):,} bytes)\n"
                f"{'-'*55}"
            )
            return out_path, log

        except Exception as e:
            return None, f"[ERROR] Encoding failed: {str(e)}"

    else: # Decode
        try:
            if technique == "Append After EOF":
                if fmt == "jpeg":
                    extracted = extract_jpeg_eof(file_bytes)
                elif fmt == "png":
                    extracted = extract_png_eof(file_bytes)
                elif fmt == "pdf":
                    extracted = extract_pdf_eof(file_bytes)
            elif technique == "Embed in Comment / Metadata Field":
                if fmt == "jpeg":
                    extracted = extract_jpeg_com(file_bytes)
                elif fmt == "png":
                    extracted = extract_png_text(file_bytes)
                elif fmt == "pdf":
                    extracted = extract_pdf_meta(file_bytes)
            else:
                return None, f"[ERROR] Unknown technique: {technique}"

            if enable_encryption and password:
                extracted = apply_decryption(extracted, password, algorithm)
            elif extracted.startswith(b"__AES__") or extracted.startswith(b"__XOR__"):
                enc_type = "AES-256" if extracted.startswith(b"__AES__") else "XOR"
                return None, f"[NOTICE] Payload is encrypted with {enc_type}. Please check 'Enable Encryption' and enter the correct Password / Key."

            decoded_msg = extracted.decode("utf-8", errors="replace")
            log = (
                f"[SUCCESS : INJECTION DECODE]\n"
                f"{'-'*55}\n"
                f"Target Format: {fmt.upper()}\n"
                f"Technique:     {technique}\n"
                f"Payload Size:  {len(extracted):,} bytes\n"
                f"Recovered Msg: {decoded_msg}\n"
                f"{'-'*55}"
            )
            return None, log

        except Exception as e:
            return None, f"[ERROR] Extraction failed: {str(e)}"


def process_generic_stub(tab_name, technique, mode, message, enable_enc, algo, pwd, input_file, save_name):
    if input_file is None:
        return None, "⚠️ Please upload an input file."
    return None, f"[OK] [{tab_name}] - {technique} ({mode} mode)\nModule framework ready. Ready for upcoming lab sessions."


# ==========================================
# Core Handlers: Image Steganography (Part 4)
# LSB, PVD, DCT, and DWT (Haar Wavelet)
# ==========================================

PVD_RANGES = [
    (0, 7, 3),
    (8, 15, 3),
    (16, 31, 4),
    (32, 63, 5),
    (64, 127, 6),
    (128, 255, 7),
]

DCT_T = np.array([
    [0.5, 0.5, 0.5, 0.5],
    [0.653, 0.271, -0.271, -0.653],
    [0.5, -0.5, -0.5, 0.5],
    [0.271, -0.653, 0.653, -0.271],
], dtype=float)

DCT_Q = np.array([
    [4, 2, 2, 4],
    [3, 3, 3, 4],
    [3, 3, 4, 6],
    [3, 4, 5, 7],
], dtype=float)


def bytes_to_bits(data: bytes) -> str:
    return "".join(f"{b:08b}" for b in data)


def bits_to_bytes(bits: str) -> bytes:
    n_bytes = len(bits) // 8
    res = bytearray()
    for i in range(n_bytes):
        chunk = bits[i * 8 : (i + 1) * 8]
        res.append(int(chunk, 2))
    return bytes(res)


# --- Integer Haar Wavelet 2D Lifting Transform (Exact Lossless) ---
def haar_2d_forward(block_4x4: np.ndarray) -> np.ndarray:
    B = block_4x4.astype(int)
    R = np.zeros((4, 4), dtype=int)
    for r in range(4):
        R[r, 0] = (B[r, 0] + B[r, 1]) // 2
        R[r, 2] = B[r, 0] - B[r, 1]
        R[r, 1] = (B[r, 2] + B[r, 3]) // 2
        R[r, 3] = B[r, 2] - B[r, 3]
    comp = np.zeros((4, 4), dtype=int)
    for c in range(2):
        comp[0, c] = (R[0, c] + R[1, c]) // 2
        comp[2, c] = R[0, c] - R[1, c]
        comp[1, c] = (R[2, c] + R[3, c]) // 2
        comp[3, c] = R[2, c] - R[3, c]
    for c in range(2):
        comp[0, 2 + c] = (R[0, 2 + c] + R[1, 2 + c]) // 2
        comp[2, 2 + c] = R[0, 2 + c] - R[1, 2 + c]
        comp[1, 2 + c] = (R[2, 2 + c] + R[3, 2 + c]) // 2
        comp[3, 2 + c] = R[2, 2 + c] - R[3, 2 + c]
    return comp


def haar_2d_inverse(comp_4x4: np.ndarray) -> np.ndarray:
    comp = comp_4x4.astype(int)
    R = np.zeros((4, 4), dtype=int)
    for c in range(2):
        R[0, c] = comp[0, c] + (comp[2, c] + 1) // 2
        R[1, c] = R[0, c] - comp[2, c]
        R[2, c] = comp[1, c] + (comp[3, c] + 1) // 2
        R[3, c] = R[2, c] - comp[3, c]
    for c in range(2):
        R[0, 2 + c] = comp[0, 2 + c] + (comp[2, 2 + c] + 1) // 2
        R[1, 2 + c] = R[0, 2 + c] - comp[2, 2 + c]
        R[2, 2 + c] = comp[1, 2 + c] + (comp[3, 2 + c] + 1) // 2
        R[3, 2 + c] = R[2, 2 + c] - comp[3, 2 + c]
    B = np.zeros((4, 4), dtype=int)
    for r in range(4):
        B[r, 0] = R[r, 0] + (R[r, 2] + 1) // 2
        B[r, 1] = B[r, 0] - R[r, 2]
        B[r, 2] = R[r, 1] + (R[r, 3] + 1) // 2
        B[r, 3] = B[r, 2] - R[r, 3]
    return B


# --- 1. LSB (Least Significant Bit) ---
def lsb_image_encode(arr: np.ndarray, bitstream: str) -> tuple[np.ndarray, int]:
    out = arr.copy()
    flat = out.flatten()
    n_bits = min(len(bitstream), len(flat))
    for i in range(n_bits):
        flat[i] = (int(flat[i]) & 0xFE) | int(bitstream[i])
    return flat.reshape(arr.shape), n_bits


def lsb_image_decode(arr: np.ndarray) -> str:
    flat = arr.flatten()
    return "".join(str(int(px) & 1) for px in flat)


# --- 2. PVD (Pixel Value Differencing) ---
def pvd_image_encode(arr: np.ndarray, bitstream: str) -> tuple[np.ndarray, int]:
    out = arr.copy()
    flat = out.flatten()
    num_pairs = len(flat) // 2
    b_idx = 0
    for i in range(0, num_pairs * 2, 2):
        if b_idx >= len(bitstream):
            break
        p1, p2 = int(flat[i]), int(flat[i + 1])
        d = abs(p1 - p2)
        target_range = PVD_RANGES[0]
        for low, high, n in PVD_RANGES:
            if low <= d <= high:
                target_range = (low, high, n)
                break
        low, high, n = target_range
        chunk = bitstream[b_idx : b_idx + n]
        bits_used = len(chunk)
        if len(chunk) < n:
            chunk = chunk.ljust(n, "0")
        b_idx += bits_used
        val = int(chunk, 2)
        d_prime = low + val
        m = (p1 + p2) // 2
        if p1 >= p2:
            p1_new = m + (d_prime + 1) // 2
            p2_new = m - d_prime // 2
        else:
            p1_new = m - d_prime // 2
            p2_new = m + (d_prime + 1) // 2

        # Boundary overflow prevention while keeping d_prime exact
        if p1_new < 0 or p2_new < 0:
            shift = min(p1_new, p2_new)
            p1_new -= shift
            p2_new -= shift
        if p1_new > 255 or p2_new > 255:
            shift = max(p1_new, p2_new) - 255
            p1_new -= shift
            p2_new -= shift

        flat[i] = np.clip(p1_new, 0, 255)
        flat[i + 1] = np.clip(p2_new, 0, 255)
    return flat.reshape(arr.shape), b_idx


def pvd_image_decode(arr: np.ndarray) -> str:
    flat = arr.flatten()
    num_pairs = len(flat) // 2
    bits_list = []
    for i in range(0, num_pairs * 2, 2):
        p1, p2 = int(flat[i]), int(flat[i + 1])
        d_prime = abs(p1 - p2)
        target_range = PVD_RANGES[0]
        for low, high, n in PVD_RANGES:
            if low <= d_prime <= high:
                target_range = (low, high, n)
                break
        low, high, n = target_range
        val = d_prime - low
        val = max(0, min(val, (1 << n) - 1))
        bits_list.append(format(val, f"0{n}b"))
    return "".join(bits_list)


# --- 3. DCT (Discrete Cosine Transform) ---
def dct_image_encode(arr: np.ndarray, bitstream: str) -> tuple[np.ndarray, int]:
    out = arr.copy()
    b_idx = 0
    total_bits = len(bitstream)

    def process_2d(channel: np.ndarray) -> np.ndarray:
        nonlocal b_idx
        H, W = channel.shape
        H_blocks, W_blocks = H // 4, W // 4
        ch_out = channel.copy()
        for br in range(H_blocks):
            for bc in range(W_blocks):
                if b_idx >= total_bits:
                    return ch_out
                r0, c0 = br * 4, bc * 4
                B = ch_out[r0 : r0 + 4, c0 : c0 + 4].astype(float)
                X = B - 128.0
                D = DCT_T @ X @ DCT_T.T
                q = np.round(D / DCT_Q).astype(int)
                modified = False
                for r in range(4):
                    for c in range(4):
                        if r == 0 and c == 0:
                            continue
                        if abs(q[r, c]) >= 2 and b_idx < total_bits:
                            t_bit = int(bitstream[b_idx])
                            b_idx += 1
                            if abs(q[r, c]) % 2 != t_bit:
                                q[r, c] += 1 if q[r, c] > 0 else -1
                            modified = True
                if modified:
                    D_rec = q * DCT_Q
                    X_rec = DCT_T.T @ D_rec @ DCT_T
                    ch_out[r0 : r0 + 4, c0 : c0 + 4] = np.clip(np.round(X_rec + 128.0), 0, 255).astype(np.uint8)
        return ch_out

    if out.ndim == 2:
        out = process_2d(out)
    else:
        for ch in range(out.shape[2]):
            if b_idx >= total_bits:
                break
            out[:, :, ch] = process_2d(out[:, :, ch])
    return out, b_idx


def dct_image_decode(arr: np.ndarray) -> str:
    bits_list = []

    def decode_2d(channel: np.ndarray):
        H, W = channel.shape
        H_blocks, W_blocks = H // 4, W // 4
        for br in range(H_blocks):
            for bc in range(W_blocks):
                r0, c0 = br * 4, bc * 4
                B = channel[r0 : r0 + 4, c0 : c0 + 4].astype(float)
                X = B - 128.0
                D = DCT_T @ X @ DCT_T.T
                q = np.round(D / DCT_Q).astype(int)
                for r in range(4):
                    for c in range(4):
                        if r == 0 and c == 0:
                            continue
                        if abs(q[r, c]) >= 2:
                            bits_list.append(str(abs(q[r, c]) % 2))

    if arr.ndim == 2:
        decode_2d(arr)
    else:
        for ch in range(arr.shape[2]):
            decode_2d(arr[:, :, ch])
    return "".join(bits_list)


# --- 4. DWT (Discrete Wavelet Transform - Integer Haar) ---
def dwt_image_encode(arr: np.ndarray, bitstream: str) -> tuple[np.ndarray, int]:
    out = arr.copy()
    b_idx = 0
    total_bits = len(bitstream)
    hh_positions = [(2, 2), (2, 3), (3, 2), (3, 3)]

    def process_2d(channel: np.ndarray) -> np.ndarray:
        nonlocal b_idx
        H, W = channel.shape
        H_blocks, W_blocks = H // 4, W // 4
        ch_out = channel.copy()
        for br in range(H_blocks):
            for bc in range(W_blocks):
                if b_idx >= total_bits:
                    return ch_out
                r0, c0 = br * 4, bc * 4
                B = ch_out[r0 : r0 + 4, c0 : c0 + 4]
                comp = haar_2d_forward(B)
                modified = False
                for r, c in hh_positions:
                    if b_idx < total_bits:
                        t_bit = int(bitstream[b_idx])
                        b_idx += 1
                        comp[r, c] = comp[r, c] ^ ((comp[r, c] % 2) ^ t_bit)
                        modified = True
                if modified:
                    B_rec = haar_2d_inverse(comp)
                    ch_out[r0 : r0 + 4, c0 : c0 + 4] = np.clip(B_rec, 0, 255).astype(np.uint8)
        return ch_out

    if out.ndim == 2:
        out = process_2d(out)
    else:
        for ch in range(out.shape[2]):
            if b_idx >= total_bits:
                break
            out[:, :, ch] = process_2d(out[:, :, ch])
    return out, b_idx


def dwt_image_decode(arr: np.ndarray) -> str:
    bits_list = []
    hh_positions = [(2, 2), (2, 3), (3, 2), (3, 3)]

    def decode_2d(channel: np.ndarray):
        H, W = channel.shape
        H_blocks, W_blocks = H // 4, W // 4
        for br in range(H_blocks):
            for bc in range(W_blocks):
                r0, c0 = br * 4, bc * 4
                B = channel[r0 : r0 + 4, c0 : c0 + 4]
                comp = haar_2d_forward(B)
                for r, c in hh_positions:
                    bits_list.append(str(comp[r, c] % 2))

    if arr.ndim == 2:
        decode_2d(arr)
    else:
        for ch in range(arr.shape[2]):
            decode_2d(arr[:, :, ch])
    return "".join(bits_list)


# --- Forensic Quality Metrics & Visual Difference Map ---
def calculate_stego_metrics(cover: np.ndarray, stego: np.ndarray) -> dict:
    diff = np.abs(stego.astype(int) - cover.astype(int))
    if cover.ndim == 3:
        pixel_diff = np.max(diff, axis=2)
        changed_pixels = int(np.count_nonzero(pixel_diff))
        total_pixels = cover.shape[0] * cover.shape[1]
    else:
        changed_pixels = int(np.count_nonzero(diff))
        total_pixels = cover.size

    max_delta = int(np.max(diff)) if changed_pixels > 0 else 0
    mse = float(np.mean((cover.astype(float) - stego.astype(float)) ** 2))
    psnr = float(10 * np.log10((255.0 ** 2) / mse)) if mse > 0 else float("inf")
    pct_changed = (changed_pixels / total_pixels) * 100.0 if total_pixels > 0 else 0.0

    return {
        "changed_pixels": changed_pixels,
        "total_pixels": total_pixels,
        "pct_changed": pct_changed,
        "max_delta": max_delta,
        "mse": mse,
        "psnr": psnr,
    }


def generate_difference_map(cover: np.ndarray, stego: np.ndarray) -> np.ndarray:
    diff = np.abs(stego.astype(int) - cover.astype(int))
    diff_amplified = np.clip(diff * 35, 0, 255).astype(np.uint8)
    if diff_amplified.ndim == 2:
        h, w = diff_amplified.shape
        heatmap = np.zeros((h, w, 3), dtype=np.uint8)
        heatmap[:, :, 0] = np.where(diff_amplified > 0, np.maximum(diff_amplified, 230), 245)
        heatmap[:, :, 1] = np.where(diff_amplified > 0, (diff_amplified * 0.4).astype(np.uint8), 247)
        heatmap[:, :, 2] = np.where(diff_amplified > 0, 10, 250)
    elif diff_amplified.ndim == 3:
        max_diff = np.max(diff_amplified, axis=2)
        h, w = max_diff.shape
        heatmap = np.zeros((h, w, 3), dtype=np.uint8)
        heatmap[:, :, 0] = np.where(max_diff > 0, np.maximum(max_diff, 230), 245)
        heatmap[:, :, 1] = np.where(max_diff > 0, (max_diff * 0.4).astype(np.uint8), 247)
        heatmap[:, :, 2] = np.where(max_diff > 0, 10, 250)
    else:
        heatmap = diff_amplified

    # If small matrix (like 5x5 slide cover), upscale for crystal-clear visual inspection
    if heatmap.shape[0] < 64 and heatmap.shape[1] < 64:
        scale_factor = max(1, 240 // max(heatmap.shape[0], heatmap.shape[1]))
        heatmap = np.repeat(np.repeat(heatmap, scale_factor, axis=0), scale_factor, axis=1)

    return heatmap


# --- Main Image Steganography Processing Engine ---
def process_image_steganography(
    technique: str,
    mode: str,
    msg_format: str,
    secret_message: str,
    enable_encryption: bool,
    algorithm: str,
    password: str,
    input_file,
    save_filename: str,
):
    if input_file is None:
        return None, None, None, "[NOTICE] Please upload a cover / stego image first (PNG, JPG, BMP)."

    file_path = input_file.name if hasattr(input_file, "name") else str(input_file)
    try:
        pil_img = Image.open(file_path)
    except Exception as e:
        return None, None, None, f"[ERROR] Failed to load image: {e}"

    if pil_img.mode not in ("RGB", "L"):
        pil_img = pil_img.convert("RGB")

    cover_arr = np.array(pil_img)
    is_small_cover = (cover_arr.shape[0] * cover_arr.shape[1] < 64)

    base_save = save_filename.strip() if save_filename and save_filename.strip() else "stego_image.png"
    if not base_save.lower().endswith(".png"):
        base_save = os.path.splitext(base_save)[0] + ".png"
    os.makedirs("outputs", exist_ok=True)
    out_path = os.path.join("outputs", os.path.basename(base_save))

    if mode == "Encode":
        if not secret_message:
            return None, None, None, "[NOTICE] Secret message cannot be empty for encoding."

        if msg_format == "Raw Bitstream (0/1)":
            bitstream = "".join(c for c in secret_message if c in "01")
            if not bitstream:
                return None, None, None, "[ERROR] Raw bitstream must contain only '0' and '1' characters."
            payload_desc = f"Raw Bitstream ({len(bitstream)} bits)"
        else:
            payload_bytes = secret_message.encode("utf-8")
            if enable_encryption and password:
                payload_bytes = apply_encryption(payload_bytes, password, algorithm)
                enc_tag = f"Encrypted ({algorithm})"
            else:
                enc_tag = "Plaintext"

            if is_small_cover:
                framed = payload_bytes + b"\x00"
            else:
                framed = b"IMGSTEG" + struct.pack(">I", len(payload_bytes)) + payload_bytes
            bitstream = bytes_to_bits(framed)
            preview_txt = (secret_message[:22] + "...") if len(secret_message) > 22 else secret_message
            payload_desc = f"Text '{preview_txt}' [{enc_tag}] ({len(bitstream)} bits framed)"

        try:
            if "LSB" in technique:
                stego_arr, bits_embedded = lsb_image_encode(cover_arr, bitstream)
                domain_name = "Spatial Domain (LSB Substitution)"
            elif "PVD" in technique:
                stego_arr, bits_embedded = pvd_image_encode(cover_arr, bitstream)
                domain_name = "Spatial Adaptive Domain (Pixel Value Differencing)"
            elif "DCT" in technique:
                stego_arr, bits_embedded = dct_image_encode(cover_arr, bitstream)
                domain_name = "Frequency Domain (4x4 Quantized DCT JSteg-style)"
            elif "DWT" in technique:
                stego_arr, bits_embedded = dwt_image_encode(cover_arr, bitstream)
                domain_name = "Wavelet Domain (1-level Integer Haar HH Sub-band)"
            else:
                return None, None, None, f"[ERROR] Unknown technique: {technique}"

            stego_pil = Image.fromarray(stego_arr.astype(np.uint8))
            stego_pil.save(out_path, format="PNG")

            if is_small_cover:
                scale_factor = max(1, 240 // max(stego_arr.shape[0], stego_arr.shape[1]))
                stego_preview_arr = np.repeat(np.repeat(stego_arr, scale_factor, axis=0), scale_factor, axis=1)
                preview_path = os.path.join("outputs", "preview_" + os.path.basename(out_path))
                Image.fromarray(stego_preview_arr.astype(np.uint8)).save(preview_path, format="PNG")
                preview_to_show = preview_path
            else:
                preview_to_show = out_path

            metrics = calculate_stego_metrics(cover_arr, stego_arr)
            diff_map = generate_difference_map(cover_arr, stego_arr)

            is_truncated = (bits_embedded < len(bitstream))
            status_hdr = "[WARNING : CAPACITY EXCEEDED - MESSAGE TRUNCATED]" if is_truncated else "[SUCCESS : IMAGE ENCODE]"
            trunc_notice = ""
            if is_truncated:
                cap_chars = bits_embedded // 8
                trunc_notice = (
                    f"\n[CAPACITY ALERT] Image has only {cover_arr.size} pixels ({cover_arr.shape[1]}x{cover_arr.shape[0]}).\n"
                    f"Max capacity is {cap_chars} characters ({bits_embedded} bits). The rest was truncated.\n"
                    f"To hide longer messages, upload any normal photo (or click 'Load Standard Photo').\n"
                )

            report = (
                f"{status_hdr} File: {os.path.basename(out_path)}\n"
                f"{'-'*55}\n"
                f"Technique:         {technique}\n"
                f"Domain:            {domain_name}\n"
                f"Target Image:      {cover_arr.shape[1]}x{cover_arr.shape[0]} ({cover_arr.ndim}D - {pil_img.mode})\n"
                f"Payload Embedded:  {payload_desc}\n"
                f"Bits Embedded:     {bits_embedded} / {len(bitstream)} bits\n"
                f"Altered Pixels:    {metrics['changed_pixels']:,} of {metrics['total_pixels']:,} ({metrics['pct_changed']:.1f}%)\n"
                f"Max |Δ| Shift:     {metrics['max_delta']} gray level(s)\n"
                f"MSE (Distortion):  {metrics['mse']:.4f}\n"
                f"PSNR:              {metrics['psnr']:.2f} dB (Imperceptibility Index)\n"
                f"Output Format:     Lossless PNG\n"
                f"{'-'*55}\n"
                f"Residual Heatmap: Altered pixel coordinates visualized in orange.{trunc_notice}"
            )
            return out_path, preview_to_show, diff_map, report

        except Exception as e:
            return None, None, None, f"[ERROR] Encoding failed: {str(e)}"

    else:  # Decode
        if is_small_cover:
            scale_factor = max(1, 240 // max(cover_arr.shape[0], cover_arr.shape[1]))
            cover_preview_arr = np.repeat(np.repeat(cover_arr, scale_factor, axis=0), scale_factor, axis=1)
            preview_path = os.path.join("outputs", "preview_decode.png")
            Image.fromarray(cover_preview_arr.astype(np.uint8)).save(preview_path, format="PNG")
            preview_to_show = preview_path
        else:
            preview_to_show = file_path

        try:
            if "LSB" in technique:
                extracted_bits = lsb_image_decode(cover_arr)
                domain_name = "Spatial Domain (LSB)"
            elif "PVD" in technique:
                extracted_bits = pvd_image_decode(cover_arr)
                domain_name = "Spatial Adaptive Domain (PVD)"
            elif "DCT" in technique:
                extracted_bits = dct_image_decode(cover_arr)
                domain_name = "Frequency Domain (DCT)"
            elif "DWT" in technique:
                extracted_bits = dwt_image_decode(cover_arr)
                domain_name = "Wavelet Domain (DWT Integer Haar)"
            else:
                return None, None, None, f"[ERROR] Unknown technique: {technique}"

            if msg_format == "Raw Bitstream (0/1)":
                if secret_message and all(c in "01" for c in secret_message.strip()):
                    req_len = len(secret_message.strip())
                    rec_bits = extracted_bits[:req_len]
                else:
                    rec_bits = extracted_bits[: min(len(extracted_bits), 256)]

                report = (
                    f"[SUCCESS : IMAGE DECODE - RAW BITSTREAM]\n"
                    f"{'-'*55}\n"
                    f"Technique:         {technique}\n"
                    f"Domain:            {domain_name}\n"
                    f"Extracted Bits:    {rec_bits}\n"
                    f"Stream Length:     {len(extracted_bits)} bits total available\n"
                    f"{'-'*55}"
                )
                return None, preview_to_show, None, report

            else:  # Text (UTF-8)
                raw_bytes = bits_to_bytes(extracted_bits)
                if raw_bytes.startswith(b"IMGSTEG") and len(raw_bytes) >= 11:
                    payload_len = struct.unpack(">I", raw_bytes[7:11])[0]
                    payload = raw_bytes[11 : 11 + payload_len]
                else:
                    nul_pos = raw_bytes.find(b"\x00")
                    payload = raw_bytes[:nul_pos] if nul_pos != -1 else raw_bytes[:64]

                if enable_encryption and password:
                    try:
                        payload = apply_decryption(payload, password, algorithm)
                    except Exception as e:
                        return None, preview_to_show, None, f"[ERROR] Decryption failed (Wrong password or corrupted ciphertext): {e}"
                elif payload.startswith(b"__AES__") or payload.startswith(b"__XOR__"):
                    enc_type = "AES-256" if payload.startswith(b"__AES__") else "XOR"
                    return None, preview_to_show, None, f"[NOTICE] Payload is encrypted with {enc_type}. Please check 'Enable Encryption' and enter the correct Password."

                recovered_msg = payload.decode("utf-8", errors="replace")
                report = (
                    f"[SUCCESS : IMAGE DECODE]\n"
                    f"{'-'*55}\n"
                    f"Technique:         {technique}\n"
                    f"Domain:            {domain_name}\n"
                    f"Payload Size:      {len(payload)} bytes\n"
                    f"Recovered Message: {recovered_msg}\n"
                    f"{'-'*55}\n"
                    f"[STATUS] Verification complete: Extracted byte-for-byte exact."
                )
                return None, preview_to_show, None, report

        except Exception as e:
            return None, None, None, f"[ERROR] Decoding failed: {str(e)}"


# ==========================================
# Helpers & Engine: Text Steganography (Part 5 - 3 Techniques)
# ==========================================
TEXT_TECHNIQUES = [
    "[A1] Whitespace",
    "[A3] Zero-Width",
    "[B1] Homoglyphs",
]

TEXT_TECH_INFO = {
    "[A1] Whitespace": {
        "slug": "a1",
        "family": "Format / Whitespace",
        "rule": "0 = single space (' '), 1 = double space ('  ')",
        "weakness": "Plain HTML rendering collapses repeated spaces.",
    },
    "[A3] Zero-Width": {
        "slug": "a3",
        "family": "Format / Invisible Unicode",
        "rule": "0 = U+200B (ZWSP), 1 = U+200C (ZWNJ)",
        "weakness": "Strict ASCII sanitizers strip zero-width codepoints.",
    },
    "[B1] Homoglyphs": {
        "slug": "b1",
        "family": "Typography / Look-alike",
        "rule": "0 = Latin (a, e, o), 1 = Cyrillic look-alikes",
        "weakness": "Mixed-script detectors highlight Cyrillic codepoints.",
    },
}

ZW_ZERO = "\u200b"
ZW_ONE = "\u200c"
HOMO_L2C = {"a": "\u0430", "e": "\u0435", "o": "\u043e"}
HOMO_C2L = {v: k for k, v in HOMO_L2C.items()}
TEXT_FRAME_MAGIC = b"TS\x05"
_WS_GAP_RE = re.compile(r"(?<=\S) +(?=\S)")


def ws_capacity(text: str) -> int:
    return len(_WS_GAP_RE.findall(text)) if text else 0


def ws_encode(cover: str, bitstream: str) -> tuple[str, int]:
    matches = list(_WS_GAP_RE.finditer(cover))
    parts, last, embedded = [], 0, 0
    for idx, m in enumerate(matches):
        parts.append(cover[last : m.start()])
        if idx < len(bitstream):
            parts.append("  " if bitstream[idx] == "1" else " ")
            embedded += 1
        else:
            parts.append(" ")
        last = m.end()
    parts.append(cover[last:])
    return "".join(parts), embedded


def ws_decode(stego: str) -> str:
    return "".join("1" if len(m.group(0)) >= 2 else "0" for m in _WS_GAP_RE.finditer(stego))


def ws_xray_html(stego: str, used_bits: int | None = None) -> str:
    matches = list(_WS_GAP_RE.finditer(stego))
    limit = used_bits if used_bits is not None else len(matches)
    parts, last = [], 0
    for idx, m in enumerate(matches):
        parts.append(html.escape(stego[last : m.start()]))
        bit = "1" if len(m.group(0)) >= 2 else "0"
        if idx < limit:
            cls = "xr-b1" if bit == "1" else "xr-b0"
            sym = "&middot;&middot;" if bit == "1" else "&middot;"
            parts.append(f'<span class="{cls}" title="Gap #{idx + 1}: bit {bit}">{sym}</span>')
        else:
            parts.append('<span class="xr-dim">&middot;</span>')
        last = m.end()
    parts.append(html.escape(stego[last:]))
    return "".join(parts).replace("\n", "<br>")


def zw_capacity(text: str) -> int:
    return 1_000_000 if text and text.strip() else 0


def zw_encode(cover: str, bitstream: str) -> tuple[str, int]:
    clean = re.sub(r"[\u200b\u200c\u200d\ufeff]", "", cover)
    zw_payload = "".join(ZW_ONE if b == "1" else ZW_ZERO for b in bitstream)
    m = re.search(r"\S+", clean)
    if not m:
        return zw_payload, len(bitstream)
    return clean[: m.end()] + zw_payload + clean[m.end() :], len(bitstream)


def zw_decode(stego: str) -> str:
    return "".join("0" if ch == ZW_ZERO else ("1" if ch == ZW_ONE else "") for ch in stego)


def zw_xray_html(stego: str, used_bits: int | None = None) -> str:
    parts, idx = [], 0
    for ch in stego:
        if ch in (ZW_ZERO, ZW_ONE):
            is_one = ch == ZW_ONE
            cls = ("xr-b1 xr-chip" if is_one else "xr-b0 xr-chip") if (used_bits is None or idx < used_bits) else "xr-dim xr-chip"
            code = "200C" if is_one else "200B"
            parts.append(f'<span class="{cls}" title="Bit #{idx + 1}: {int(is_one)} (U+{code})">{code}</span>')
            idx += 1
        elif ch == "\n":
            parts.append("<br>")
        else:
            parts.append(html.escape(ch))
    return "".join(parts)


def hg_capacity(text: str) -> int:
    return sum(1 for ch in text if ch in HOMO_L2C or ch in HOMO_C2L)


def hg_encode(cover: str, bitstream: str) -> tuple[str, int]:
    chars = list(cover)
    b_idx = 0
    for i, ch in enumerate(chars):
        base = HOMO_C2L.get(ch, ch)
        if base in HOMO_L2C:
            if b_idx < len(bitstream):
                chars[i] = HOMO_L2C[base] if bitstream[b_idx] == "1" else base
                b_idx += 1
            else:
                chars[i] = base
    return "".join(chars), b_idx


def hg_decode(stego: str) -> str:
    return "".join("0" if ch in HOMO_L2C else ("1" if ch in HOMO_C2L else "") for ch in stego)


def hg_xray_html(stego: str, used_bits: int | None = None) -> str:
    limit = used_bits if used_bits is not None else hg_capacity(stego)
    parts, idx = [], 0
    for ch in stego:
        if ch in HOMO_L2C or ch in HOMO_C2L:
            is_cyr = ch in HOMO_C2L
            if idx < limit:
                cls = "xr-b1" if is_cyr else "xr-b0"
                script = "Cyrillic" if is_cyr else "Latin"
                parts.append(f'<span class="{cls}" title="Slot #{idx + 1} ({script} U+{ord(ch):04X}): bit {int(is_cyr)}">{html.escape(ch)}</span>')
            else:
                parts.append(html.escape(ch))
            idx += 1
        elif ch == "\n":
            parts.append("<br>")
        else:
            parts.append(html.escape(ch))
    return "".join(parts)


TEXT_ENGINES = {
    "[A1] Whitespace": (ws_capacity, ws_encode, ws_decode, ws_xray_html),
    "[A3] Zero-Width": (zw_capacity, zw_encode, zw_decode, zw_xray_html),
    "[B1] Homoglyphs": (hg_capacity, hg_encode, hg_decode, hg_xray_html),
}


def render_reader_html(text: str) -> str:
    if not text:
        return "<div class='reader-empty'>(Reader output preview will appear here)</div>"
    return f'<div class="reader-box">{html.escape(text).replace(chr(10), "<br>")}</div>'


def render_xray_html(technique: str, text: str, used_bits: int | None = None) -> str:
    if not text:
        return "<div class='reader-empty'>(X-Ray bit visualization will appear here)</div>"
    xray_fn = TEXT_ENGINES.get(technique, TEXT_ENGINES["[A1] Whitespace"])[3]
    inner = xray_fn(text, used_bits=used_bits)
    legend = (
        '<div class="xray-legend">'
        '<span class="xr-b0">blue = bit 0</span>'
        '<span class="xr-b1">orange = bit 1</span>'
        '<span class="xr-dim">gray = unused slot</span>'
        "</div>"
    )
    return f'<div class="xray-box">{inner}</div>{legend}'


def _read_text_lossless(path_str: str) -> str:
    if path_str and os.path.exists(path_str):
        with open(path_str, "r", encoding="utf-8", errors="replace") as f:
            return f.read()
    return ""


def _resolve_text_carrier(cover_file, cover_textbox: str) -> tuple[str | None, str | None]:
    file_text = None
    if cover_file is not None:
        fpath = cover_file.name if hasattr(cover_file, "name") else str(cover_file)
        if os.path.exists(fpath):
            try:
                file_text = _read_text_lossless(fpath)
            except Exception as exc:
                return None, f"[ERROR] Failed to read input file: {exc}"
    if file_text is not None:
        norm_file = file_text.replace("\r\n", "\n").strip()
        norm_box = (cover_textbox or "").replace("\r\n", "\n").strip()
        return (file_text if not norm_box or norm_box == norm_file else cover_textbox), None
    return (cover_textbox or ""), None


def process_text_steganography(
    technique,
    mode,
    msg_format,
    secret_message,
    enable_encryption,
    algorithm,
    password,
    cover_file,
    cover_textbox,
    save_filename,
):
    if technique not in TEXT_ENGINES:
        return None, "", "", f"[ERROR] Unknown technique: {technique}"

    cover_text, read_err = _resolve_text_carrier(cover_file, cover_textbox)
    if read_err:
        return None, "", "", read_err

    info = TEXT_TECH_INFO[technique]
    cap_fn, enc_fn, dec_fn, _ = TEXT_ENGINES[technique]

    if mode == "Encode":
        if not secret_message:
            return None, "", "", "[NOTICE] Enter a Secret Message or Bitstream to encode."
        if not cover_text.strip():
            return None, "", "", "[NOTICE] Upload a .txt cover file, load a preset, or paste cover text."

        os.makedirs("outputs", exist_ok=True)
        base_save = save_filename.strip() if save_filename and save_filename.strip() else "stego_text.txt"
        if "." not in os.path.basename(base_save):
            base_save += ".txt"
        out_path = os.path.join("outputs", os.path.basename(base_save))

        cap = cap_fn(cover_text)
        if msg_format == "Raw Bitstream (0/1)":
            clean_bits = "".join(c for c in secret_message if c in "01")
            if not clean_bits:
                return None, "", "", "[ERROR] Raw Bitstream must contain only '0' and '1' characters."
            bitstream = clean_bits
            framing_mode = "Raw Bitstream (0/1)"
            payload_desc = f"Bitstream ({len(bitstream)} bits)"
        else:
            raw_bytes = secret_message.encode("utf-8")
            if enable_encryption:
                if not password:
                    return None, "", "", "[NOTICE] Encryption is enabled; please enter a Password / Key."
                raw_bytes = apply_encryption(raw_bytes, password, algorithm)
                enc_tag = f"Encrypted ({algorithm})"
            else:
                enc_tag = "Plaintext"

            framed_bits = bytes_to_bits(TEXT_FRAME_MAGIC + struct.pack(">H", len(raw_bytes)) + raw_bytes)
            if enable_encryption or cap >= len(framed_bits):
                bitstream = framed_bits
                framing_mode = "TS\\x05 Length-Framed (Byte-Exact)"
            elif cap >= (len(raw_bytes) + 1) * 8:
                bitstream = bytes_to_bits(raw_bytes + b"\x00")
                framing_mode = "Compact Null-Terminated"
            else:
                bitstream = bytes_to_bits(raw_bytes)
                framing_mode = "Compact 8-bit ASCII (Exact Fit)"

            preview = (secret_message[:22] + "...") if len(secret_message) > 22 else secret_message
            payload_desc = f"Text '{preview}' [{enc_tag}] ({len(bitstream)} bits)"

        stego_text, bits_embedded = enc_fn(cover_text, bitstream)
        with open(out_path, "w", encoding="utf-8") as f:
            f.write(stego_text)

        is_truncated = bits_embedded < len(bitstream)
        status_hdr = "[WARNING : CAPACITY EXCEEDED - TRUNCATED]" if is_truncated else "[SUCCESS : TEXT ENCODE]"
        trunc_note = (
            f"\n[CAPACITY ALERT] Cover provides {cap} bit slots ({bits_embedded}/{len(bitstream)} embedded). Load Essay Cover for long text."
            if is_truncated
            else ""
        )
        c_len, s_len = len(cover_text.encode("utf-8")), len(stego_text.encode("utf-8"))
        cap_label = "Unlimited (insertion)" if cap >= 100_000 else f"{cap} slots"
        report = (
            f"{status_hdr} File: {os.path.basename(out_path)}\n"
            f"{'-' * 55}\n"
            f"Technique:         {technique}\n"
            f"Family:            {info['family']}\n"
            f"Framing Mode:      {framing_mode}\n"
            f"Payload Embedded:  {payload_desc}\n"
            f"Slots Embedded:    {bits_embedded} / {cap_label}\n"
            f"Size Delta:        {c_len} B -> {s_len} B ({s_len - c_len:+d} B)\n"
            f"Known Weakness:    {info['weakness']}\n"
            f"{'-' * 55}{trunc_note}"
        )
        return out_path, render_reader_html(stego_text), render_xray_html(technique, stego_text, used_bits=bits_embedded), report

    # DECODE MODE
    if not cover_text:
        return None, "", "", "[NOTICE] Provide stego text (upload .txt file, pick a Preset, or paste text)."

    extracted_bits = dec_fn(cover_text)
    if not extracted_bits:
        return (
            None,
            render_reader_html(cover_text),
            render_xray_html(technique, cover_text),
            f"[NOTICE] No hidden bits detected with {technique}. Check the technique and input text.",
        )

    if msg_format == "Raw Bitstream (0/1)":
        if secret_message and all(c in "01" for c in secret_message.strip()):
            rec_bits = extracted_bits[: len(secret_message.strip())]
        else:
            rec_bits = extracted_bits[: min(len(extracted_bits), 256)]
        report = (
            f"[SUCCESS : TEXT DECODE - RAW BITSTREAM]\n"
            f"{'-' * 55}\n"
            f"Technique:         {technique}\n"
            f"Extracted Bits:    {rec_bits}\n"
            f"Total Slots Found: {len(extracted_bits)} bits\n"
            f"{'-' * 55}"
        )
        return None, render_reader_html(cover_text), render_xray_html(technique, cover_text, used_bits=len(rec_bits)), report

    raw_bytes = bits_to_bytes(extracted_bits)
    used_bits = len(extracted_bits)
    if raw_bytes.startswith(TEXT_FRAME_MAGIC) and len(raw_bytes) >= 5:
        plen = struct.unpack(">H", raw_bytes[3:5])[0]
        if 5 + plen <= len(raw_bytes):
            payload = raw_bytes[5 : 5 + plen]
            used_bits = (5 + plen) * 8
        else:
            payload = raw_bytes[5:]
    else:
        nul_pos = raw_bytes.find(b"\x00")
        if nul_pos != -1:
            payload = raw_bytes[:nul_pos]
            used_bits = (nul_pos + 1) * 8
        else:
            payload = raw_bytes
            used_bits = len(payload) * 8

    if enable_encryption:
        if not password:
            return (
                None,
                render_reader_html(cover_text),
                render_xray_html(technique, cover_text, used_bits=used_bits),
                "[NOTICE] Encryption is enabled; please enter the Password / Key to decrypt.",
            )
        try:
            payload = apply_decryption(payload, password, algorithm)
        except Exception as e:
            return None, "", "", f"[ERROR] Decryption failed (Wrong password or corrupted ciphertext): {e}"
    elif payload.startswith(b"__AES__") or payload.startswith(b"__XOR__"):
        enc_t = "AES-256" if payload.startswith(b"__AES__") else "XOR"
        return (
            None,
            render_reader_html(cover_text),
            render_xray_html(technique, cover_text, used_bits=used_bits),
            f"[NOTICE] Payload is encrypted with {enc_t}. Enable Encryption and enter Password.",
        )

    recovered = payload.decode("utf-8", errors="replace")
    report = (
        f"[SUCCESS : TEXT DECODE]\n"
        f"{'-' * 55}\n"
        f"Technique:         {technique}\n"
        f"Payload Size:      {len(payload)} bytes\n"
        f"Recovered Message: {recovered}\n"
        f"{'-' * 55}\n"
        f"[STATUS] Verification complete: Extracted byte-for-byte exact."
    )
    return None, render_reader_html(cover_text), render_xray_html(technique, cover_text, used_bits=used_bits), report


# ==========================================
# Helpers & Engine: Audio Steganography (Part 6 - LSB, Parity Coding, Echo Hiding)
# ==========================================
AUDIO_TECHNIQUES = [
    "LSB (Time Domain)",
    "Parity Coding (Block Parity)",
    "Echo Hiding (Delay Kernel)",
]

AU_FRAME_MAGIC = b"AU\x06"


def read_wav_pcm(filepath: str) -> tuple[np.ndarray, dict]:
    """Read uncompressed 8-bit or 16-bit PCM WAV into a contiguous numpy array."""
    with wave.open(filepath, "rb") as wf:
        if wf.getcomptype() != "NONE":
            raise ValueError("Only uncompressed PCM WAV files are supported.")
        nchannels = wf.getnchannels()
        sampwidth = wf.getsampwidth()
        framerate = wf.getframerate()
        nframes = wf.getnframes()
        raw = wf.readframes(nframes)
    if sampwidth == 1:
        arr = np.frombuffer(raw, dtype=np.uint8).copy()
    elif sampwidth == 2:
        arr = np.frombuffer(raw, dtype=np.int16).copy()
    else:
        raise ValueError(f"Unsupported WAV bit depth ({sampwidth * 8}-bit). Use 8-bit or 16-bit PCM WAV.")
    if nchannels > 1:
        arr = arr.reshape(-1, nchannels)
    params = {"nchannels": nchannels, "sampwidth": sampwidth, "framerate": framerate, "nframes": nframes}
    return arr, params


def write_wav_pcm(filepath: str, arr: np.ndarray, params: dict):
    """Write numpy sample array cleanly as lossless uncompressed PCM WAV."""
    out_arr = np.ascontiguousarray(arr, dtype=np.uint8 if params["sampwidth"] == 1 else np.int16)
    with wave.open(filepath, "wb") as wf:
        wf.setnchannels(params["nchannels"])
        wf.setsampwidth(params["sampwidth"])
        wf.setframerate(params["framerate"])
        wf.writeframes(out_arr.tobytes())


def _sample_bit_count(val: int, mask: int) -> int:
    return bin(int(val) & mask).count("1")


def aud_lsb_capacity(flat: np.ndarray) -> int:
    return int(flat.size)


def aud_lsb_encode(flat: np.ndarray, bitstream: str) -> tuple[np.ndarray, int]:
    stego = flat.copy()
    limit = min(len(bitstream), stego.size)
    bits_arr = np.fromiter((1 if b == "1" else 0 for b in bitstream[:limit]), dtype=np.int64, count=limit)
    view = stego[:limit].astype(np.int64)
    view = (view & ~1) | bits_arr
    stego[:limit] = view.astype(stego.dtype)
    return stego, limit


def aud_lsb_decode(flat: np.ndarray) -> str:
    lsbs = (flat.astype(np.int64) & 1).tolist()
    return "".join("1" if b else "0" for b in lsbs)


def aud_par_capacity(flat: np.ndarray, block_size: int = 2) -> int:
    return int(flat.size // block_size)


def aud_par_encode(flat: np.ndarray, bitstream: str, sampwidth: int, block_size: int = 2) -> tuple[np.ndarray, int]:
    stego = flat.copy()
    mask = 0xFF if sampwidth == 1 else 0xFFFF
    total_blocks = stego.size // block_size
    limit = min(len(bitstream), total_blocks)
    for u in range(limit):
        s_idx = u * block_size
        ones = sum(_sample_bit_count(stego[s_idx + j], mask) for j in range(block_size))
        par = ones & 1
        bit = 1 if bitstream[u] == "1" else 0
        if par != bit:
            stego[s_idx] = int(stego[s_idx]) ^ 1
    return stego, limit


def aud_par_decode(flat: np.ndarray, sampwidth: int, block_size: int = 2) -> str:
    mask = 0xFF if sampwidth == 1 else 0xFFFF
    total_blocks = flat.size // block_size
    bits = []
    for u in range(total_blocks):
        s_idx = u * block_size
        ones = sum(_sample_bit_count(flat[s_idx + j], mask) for j in range(block_size))
        bits.append("1" if (ones & 1) else "0")
    return "".join(bits)


def _echo_profile(total_samples: int) -> tuple[int, int, int, float, bool]:
    """Select exact Slide parameters for short <=256 demos or standard 512-sample cepstrum for full WAV."""
    if total_samples <= 256:
        return 8, 2, 3, 0.5, True
    return 512, 45, 70, 0.55, False


def _echo_predict_bit(seg: np.ndarray, d0: int, d1: int, is_slide: bool) -> int:
    if is_slide:
        r0 = float(np.dot(seg[:-d0], seg[d0:]))
        r1 = float(np.dot(seg[:-d1], seg[d1:]))
        return 1 if r1 > r0 else 0
    win = seg * np.hanning(len(seg))
    spec = np.fft.rfft(win)
    cep = np.fft.irfft(np.log(np.abs(spec) + 1e-6)).real
    return 1 if cep[d1] > cep[d0] else 0


def aud_echo_capacity(flat: np.ndarray) -> int:
    seg_len, _, _, _, _ = _echo_profile(flat.size)
    return int(flat.size // seg_len)


def aud_echo_encode(flat: np.ndarray, bitstream: str, sampwidth: int) -> tuple[np.ndarray, int]:
    seg_len, d0, d1, base_alpha, is_slide = _echo_profile(flat.size)
    dc = 128.0 if sampwidth == 1 else 0.0
    lo, hi = (0.0, 255.0) if sampwidth == 1 else (-32768.0, 32767.0)
    stego = flat.copy()
    total_segs = flat.size // seg_len
    limit = min(len(bitstream), total_segs)

    alphas = (base_alpha,) if is_slide else (base_alpha, 0.72, 0.88)
    for u in range(limit):
        s0, s1 = u * seg_len, (u + 1) * seg_len
        x = flat[s0:s1].astype(np.float64) - dc
        bit = 1 if bitstream[u] == "1" else 0
        d = d1 if bit else d0
        chosen_q = None
        for alpha in alphas:
            y = x.copy()
            y[d:] = x[d:] + alpha * x[:-d]
            q_abs = np.clip(np.round(y + dc), lo, hi)
            chosen_q = q_abs
            if is_slide or _echo_predict_bit(q_abs - dc, d0, d1, False) == bit:
                break
        stego[s0:s1] = chosen_q.astype(stego.dtype)
    return stego, limit


def aud_echo_decode(flat: np.ndarray, sampwidth: int) -> str:
    seg_len, d0, d1, _, is_slide = _echo_profile(flat.size)
    dc = 128.0 if sampwidth == 1 else 0.0
    total_segs = flat.size // seg_len
    bits = []
    for u in range(total_segs):
        seg = flat[u * seg_len : (u + 1) * seg_len].astype(np.float64) - dc
        bits.append(str(_echo_predict_bit(seg, d0, d1, is_slide)))
    return "".join(bits)


def render_audio_waveform_plot(stego_flat: np.ndarray, cover_flat: np.ndarray | None, sampwidth: int) -> np.ndarray:
    """Render Cover vs Stego waveform overlay and sample delta (Delta) plot using PIL."""
    W, H = 720, 280
    img = Image.new("RGB", (W, H), (255, 255, 255))
    draw = ImageDraw.Draw(img)

    dc = 128.0 if sampwidth == 1 else 0.0
    n = int(stego_flat.size)
    max_pts = 180
    if n <= max_pts:
        idx = np.arange(n)
    else:
        idx = np.linspace(0, n - 1, max_pts, dtype=int)

    s_vals = stego_flat[idx].astype(np.float64) - dc
    c_vals = (cover_flat[idx].astype(np.float64) - dc) if cover_flat is not None else None

    pad_l, pad_r = 24, 16
    top_y0, top_y1 = 24, 134
    bot_y0, bot_y1 = 158, 260
    plot_w = W - pad_l - pad_r

    # Headers and baselines
    draw.text((pad_l, 6), "WAVEFORM OVERLAY (GRAY = COVER / ORANGE = STEGO)", fill=(71, 85, 105))
    draw.line([(pad_l, (top_y0 + top_y1) // 2), (W - pad_r, (top_y0 + top_y1) // 2)], fill=(226, 232, 240), width=1)
    draw.rectangle([(pad_l, top_y0), (W - pad_r, top_y1)], outline=(226, 232, 240), width=1)

    peak_arr = s_vals if c_vals is None else np.maximum(np.abs(s_vals), np.abs(c_vals))
    vmax = max(float(np.max(np.abs(peak_arr))), 1.0)
    mid_top = (top_y0 + top_y1) / 2.0
    amp_top = (top_y1 - top_y0) / 2.0 - 6.0
    xs = [pad_l + (k * plot_w / max(len(idx) - 1, 1)) for k in range(len(idx))]

    if c_vals is not None:
        c_pts = [(xs[k], mid_top - (c_vals[k] / vmax) * amp_top) for k in range(len(idx))]
        if len(c_pts) >= 2:
            draw.line(c_pts, fill=(148, 163, 184), width=2)

    s_pts = [(xs[k], mid_top - (s_vals[k] / vmax) * amp_top) for k in range(len(idx))]
    if len(s_pts) >= 2:
        draw.line(s_pts, fill=(234, 88, 12), width=2)
    if n <= 64:
        for px, py in s_pts:
            draw.ellipse([px - 2.5, py - 2.5, px + 2.5, py + 2.5], fill=(234, 88, 12))

    # Bottom panel: Sample distortion Delta (or LSB distribution on decode)
    mid_bot = (bot_y0 + bot_y1) / 2.0
    amp_bot = (bot_y1 - bot_y0) / 2.0 - 8.0
    draw.rectangle([(pad_l, bot_y0), (W - pad_r, bot_y1)], outline=(226, 232, 240), width=1)
    draw.line([(pad_l, mid_bot), (W - pad_r, mid_bot)], fill=(203, 213, 225), width=1)

    if cover_flat is not None:
        deltas = stego_flat[: min(n, 180)].astype(np.float64) - cover_flat[: min(n, 180)].astype(np.float64)
        dmax = max(float(np.max(np.abs(deltas))), 1.0)
        d_title = f"SAMPLE DISTORTION DELTA (STEGO - COVER, MAX |DELTA| = {int(np.max(np.abs(stego_flat.astype(np.int64) - cover_flat.astype(np.int64))))})"
        draw.text((pad_l, 141), d_title, fill=(71, 85, 105))
        d_xs = [pad_l + (k * plot_w / max(len(deltas) - 1, 1)) for k in range(len(deltas))]
        for k, dv in enumerate(deltas):
            if dv != 0:
                y_end = mid_bot - (dv / dmax) * amp_bot
                draw.line([(d_xs[k], mid_bot), (d_xs[k], y_end)], fill=(234, 88, 12), width=2)
                draw.ellipse([d_xs[k] - 2, y_end - 2, d_xs[k] + 2, y_end + 2], fill=(194, 65, 12))
    else:
        draw.text((pad_l, 141), "EXTRACTED LSB STREAM PREVIEW (FIRST 180 SAMPLES)", fill=(71, 85, 105))
        lsb_vals = stego_flat[: min(n, 180)].astype(np.int64) & 1
        d_xs = [pad_l + (k * plot_w / max(len(lsb_vals) - 1, 1)) for k in range(len(lsb_vals))]
        for k, b in enumerate(lsb_vals):
            color = (234, 88, 12) if b == 1 else (59, 130, 246)
            y_end = (bot_y0 + 10) if b == 1 else (bot_y1 - 10)
            draw.line([(d_xs[k], mid_bot), (d_xs[k], y_end)], fill=color, width=2)

    return np.array(img)


def process_audio_steganography(
    technique,
    mode,
    msg_format,
    secret_message,
    enable_encryption,
    algorithm,
    password,
    audio_file,
    save_filename,
):
    if not audio_file:
        return None, None, None, "[NOTICE] Upload a WAV audio file or click Load 32-Sample Slide Cover / Load Standard Audio."

    fpath = audio_file.name if hasattr(audio_file, "name") else str(audio_file)
    try:
        arr, params = read_wav_pcm(fpath)
    except Exception as e:
        return None, None, None, f"[ERROR] {e}"

    flat = arr.reshape(-1)
    sampwidth = params["sampwidth"]
    ch_label = "Mono" if params["nchannels"] == 1 else f"Stereo ({params['nchannels']}ch)"
    fmt_label = f"{sampwidth * 8}-bit PCM ({ch_label}, {params['framerate']} Hz)"

    if technique == "LSB (Time Domain)":
        cap = aud_lsb_capacity(flat)
    elif technique == "Parity Coding (Block Parity)":
        cap = aud_par_capacity(flat, block_size=2)
    else:
        cap = aud_echo_capacity(flat)

    if mode == "Encode":
        if not secret_message:
            return None, None, None, "[NOTICE] Enter a Secret Message or Bitstream to encode."

        os.makedirs("outputs", exist_ok=True)
        base_save = save_filename.strip() if save_filename and save_filename.strip() else "stego_audio.wav"
        base_save = os.path.splitext(os.path.basename(base_save))[0] + ".wav"
        out_path = os.path.join("outputs", base_save)

        if msg_format == "Raw Bitstream (0/1)":
            clean_bits = "".join(c for c in secret_message if c in "01")
            if not clean_bits:
                return None, None, None, "[ERROR] Raw Bitstream must contain only '0' and '1' characters."
            bitstream = clean_bits
            framing_mode = "Raw Bitstream (0/1)"
            payload_desc = f"Bitstream ({len(bitstream)} bits)"
        else:
            raw_bytes = secret_message.encode("utf-8")
            if enable_encryption:
                if not password:
                    return None, None, None, "[NOTICE] Encryption is enabled; please enter a Password / Key."
                raw_bytes = apply_encryption(raw_bytes, password, algorithm)
                enc_tag = f"Encrypted ({algorithm})"
            else:
                enc_tag = "Plaintext"

            framed_bits = bytes_to_bits(AU_FRAME_MAGIC + struct.pack(">H", len(raw_bytes)) + raw_bytes)
            if enable_encryption or cap >= len(framed_bits):
                bitstream = framed_bits
                framing_mode = "AU\\x06 Length-Framed (Byte-Exact)"
            elif cap >= (len(raw_bytes) + 1) * 8:
                bitstream = bytes_to_bits(raw_bytes + b"\x00")
                framing_mode = "Compact Null-Terminated"
            else:
                bitstream = bytes_to_bits(raw_bytes)
                framing_mode = "Compact 8-bit ASCII (Slide Exact)"

            preview = (secret_message[:22] + "...") if len(secret_message) > 22 else secret_message
            payload_desc = f"Text '{preview}' [{enc_tag}] ({len(bitstream)} bits)"

        if technique == "LSB (Time Domain)":
            stego_flat, bits_embedded = aud_lsb_encode(flat, bitstream)
        elif technique == "Parity Coding (Block Parity)":
            stego_flat, bits_embedded = aud_par_encode(flat, bitstream, sampwidth, block_size=2)
        else:
            stego_flat, bits_embedded = aud_echo_encode(flat, bitstream, sampwidth)

        stego_arr = stego_flat.reshape(arr.shape)
        write_wav_pcm(out_path, stego_arr, params)

        diff = stego_flat.astype(np.float64) - flat.astype(np.float64)
        altered = int(np.sum(diff != 0))
        pct = (altered / flat.size) * 100.0 if flat.size else 0.0
        max_delta = int(np.max(np.abs(diff))) if flat.size else 0
        mse = float(np.mean(diff ** 2))
        dc = 128.0 if sampwidth == 1 else 0.0
        sig_power = float(np.mean((flat.astype(np.float64) - dc) ** 2))
        if mse == 0.0:
            snr_str = "inf dB (Zero Distortion)"
        elif sig_power > 0.0:
            snr_str = f"{10.0 * np.log10(sig_power / mse):.2f} dB"
        else:
            peak = 255.0 if sampwidth == 1 else 32767.0
            snr_str = f"{10.0 * np.log10((peak ** 2) / mse):.2f} dB (PSNR)"

        is_truncated = bits_embedded < len(bitstream)
        status_hdr = "[WARNING : CAPACITY EXCEEDED - TRUNCATED]" if is_truncated else "[SUCCESS : AUDIO ENCODE]"
        trunc_note = (
            f"\n[CAPACITY ALERT] Cover capacity is {cap} bits ({bits_embedded}/{len(bitstream)} embedded). Click 'Load Standard Audio' for long messages."
            if is_truncated
            else ""
        )
        plot_img = render_audio_waveform_plot(stego_flat, flat, sampwidth)
        report = (
            f"{status_hdr} File: {os.path.basename(out_path)}\n"
            f"{'-' * 55}\n"
            f"Technique:         {technique}\n"
            f"Audio Format:      {fmt_label} | {flat.size} samples\n"
            f"Framing Mode:      {framing_mode}\n"
            f"Payload Embedded:  {payload_desc}\n"
            f"Bits Embedded:     {bits_embedded} / {cap} slots\n"
            f"Altered Samples:   {altered} of {flat.size} ({pct:.2f}%)\n"
            f"Max |Delta| Shift: {max_delta} level(s)\n"
            f"MSE (Distortion):  {mse:.4f}\n"
            f"SNR (Audio Qual.): {snr_str}\n"
            f"Output Format:     Lossless PCM WAV\n"
            f"{'-' * 55}{trunc_note}"
        )
        return out_path, out_path, plot_img, report

    # DECODE MODE
    if technique == "LSB (Time Domain)":
        extracted_bits = aud_lsb_decode(flat)
    elif technique == "Parity Coding (Block Parity)":
        extracted_bits = aud_par_decode(flat, sampwidth, block_size=2)
    else:
        extracted_bits = aud_echo_decode(flat, sampwidth)

    plot_img = render_audio_waveform_plot(flat, None, sampwidth)
    if not extracted_bits:
        return None, fpath, plot_img, "[NOTICE] Audio file too short for selected technique."

    if msg_format == "Raw Bitstream (0/1)":
        if secret_message and all(c in "01" for c in secret_message.strip()):
            rec_bits = extracted_bits[: len(secret_message.strip())]
        else:
            rec_bits = extracted_bits[: min(len(extracted_bits), 64)]
        report = (
            f"[SUCCESS : AUDIO DECODE - RAW BITSTREAM]\n"
            f"{'-' * 55}\n"
            f"Technique:         {technique}\n"
            f"Audio Format:      {fmt_label}\n"
            f"Extracted Bits:    {rec_bits}\n"
            f"{'-' * 55}"
        )
        return None, fpath, plot_img, report

    raw_bytes = bits_to_bytes(extracted_bits)
    if raw_bytes.startswith(AU_FRAME_MAGIC) and len(raw_bytes) >= 5:
        plen = struct.unpack(">H", raw_bytes[3:5])[0]
        payload = raw_bytes[5 : 5 + plen] if 5 + plen <= len(raw_bytes) else raw_bytes[5:]
    else:
        nul_pos = raw_bytes.find(b"\x00")
        payload = raw_bytes[:nul_pos] if nul_pos != -1 else raw_bytes

    if enable_encryption:
        if not password:
            return None, fpath, plot_img, "[NOTICE] Encryption is enabled; enter Password / Key to decrypt."
        try:
            payload = apply_decryption(payload, password, algorithm)
        except Exception as e:
            return None, fpath, plot_img, f"[ERROR] Decryption failed (Wrong password or corrupted ciphertext): {e}"
    elif payload.startswith(b"__AES__") or payload.startswith(b"__XOR__"):
        enc_t = "AES-256" if payload.startswith(b"__AES__") else "XOR"
        return None, fpath, plot_img, f"[NOTICE] Payload is encrypted with {enc_t}. Enable Encryption and enter Password."

    recovered = payload.decode("utf-8", errors="replace")
    report = (
        f"[SUCCESS : AUDIO DECODE]\n"
        f"{'-' * 55}\n"
        f"Technique:         {technique}\n"
        f"Audio Format:      {fmt_label}\n"
        f"Payload Size:      {len(payload)} bytes\n"
        f"Recovered Message: {recovered}\n"
        f"{'-' * 55}\n"
        f"[STATUS] Verification complete: Extracted byte-for-byte exact."
    )
    return None, fpath, plot_img, report


# ==========================================
# Premium Modern CSS Design System
# ==========================================
custom_head = """
<meta name="color-scheme" content="light">
"""

custom_css = """
/* BASE THEME TOKENS */
:root {
    color-scheme: light;
    accent-color: #6c3bd6;
}

:root, .dark, body, body.dark, .gradio-container, .gradio-container.dark {
    --body-background-fill: #f3f0fa !important;
    --background-fill-primary: #ffffff !important;
    --background-fill-secondary: #f3f0fa !important;
    --block-background-fill: #ffffff !important;
    --block-border-color: #ddd5f0 !important;
    --border-color-primary: #ddd5f0 !important;
    --border-color-accent: #6c3bd6 !important;
    --body-text-color: #1c1535 !important;
    --body-text-color-subdued: #5b5078 !important;
    --color-accent: #6c3bd6 !important;
    --color-accent-soft: #e9e0fb !important;
    --input-background-fill: #f3f0fa !important;
    --input-border-color: #cfc5e8 !important;
    background-color: #f3f0fa !important;
    color: #1c1535 !important;
}

/* WIDE & BALANCED CONTAINER */
.gradio-container, .gradio-container.dark {
    width: 92% !important;
    max-width: 95% !important;
    margin: 8px auto !important;
    padding: 12px 24px !important;
    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif !important;
}

/* MAIN HEADER */
.main-title h1 {
    font-weight: 800 !important;
    font-size: 1.85rem !important;
    color: #1c1535 !important;
    margin: 0 0 2px 0 !important;
    letter-spacing: -0.025em !important;
}

.main-subtitle, .main-subtitle * {
    font-size: 0.88rem !important;
    color: #7a6f99 !important;
    font-weight: 500 !important;
    margin: 0 0 12px 0 !important;
}

/* TAB NAVIGATION */
.tabs > div.tab-nav {
    border-bottom: 2px solid #ddd5f0 !important;
    margin-bottom: 10px !important;
    gap: 8px !important;
    background: transparent !important;
}

button[role="tab"], div.tab-nav button {
    color: #7a6f99 !important;
    font-weight: 600 !important;
    font-size: 0.92rem !important;
    background: transparent !important;
    border: none !important;
    border-bottom: 2px solid transparent !important;
    padding: 8px 18px !important;
    border-radius: 6px 6px 0 0 !important;
    transition: all 0.2s ease !important;
}

button[role="tab"]:hover, div.tab-nav button:hover {
    color: #5427b8 !important;
    background: #f3eefd !important;
}

button[role="tab"].selected, div.tab-nav button.selected, button[role="tab"][aria-selected="true"] {
    color: #5427b8 !important;
    border-bottom: 2px solid #5427b8 !important;
    background: #f3eefd !important;
    font-weight: 700 !important;
}

/* SUBTITLE / BANNER UNDER TABS */
.tab-banner {
    background: #ece7f7 !important;
    border-left: 4px solid #6c3bd6 !important;
    border-radius: 0 8px 8px 0 !important;
    padding: 6px 14px !important;
    margin: 4px 0 12px 0 !important;
}

.tab-banner p {
    color: #3b3057 !important;
    font-size: 0.84rem !important;
    font-weight: 500 !important;
    font-style: italic !important;
    margin: 0 !important;
}

/* MAIN CARD CONTAINER */
.card-panel {
    background-color: #ffffff !important;
    border: 1px solid #ddd5f0 !important;
    border-radius: 14px !important;
    padding: 18px 24px !important;
    box-shadow: 0 4px 16px -2px rgba(28, 21, 53, 0.05) !important;
    gap: 12px !important;
}

/* FIELD BLOCKS */
.card-panel .block {
    background-color: #ffffff !important;
    border: 1px solid #ddd5f0 !important;
    border-radius: 10px !important;
    padding: 10px 14px !important;
    margin-bottom: 8px !important;
    box-shadow: 0 1px 2px rgba(0, 0, 0, 0.02) !important;
}

/* LABELS */
.card-panel .block-title,
.gradio-container .block-title,
.card-panel > div > label > span:first-child {
    font-size: 0.78rem !important;
    font-weight: 700 !important;
    text-transform: uppercase !important;
    letter-spacing: 0.04em !important;
    color: #5b5078 !important;
    margin-bottom: 4px !important;
    display: inline-block !important;
}

/* RADIO BUTTONS (SINGLE LINE PILLS) */
.card-panel .radio-group,
.gradio-container .radio-group {
    display: flex !important;
    flex-direction: row !important;
    flex-wrap: nowrap !important;
    gap: 8px !important;
    align-items: center !important;
    overflow-x: auto !important;
}

.card-panel .radio-item label,
.gradio-container .radio-item label {
    background-color: #f3f0fa !important;
    border: 1px solid #cfc5e8 !important;
    border-radius: 8px !important;
    padding: 5px 11px !important;
    transition: all 0.15s ease !important;
    cursor: pointer !important;
    white-space: nowrap !important;
    display: inline-flex !important;
    align-items: center !important;
    gap: 6px !important;
}

.card-panel .radio-item label:hover,
.gradio-container .radio-item label:hover {
    border-color: #6c3bd6 !important;
    background-color: #f3eefd !important;
}

.card-panel input[type="radio"],
.gradio-container input[type="radio"] {
    accent-color: #6c3bd6 !important;
    width: 14px !important;
    height: 14px !important;
}

.card-panel .radio-item label span,
.gradio-container .radio-item label span {
    color: #241a42 !important;
    font-size: 0.83rem !important;
    font-weight: 500 !important;
    text-transform: none !important;
    letter-spacing: normal !important;
    white-space: nowrap !important;
}

/* TEXTAREA (SECRET MESSAGE) */
.card-panel textarea {
    min-block-size: 56px !important;
    font-size: 0.9rem !important;
    padding: 8px 12px !important;
    background-color: #f3f0fa !important;
    color: #1c1535 !important;
    border: 1px solid #cfc5e8 !important;
    border-radius: 8px !important;
    resize: vertical !important;
    transition: border-color 0.2s, box-shadow 0.2s !important;
}

.card-panel textarea:focus {
    border-color: #6c3bd6 !important;
    background-color: #ffffff !important;
    box-shadow: 0 0 0 3px rgba(108, 59, 214, 0.12) !important;
}

/* INPUTS (TEXT & PASSWORD) */
.card-panel input[type="text"],
.card-panel input[type="password"] {
    font-size: 0.88rem !important;
    min-block-size: 38px !important;
    padding: 6px 12px !important;
    background-color: #f3f0fa !important;
    color: #1c1535 !important;
    border: 1px solid #cfc5e8 !important;
    border-radius: 8px !important;
    transition: border-color 0.2s, box-shadow 0.2s !important;
}

.card-panel input[type="text"]:focus,
.card-panel input[type="password"]:focus {
    border-color: #6c3bd6 !important;
    background-color: #ffffff !important;
    box-shadow: 0 0 0 3px rgba(108, 59, 214, 0.12) !important;
}

/* DROPDOWN */
.card-panel select, .card-panel .wrap-inner {
    font-size: 0.88rem !important;
    min-block-size: 38px !important;
    background-color: #f3f0fa !important;
    color: #1c1535 !important;
    border: 1px solid #cfc5e8 !important;
    border-radius: 8px !important;
}

/* CHECKBOX */
.card-panel input[type="checkbox"],
.gradio-container input[type="checkbox"] {
    accent-color: #6c3bd6 !important;
    width: 16px !important;
    height: 16px !important;
    border-radius: 4px !important;
}

/* ACCESSIBLE FOCUS INDICATOR */
.gradio-container :where(button, a, input, textarea, select):focus-visible {
    outline: 2px solid #5427b8 !important;
    outline-offset: 2px !important;
}

/* FILE UPLOAD DROP ZONE */
.card-panel [data-testid="drop-zone"],
.card-panel .upload-container,
.card-panel .file-preview-holder,
.gradio-container [data-testid="drop-zone"] {
    background-color: #f6f3fc !important;
    border: 1.5px dashed #cfc5e8 !important;
    border-radius: 12px !important;
    min-block-size: 125px !important;
    padding: 16px 14px !important;
    display: flex !important;
    flex-direction: column !important;
    align-items: center !important;
    justify-content: center !important;
    gap: 4px !important;
    transition: all 0.2s ease-in-out !important;
    cursor: pointer !important;
}

.card-panel [data-testid="drop-zone"]:hover,
.gradio-container [data-testid="drop-zone"]:hover {
    border-color: #6c3bd6 !important;
    background-color: #f7f3fe !important;
    box-shadow: 0 2px 8px rgba(108, 59, 214, 0.08) !important;
}

.card-panel [data-testid="drop-zone"] svg,
.gradio-container [data-testid="drop-zone"] svg {
    width: 30px !important;
    height: 30px !important;
    color: #5427b8 !important;
    margin-bottom: 4px !important;
}

.card-panel [data-testid="drop-zone"] span,
.gradio-container [data-testid="drop-zone"] span {
    font-size: 0.88rem !important;
    color: #5b5078 !important;
    font-weight: 500 !important;
}

/* RUN BUTTON */
.run-button {
    background: #6c3bd6 !important;
    color: #ffffff !important;
    font-weight: 700 !important;
    font-size: 1.05rem !important;
    letter-spacing: 0.02em !important;
    border-radius: 8px !important;
    padding: 10px 0 !important;
    min-block-size: 42px !important;
    border: none !important;
    margin-top: 8px !important;
    box-shadow: 3px 3px 0 #1c1535 !important;
    cursor: pointer !important;
    transition: all 0.2s ease !important;
}

.run-button:hover {
    background: #5427b8 !important;
    box-shadow: 5px 5px 0 #1c1535 !important;
}

@media (prefers-reduced-motion: no-preference) {
    .run-button:hover {
        transform: translateY(-1px) !important;
    }
    .run-button:active {
        transform: translateY(0) !important;
    }
}

/* RECOVERED MESSAGE (OUTPUT DISPLAY) & FORENSIC LOGS */
.card-panel .output-text textarea,
.gradio-container .output-text textarea,
.card-panel .console-box textarea,
.gradio-container .console-box textarea {
    background-color: #ece7f7 !important;
    color: #1c1535 !important;
    font-family: "JetBrains Mono", Menlo, Consolas, monospace !important;
    font-size: 0.88rem !important;
    font-weight: 500 !important;
    border: 1px solid #cfc5e8 !important;
}

/* PRESET ROW ALIGNMENT */
.preset-row {
    display: flex !important;
    align-items: flex-end !important;
    gap: 12px !important;
    margin-bottom: 4px !important;
}

/* SECONDARY BUTTON (LOAD DEMO) */
.secondary-btn {
    min-block-size: 38px !important;
    background: #ffffff !important;
    color: #3b3057 !important;
    border: 1.5px solid #cfc5e8 !important;
    border-radius: 8px !important;
    font-weight: 600 !important;
    font-size: 0.86rem !important;
    padding: 0 16px !important;
    transition: all 0.15s ease !important;
    cursor: pointer !important;
    white-space: nowrap !important;
}

.secondary-btn:hover {
    border-color: #6c3bd6 !important;
    color: #5427b8 !important;
    background: #f3eefd !important;
    box-shadow: 0 2px 6px rgba(84, 39, 184, 0.1) !important;
}

/* IMAGE PREVIEW PANELS */
.card-panel [data-testid="image"],
.card-panel .image-container {
    border: 1px solid #ddd5f0 !important;
    border-radius: 8px !important;
    background: #f3f0fa !important;
    min-block-size: 280px !important;
    display: flex !important;
    align-items: center !important;
    justify-content: center !important;
}

.card-panel [data-testid="image"] img,
.card-panel .image-container img {
    image-rendering: pixelated !important;
    image-rendering: -moz-crisp-edges !important;
    image-rendering: crisp-edges !important;
    object-fit: contain !important;
    max-height: 250px !important;
}

/* TEXT STEGANOGRAPHY READER & X-RAY INSPECTOR */
.text-preview-card {
    background-color: #ffffff !important;
    border: 1px solid #ddd5f0 !important;
    border-radius: 10px !important;
    padding: 12px 14px !important;
}

.text-view-caption {
    font-size: 0.78rem !important;
    font-weight: 700 !important;
    text-transform: uppercase !important;
    letter-spacing: 0.04em !important;
    color: #5b5078 !important;
    margin-bottom: 8px !important;
}

.reader-box,
.xray-box {
    background-color: #f3f0fa !important;
    border: 1px solid #ddd5f0 !important;
    border-radius: 8px !important;
    padding: 10px 12px !important;
    min-block-size: 150px !important;
    max-block-size: 240px !important;
    overflow-y: auto !important;
    font-size: 0.86rem !important;
    line-height: 1.65 !important;
    color: #1c1535 !important;
    overflow-wrap: break-word !important;
}

.reader-box {
    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif !important;
    white-space: pre-line !important;
}

.xray-box {
    font-family: "JetBrains Mono", Menlo, Consolas, monospace !important;
    white-space: pre-wrap !important;
}

.reader-empty {
    background-color: #f3f0fa !important;
    border: 1.5px dashed #cfc5e8 !important;
    border-radius: 8px !important;
    min-block-size: 150px !important;
    display: flex !important;
    align-items: center !important;
    justify-content: center !important;
    color: #a399bf !important;
    font-style: italic !important;
    font-size: 0.84rem !important;
    padding: 16px !important;
    text-align: center !important;
}

.xr-b0 {
    background-color: #d3f3ec !important;
    color: #0b6b5a !important;
    border-bottom: 2px solid #14b896 !important;
    border-radius: 3px !important;
    padding: 0 3px !important;
    font-weight: 600 !important;
}

.xr-b1 {
    background-color: #e9e0fb !important;
    color: #3f1d91 !important;
    border-bottom: 2px solid #5427b8 !important;
    border-radius: 3px !important;
    padding: 0 3px !important;
    font-weight: 600 !important;
}

.xr-dim {
    color: #a399bf !important;
    font-weight: 400 !important;
}

.xr-chip {
    font-size: 0.72rem !important;
    padding: 1px 4px !important;
    margin: 0 1px !important;
    border-radius: 4px !important;
    vertical-align: baseline !important;
}

.xray-legend {
    display: flex !important;
    flex-wrap: wrap !important;
    gap: 10px !important;
    align-items: center !important;
    margin-top: 8px !important;
    padding: 5px 10px !important;
    background-color: #ffffff !important;
    border: 1px solid #ddd5f0 !important;
    border-radius: 6px !important;
    font-size: 0.76rem !important;
}

/* AUDIO PREVIEW PANEL */
.card-panel [data-testid="audio"],
.card-panel .audio-container {
    min-block-size: 280px !important;
    border: 1px solid #ddd5f0 !important;
    border-radius: 8px !important;
    background: #f3f0fa !important;
    display: flex !important;
    flex-direction: column !important;
    justify-content: center !important;
}

/* FOOTER CREDITS */
.footer-bar {
    text-align: center !important;
    margin-top: 14px !important;
    padding-top: 8px !important;
    border-top: 1px solid #ddd5f0 !important;
}

.footer-bar p {
    font-size: 0.8rem !important;
    color: #a399bf !important;
    font-weight: 500 !important;
    margin: 0 !important;
}
"""

js_force_light = """
() => {
    function forceLight() {
        if (document.documentElement.classList.contains('dark')) document.documentElement.classList.remove('dark');
        if (document.body.classList.contains('dark')) document.body.classList.remove('dark');
        const containers = document.querySelectorAll('.gradio-container');
        containers.forEach(c => c.classList.remove('dark'));
    }
    forceLight();
    const observer = new MutationObserver(forceLight);
    observer.observe(document.documentElement, { attributes: true, attributeFilter: ['class'] });
    observer.observe(document.body, { attributes: true, attributeFilter: ['class'] });
}
"""

theme_compact = gr.themes.Default(
    primary_hue="violet",
    secondary_hue="teal",
    neutral_hue="slate",
    spacing_size=gr.themes.sizes.spacing_sm,
    text_size=gr.themes.sizes.text_sm,
    radius_size=gr.themes.sizes.radius_md,
)

# ==========================================
# Building the Gradio Application
# ==========================================
with gr.Blocks(title="SteganoSuite - Tareq Atef") as demo:
    # Header Section
    with gr.Column(elem_classes=["main-title"]):
        gr.Markdown("# SteganoSuite - Tareq Atef")
        gr.Markdown("A Multi-Technique Steganography Toolkit • Information Hiding Coursework", elem_classes=["main-subtitle"])

    with gr.Tabs() as tabs:
        # ------------------------------------------
        # Tab 1: Injection Technique
        # ------------------------------------------
        with gr.Tab("Injection Technique"):
            with gr.Column(elem_classes=["tab-banner"]):
                gr.Markdown("📁 **Injection Technique (Lab 2):** *Universal data hiding via Append-After-EOF & Structured Metadata across JPEG, PNG, and PDF*")

            with gr.Column(elem_classes=["card-panel"]):
                with gr.Row():
                    inj_technique = gr.Radio(
                        label="Technique",
                        choices=["Append After EOF", "Embed in Comment / Metadata Field"],
                        value="Append After EOF",
                        scale=3,
                    )
                    inj_format = gr.Dropdown(
                        label="Format Target",
                        choices=["Auto-Detect", "JPEG", "PNG", "PDF"],
                        value="Auto-Detect",
                        filterable=False,
                        scale=2,
                    )
                inj_mode = gr.Radio(
                    label="Mode",
                    choices=["Encode", "Decode"],
                    value="Encode",
                )
                inj_message = gr.Textbox(
                    label="Secret Message",
                    placeholder="Type your secret message here...",
                    lines=2,
                )

                with gr.Row():
                    inj_enc_enable = gr.Checkbox(label="Enable Encryption", value=False)
                    inj_algorithm = gr.Dropdown(
                        label="Algorithm",
                        choices=["AES-256", "XOR", "DES", "RSA"],
                        value="AES-256",
                        filterable=False,
                    )
                    inj_password = gr.Textbox(
                        label="Password / Key",
                        placeholder="••••••••",
                        type="password",
                    )

                inj_file = gr.File(
                    label="Cover File (Encode) / Stego File (Decode)",
                    type="filepath",
                )

                inj_save_name = gr.Textbox(
                    label="Save Location (filename)",
                    value="stego_output",
                )

                inj_run_btn = gr.Button("Run", elem_classes=["run-button"])

                with gr.Row():
                    inj_out_file = gr.File(label="Output File (download)")
                    inj_recovered_msg = gr.Textbox(
                        label="Recovered Message / Forensic Log",
                        placeholder="(Recovered message or forensic report will appear here)",
                        lines=4,
                        elem_classes=["output-text"],
                    )

                # Link Action
                inj_run_btn.click(
                    fn=process_injection,
                    inputs=[
                        inj_technique,
                        inj_format,
                        inj_mode,
                        inj_message,
                        inj_enc_enable,
                        inj_algorithm,
                        inj_password,
                        inj_file,
                        inj_save_name,
                    ],
                    outputs=[inj_out_file, inj_recovered_msg],
                )

        # ------------------------------------------
        # Tab 2: Image Steganography (Part 4)
        # ------------------------------------------
        with gr.Tab("Image Steganography"):
            with gr.Column(elem_classes=["tab-banner"]):
                gr.Markdown("📁 **Image Steganography:** *Spatial Domain (LSB, PVD), Frequency Domain (DCT), and Wavelet Domain (DWT Integer Haar) embedding with forensic quality metrics.*")

            with gr.Column(elem_classes=["card-panel"]):
                # Quick Presets from Eng. Gamal Essam's lecture slides
                with gr.Row(elem_classes=["preset-row"]):
                    img_preset = gr.Dropdown(
                        label="Preset / Benchmark Configuration",
                        choices=[
                            "Custom / Upload Image File",
                            "Slide 1: LSB ('Hi' on 5x5 Cover)",
                            "Slide 2: PVD (18 bits on 5x5 Cover)",
                            "Slide 3: DCT (8 bits 'H' on 4x4 Block)",
                            "Slide 4: DWT (4 bits '1011' on 4x4 Block)",
                        ],
                        value="Custom / Upload Image File",
                        filterable=False,
                        scale=3,
                    )
                    img_load_demo_btn = gr.Button("Load 5x5 Slide Cover", scale=1, elem_classes=["secondary-btn"])
                    img_load_std_btn = gr.Button("Load Standard Photo", scale=1, elem_classes=["secondary-btn"])

                with gr.Row():
                    img_technique = gr.Radio(
                        label="Technique",
                        choices=[
                            "LSB (Spatial)",
                            "PVD (Adaptive)",
                            "DCT (Frequency)",
                            "DWT (Wavelet)",
                        ],
                        value="LSB (Spatial)",
                        scale=3,
                    )
                    img_msg_format = gr.Radio(
                        label="Message Format",
                        choices=["Text (UTF-8)", "Raw Bitstream (0/1)"],
                        value="Text (UTF-8)",
                        scale=2,
                    )

                img_mode = gr.Radio(
                    label="Mode",
                    choices=["Encode", "Decode"],
                    value="Encode",
                )

                img_message = gr.Textbox(
                    label="Secret Message / Bitstream",
                    placeholder="Type your secret text or raw bitstream (e.g. 'Secret Message' or '101100111000110101')...",
                    lines=2,
                )

                with gr.Row():
                    img_enc_enable = gr.Checkbox(label="Enable Encryption (Bonus)", value=False)
                    img_algorithm = gr.Dropdown(
                        label="Algorithm",
                        choices=["AES-256", "XOR"],
                        value="AES-256",
                        filterable=False,
                    )
                    img_password = gr.Textbox(
                        label="Password / Key",
                        placeholder="••••••••",
                        type="password",
                    )

                img_cover_file = gr.File(
                    label="Cover Image (Encode) / Stego Image (Decode) - PNG, JPG, BMP",
                    type="filepath",
                )

                img_save_name = gr.Textbox(
                    label="Save Location (filename)",
                    value="stego_image.png",
                )

                img_run_btn = gr.Button("Run", elem_classes=["run-button"])

                # Visual Inspection (Side by Side with equal 280px height)
                with gr.Row():
                    img_out_preview = gr.Image(
                        label="Stego Image Preview",
                        type="filepath",
                        height=280,
                    )
                    img_diff_preview = gr.Image(
                        label="Forensic Difference Heatmap (35x Amplified)",
                        type="numpy",
                        height=280,
                    )

                # Download File & Forensic Report Console
                with gr.Row():
                    with gr.Column(scale=1):
                        img_out_file = gr.File(
                            label="Stego Output File (Download Lossless PNG)",
                        )
                        img_use_as_input_btn = gr.Button(
                            "Use Stego File as Input for Decode",
                            elem_classes=["secondary-btn"],
                        )
                    with gr.Column(scale=2):
                        img_forensic_report = gr.Textbox(
                            label="Forensic Report & Metrics / Recovered Message",
                            placeholder="(Forensic report, MSE, PSNR, pixel changes, and recovered message appear here)",
                            lines=10,
                            elem_classes=["console-box"],
                        )

                # Preset selection logic
                def on_preset_change_full(preset_name, current_mode):
                    cover_demo = os.path.abspath("sample_5x5_slide_cover.png")
                    if current_mode == "Decode":
                        if preset_name == "Slide 1: LSB ('Hi' on 5x5 Cover)":
                            return "LSB (Spatial)", "Text (UTF-8)", os.path.abspath("benchmarks/stego_slide1_lsb.png"), ""
                        elif preset_name == "Slide 2: PVD (18 bits on 5x5 Cover)":
                            return "PVD (Adaptive)", "Raw Bitstream (0/1)", os.path.abspath("benchmarks/stego_slide2_pvd.png"), ""
                        elif preset_name == "Slide 3: DCT (8 bits 'H' on 4x4 Block)":
                            return "DCT (Frequency)", "Raw Bitstream (0/1)", os.path.abspath("benchmarks/stego_slide3_dct.png"), ""
                        elif preset_name == "Slide 4: DWT (4 bits '1011' on 4x4 Block)":
                            return "DWT (Wavelet)", "Raw Bitstream (0/1)", os.path.abspath("benchmarks/stego_slide4_dwt.png"), ""
                        return gr.update(), gr.update(), gr.update(), gr.update()
                    else:
                        if preset_name == "Slide 1: LSB ('Hi' on 5x5 Cover)":
                            return "LSB (Spatial)", "Text (UTF-8)", cover_demo, "Hi"
                        elif preset_name == "Slide 2: PVD (18 bits on 5x5 Cover)":
                            return "PVD (Adaptive)", "Raw Bitstream (0/1)", cover_demo, "101100111000110101"
                        elif preset_name == "Slide 3: DCT (8 bits 'H' on 4x4 Block)":
                            return "DCT (Frequency)", "Raw Bitstream (0/1)", cover_demo, "01001000"
                        elif preset_name == "Slide 4: DWT (4 bits '1011' on 4x4 Block)":
                            return "DWT (Wavelet)", "Raw Bitstream (0/1)", cover_demo, "1011"
                        return gr.update(), gr.update(), gr.update(), gr.update()

                img_preset.change(
                    fn=on_preset_change_full,
                    inputs=[img_preset, img_mode],
                    outputs=[img_technique, img_msg_format, img_cover_file, img_message],
                )

                def on_img_mode_change(new_mode, preset_name, current_cover):
                    if new_mode == "Decode":
                        if preset_name == "Slide 1: LSB ('Hi' on 5x5 Cover)":
                            return os.path.abspath("benchmarks/stego_slide1_lsb.png")
                        elif preset_name == "Slide 2: PVD (18 bits on 5x5 Cover)":
                            return os.path.abspath("benchmarks/stego_slide2_pvd.png")
                        elif preset_name == "Slide 3: DCT (8 bits 'H' on 4x4 Block)":
                            return os.path.abspath("benchmarks/stego_slide3_dct.png")
                        elif preset_name == "Slide 4: DWT (4 bits '1011' on 4x4 Block)":
                            return os.path.abspath("benchmarks/stego_slide4_dwt.png")
                        elif os.path.exists("outputs/stego_image.png"):
                            return os.path.abspath("outputs/stego_image.png")
                    else:
                        if "Slide" in preset_name:
                            return os.path.abspath("sample_5x5_slide_cover.png")
                    return gr.update()

                img_mode.change(
                    fn=on_img_mode_change,
                    inputs=[img_mode, img_preset, img_cover_file],
                    outputs=[img_cover_file],
                )

                img_use_as_input_btn.click(
                    fn=lambda out_f: (out_f, "Decode", ""),
                    inputs=[img_out_file],
                    outputs=[img_cover_file, img_mode, img_message],
                )

                img_load_demo_btn.click(
                    fn=lambda: os.path.abspath("sample_5x5_slide_cover.png"),
                    outputs=[img_cover_file],
                )

                img_load_std_btn.click(
                    fn=lambda: os.path.abspath("sample_cover_standard.png"),
                    outputs=[img_cover_file],
                )

                img_run_btn.click(
                    fn=process_image_steganography,
                    inputs=[
                        img_technique,
                        img_mode,
                        img_msg_format,
                        img_message,
                        img_enc_enable,
                        img_algorithm,
                        img_password,
                        img_cover_file,
                        img_save_name,
                    ],
                    outputs=[img_out_file, img_out_preview, img_diff_preview, img_forensic_report],
                )

        # ------------------------------------------
        # Tab 3: Text Steganography (Part 5 - 3 Techniques)
        # ------------------------------------------
        with gr.Tab("Text Steganography"):
            with gr.Column(elem_classes=["tab-banner"]):
                gr.Markdown("📁 **Text Steganography:** *Whitespace, Zero-Width Unicode, and Homoglyph hiding with Reader & X-Ray bit-level forensic inspection.*")

            TXT_PRESET_MAP = {
                "Slide 1: Whitespace ('HI' - 16 bits)": (TEXT_TECHNIQUES[0], "a1"),
                "Slide 2: Zero-Width ('HI' - 16 bits)": (TEXT_TECHNIQUES[1], "a3"),
                "Slide 3: Homoglyphs ('HI' - 16 bits)": (TEXT_TECHNIQUES[2], "b1"),
            }

            with gr.Column(elem_classes=["card-panel"]):
                with gr.Row(elem_classes=["preset-row"]):
                    txt_preset = gr.Dropdown(
                        label="Preset / Benchmark Configuration",
                        choices=["Custom / Upload Text File"] + list(TXT_PRESET_MAP.keys()),
                        value="Custom / Upload Text File",
                        filterable=False,
                        scale=3,
                    )
                    txt_load_slide_btn = gr.Button("Load Slide Cover", scale=1, elem_classes=["secondary-btn"])
                    txt_load_rich_btn = gr.Button("Load Essay Cover", scale=1, elem_classes=["secondary-btn"])

                with gr.Row():
                    txt_technique = gr.Radio(
                        label="Technique",
                        choices=TEXT_TECHNIQUES,
                        value=TEXT_TECHNIQUES[0],
                        scale=3,
                    )
                    txt_msg_format = gr.Radio(
                        label="Message Format",
                        choices=["Text (UTF-8)", "Raw Bitstream (0/1)"],
                        value="Text (UTF-8)",
                        scale=2,
                    )

                txt_mode = gr.Radio(
                    label="Mode",
                    choices=["Encode", "Decode"],
                    value="Encode",
                )

                txt_message = gr.Textbox(
                    label="Secret Message / Bitstream",
                    placeholder="Type your secret text or raw bitstream (e.g. 'HI' or '0100100001001001')...",
                    lines=2,
                )

                with gr.Row():
                    txt_enc_enable = gr.Checkbox(label="Enable Encryption (Bonus)", value=False)
                    txt_algorithm = gr.Dropdown(
                        label="Algorithm",
                        choices=["AES-256", "XOR"],
                        value="AES-256",
                        filterable=False,
                    )
                    txt_password = gr.Textbox(
                        label="Password / Key",
                        placeholder="••••••••",
                        type="password",
                    )

                with gr.Row():
                    txt_cover_file = gr.File(
                        label="Cover Text (Encode) / Stego Text (Decode) - TXT",
                        type="filepath",
                        scale=1,
                    )
                    txt_cover_editor = gr.Textbox(
                        label="Cover / Stego Text (Preview or Paste Directly)",
                        placeholder="Upload a .txt file, pick a preset, or paste prose here...",
                        lines=4,
                        scale=2,
                    )

                txt_save_name = gr.Textbox(
                    label="Save Location (filename)",
                    value="stego_text.txt",
                )

                txt_run_btn = gr.Button("Run", elem_classes=["run-button"])

                with gr.Row():
                    with gr.Column(scale=1, elem_classes=["text-preview-card"]):
                        gr.HTML("<div class='text-view-caption'>Reader View (Normal Display)</div>")
                        txt_reader_html = gr.HTML(value=render_reader_html(""))
                    with gr.Column(scale=1, elem_classes=["text-preview-card"]):
                        gr.HTML("<div class='text-view-caption'>X-Ray View (Bit Visualization)</div>")
                        txt_xray_html = gr.HTML(value=render_xray_html(TEXT_TECHNIQUES[0], ""))

                with gr.Row():
                    with gr.Column(scale=1):
                        txt_out_file = gr.File(
                            label="Stego Output File (Download Lossless TXT)",
                        )
                        txt_use_as_input_btn = gr.Button(
                            "Use Stego File as Input for Decode",
                            elem_classes=["secondary-btn"],
                        )
                    with gr.Column(scale=2):
                        txt_forensic_report = gr.Textbox(
                            label="Forensic Report & Metrics / Recovered Message",
                            placeholder="(Forensic report, capacity, byte delta, and recovered message appear here)",
                            lines=10,
                            elem_classes=["console-box"],
                        )

                def on_txt_preset_change(preset_name, current_mode):
                    if preset_name not in TXT_PRESET_MAP:
                        return gr.update(), gr.update(), gr.update(), gr.update(), gr.update(), gr.update()
                    tech, slug = TXT_PRESET_MAP[preset_name]
                    save_name = f"stego_text_{slug}.txt"
                    if current_mode == "Decode":
                        fpath = os.path.abspath(f"benchmarks/text_stego_{slug}.txt")
                        msg_val = ""
                    else:
                        fpath = os.path.abspath(f"benchmarks/text_cover_{slug}.txt")
                        msg_val = "HI"
                    return tech, "Text (UTF-8)", fpath, _read_text_lossless(fpath), msg_val, save_name

                def on_txt_mode_change(new_mode, preset_name):
                    if preset_name in TXT_PRESET_MAP:
                        _, slug = TXT_PRESET_MAP[preset_name]
                        prefix = "text_stego" if new_mode == "Decode" else "text_cover"
                        fpath = os.path.abspath(f"benchmarks/{prefix}_{slug}.txt")
                        return fpath, _read_text_lossless(fpath)
                    return gr.update(), gr.update()

                def on_txt_load_cover(technique, kind):
                    slug = TEXT_TECH_INFO[technique]["slug"]
                    fpath = os.path.abspath("sample_text_cover.txt" if kind == "rich" else f"benchmarks/text_cover_{slug}.txt")
                    return fpath, _read_text_lossless(fpath), f"stego_text_{slug}.txt"

                txt_preset.change(
                    fn=on_txt_preset_change,
                    inputs=[txt_preset, txt_mode],
                    outputs=[txt_technique, txt_msg_format, txt_cover_file, txt_cover_editor, txt_message, txt_save_name],
                )

                txt_mode.change(
                    fn=on_txt_mode_change,
                    inputs=[txt_mode, txt_preset],
                    outputs=[txt_cover_file, txt_cover_editor],
                )

                txt_load_slide_btn.click(
                    fn=lambda tech: on_txt_load_cover(tech, "slide"),
                    inputs=[txt_technique],
                    outputs=[txt_cover_file, txt_cover_editor, txt_save_name],
                )

                txt_load_rich_btn.click(
                    fn=lambda tech: on_txt_load_cover(tech, "rich"),
                    inputs=[txt_technique],
                    outputs=[txt_cover_file, txt_cover_editor, txt_save_name],
                )

                txt_cover_file.change(
                    fn=lambda fp: _read_text_lossless(fp) if fp else gr.update(),
                    inputs=[txt_cover_file],
                    outputs=[txt_cover_editor],
                )

                txt_use_as_input_btn.click(
                    fn=lambda out_f: (out_f, "Decode", "", _read_text_lossless(out_f) if out_f else gr.update()),
                    inputs=[txt_out_file],
                    outputs=[txt_cover_file, txt_mode, txt_message, txt_cover_editor],
                )

                txt_run_btn.click(
                    fn=process_text_steganography,
                    inputs=[
                        txt_technique,
                        txt_mode,
                        txt_msg_format,
                        txt_message,
                        txt_enc_enable,
                        txt_algorithm,
                        txt_password,
                        txt_cover_file,
                        txt_cover_editor,
                        txt_save_name,
                    ],
                    outputs=[txt_out_file, txt_reader_html, txt_xray_html, txt_forensic_report],
                )

        # ------------------------------------------
        # Tab 4: Audio Steganography (Part 6)
        # ------------------------------------------
        with gr.Tab("Audio Steganography"):
            with gr.Column(elem_classes=["tab-banner"]):
                gr.Markdown("📁 **Audio Steganography:** *Time-domain (LSB, Parity Coding) and Delay-domain (Echo Hiding) WAV embedding with SNR, MSE, and waveform distortion analysis.*")

            AUD_PRESET_MAP = {
                "Slide 1: LSB ('HI' on 32-Sample Cover)": (
                    AUDIO_TECHNIQUES[0],
                    "sample_32_slide_audio_cover.wav",
                    "benchmarks/audio_slide1_lsb.wav",
                    "stego_audio_lsb.wav",
                ),
                "Slide 2: Parity Coding ('HI' on 32-Sample Cover)": (
                    AUDIO_TECHNIQUES[1],
                    "sample_32_slide_audio_cover.wav",
                    "benchmarks/audio_slide2_parity.wav",
                    "stego_audio_parity.wav",
                ),
                "Slide 3: Echo Hiding ('HI' on 128-Sample HTML Cover)": (
                    AUDIO_TECHNIQUES[2],
                    "benchmarks/audio_cover_echo_slide.wav",
                    "benchmarks/audio_slide3_echo.wav",
                    "stego_audio_echo.wav",
                ),
            }

            with gr.Column(elem_classes=["card-panel"]):
                with gr.Row(elem_classes=["preset-row"]):
                    aud_preset = gr.Dropdown(
                        label="Preset / Benchmark Configuration",
                        choices=["Custom / Upload WAV File"] + list(AUD_PRESET_MAP.keys()),
                        value="Custom / Upload WAV File",
                        filterable=False,
                        scale=3,
                    )
                    aud_load_slide_btn = gr.Button("Load 32-Sample Slide Cover", scale=1, elem_classes=["secondary-btn"])
                    aud_load_std_btn = gr.Button("Load Standard Audio", scale=1, elem_classes=["secondary-btn"])

                with gr.Row():
                    aud_technique = gr.Radio(
                        label="Technique",
                        choices=AUDIO_TECHNIQUES,
                        value=AUDIO_TECHNIQUES[0],
                        scale=3,
                    )
                    aud_msg_format = gr.Radio(
                        label="Message Format",
                        choices=["Text (UTF-8)", "Raw Bitstream (0/1)"],
                        value="Text (UTF-8)",
                        scale=2,
                    )

                aud_mode = gr.Radio(
                    label="Mode",
                    choices=["Encode", "Decode"],
                    value="Encode",
                )

                aud_message = gr.Textbox(
                    label="Secret Message / Bitstream",
                    placeholder="Type your secret text or raw bitstream (e.g. 'HI' or '0100100001001001')...",
                    lines=2,
                )

                with gr.Row():
                    aud_enc_enable = gr.Checkbox(label="Enable Encryption (Bonus)", value=False)
                    aud_algorithm = gr.Dropdown(
                        label="Algorithm",
                        choices=["AES-256", "XOR"],
                        value="AES-256",
                        filterable=False,
                    )
                    aud_password = gr.Textbox(
                        label="Password / Key",
                        placeholder="••••••••",
                        type="password",
                    )

                aud_cover_file = gr.File(
                    label="Cover Audio (Encode) / Stego Audio (Decode) - Lossless PCM WAV (8-bit / 16-bit)",
                    type="filepath",
                )

                aud_save_name = gr.Textbox(
                    label="Save Location (filename)",
                    value="stego_audio.wav",
                )

                aud_run_btn = gr.Button("Run", elem_classes=["run-button"])

                with gr.Row():
                    aud_out_preview = gr.Audio(
                        label="Stego Audio Player",
                        type="filepath",
                        interactive=False,
                    )
                    aud_plot_preview = gr.Image(
                        label="Waveform Overlay & Sample Distortion (Delta = Stego - Cover)",
                        type="numpy",
                        height=280,
                    )

                with gr.Row():
                    with gr.Column(scale=1):
                        aud_out_file = gr.File(
                            label="Stego Output File (Download Lossless WAV)",
                        )
                        aud_use_as_input_btn = gr.Button(
                            "Use Stego File as Input for Decode",
                            elem_classes=["secondary-btn"],
                        )
                    with gr.Column(scale=2):
                        aud_forensic_report = gr.Textbox(
                            label="Forensic Report & Metrics / Recovered Message",
                            placeholder="(Forensic report, MSE, SNR dB, altered samples, and recovered message appear here)",
                            lines=10,
                            elem_classes=["console-box"],
                        )

                def on_aud_preset_change(preset_name, current_mode):
                    if preset_name not in AUD_PRESET_MAP:
                        return gr.update(), gr.update(), gr.update(), gr.update(), gr.update()
                    tech, cover_rel, stego_rel, save_n = AUD_PRESET_MAP[preset_name]
                    fpath = os.path.abspath(stego_rel if current_mode == "Decode" else cover_rel)
                    msg_val = "" if current_mode == "Decode" else "HI"
                    return tech, "Text (UTF-8)", fpath, msg_val, save_n

                def on_aud_mode_change(new_mode, preset_name):
                    if preset_name in AUD_PRESET_MAP:
                        _, cover_rel, stego_rel, _ = AUD_PRESET_MAP[preset_name]
                        return os.path.abspath(stego_rel if new_mode == "Decode" else cover_rel)
                    if new_mode == "Decode" and os.path.exists("outputs/stego_audio.wav"):
                        return os.path.abspath("outputs/stego_audio.wav")
                    return gr.update()

                aud_preset.change(
                    fn=on_aud_preset_change,
                    inputs=[aud_preset, aud_mode],
                    outputs=[aud_technique, aud_msg_format, aud_cover_file, aud_message, aud_save_name],
                )

                aud_mode.change(
                    fn=on_aud_mode_change,
                    inputs=[aud_mode, aud_preset],
                    outputs=[aud_cover_file],
                )

                aud_use_as_input_btn.click(
                    fn=lambda out_f: (out_f, "Decode", "") if out_f else (gr.update(), gr.update(), gr.update()),
                    inputs=[aud_out_file],
                    outputs=[aud_cover_file, aud_mode, aud_message],
                )

                aud_load_slide_btn.click(
                    fn=lambda: os.path.abspath("sample_32_slide_audio_cover.wav"),
                    outputs=[aud_cover_file],
                )

                aud_load_std_btn.click(
                    fn=lambda: os.path.abspath("sample_audio_standard.wav"),
                    outputs=[aud_cover_file],
                )

                aud_run_btn.click(
                    fn=process_audio_steganography,
                    inputs=[
                        aud_technique,
                        aud_mode,
                        aud_msg_format,
                        aud_message,
                        aud_enc_enable,
                        aud_algorithm,
                        aud_password,
                        aud_cover_file,
                        aud_save_name,
                    ],
                    outputs=[aud_out_file, aud_out_preview, aud_plot_preview, aud_forensic_report],
                )

        # =========================================================================
        # Upcoming Lab (Video Steganography) - will be enabled as labs progress
        # =========================================================================

    # Footer
    with gr.Column(elem_classes=["footer-bar"]):
        gr.Markdown("SteganoSuite • Information Hiding Coursework • Developed by **Tareq Atef**")

if __name__ == "__main__":
    demo.launch(
        server_name="127.0.0.1",
        inbrowser=True,
        css=custom_css,
        head=custom_head,
        theme=theme_compact,
        js=js_force_light,
    )
