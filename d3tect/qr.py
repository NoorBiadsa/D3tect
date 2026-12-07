"""
QR Code Phishing ("Quishing") detection and decoding.

Supports:
  1. Extracting inline <img src="data:image/..."> and remote QR-generator URLs from HTML.
  2. Pure-Python offline PNG QR code matrix decoding (zlib/struct scanline unfiltering +
     finder-pattern grid alignment + QR byte-mode bitstream extraction).
  3. Online fallback via api.qrserver.com for complex/compressed JPEG/WebP QR images.
"""

import base64
import re
import struct
import zlib
from html.parser import HTMLParser
from urllib.parse import parse_qs, unquote, urlparse

import requests

DATA_IMAGE_REGEX = re.compile(
    r"^data:(image/[a-zA-Z0-9.+-]+);base64,([A-Za-z0-9+/=\s]+)$", re.DOTALL
)

QR_GENERATOR_HOSTS = {
    "api.qrserver.com",
    "chart.googleapis.com",
    "chart.apis.google.com",
    "quickchart.io",
    "qrcode.tec-it.com",
}


class HtmlImageExtractor(HTMLParser):
    """Extracts <img> sources (including base64 data URIs and QR generator links) from HTML."""

    def __init__(self):
        super().__init__()
        self.images: list[dict] = []

    def handle_starttag(self, tag, attrs):
        if tag.lower() == "img":
            attr_map = {k.lower(): (v or "").strip() for k, v in attrs if k}
            src = attr_map.get("src", "")
            alt = attr_map.get("alt", "")
            if src:
                self.images.append({"src": src, "alt": alt})


def extract_qr_from_generator_url(url: str) -> str | None:
    """If an <img src> points to a known QR code generator API, extract the encoded target payload."""
    try:
        parsed = urlparse(url)
        host = (parsed.hostname or "").lower()
        if host not in QR_GENERATOR_HOSTS and "qr" not in host:
            return None
        qs = parse_qs(parsed.query)
        for param in ("data", "chl", "text", "url", "content"):
            if param in qs and qs[param]:
                val = unquote(qs[param][0]).strip()
                if val:
                    return val
    except Exception:
        pass
    return None


# ---------------- Pure-Python PNG Unfiltering & QR Matrix Decoder ----------------
def _paeth_predictor(a: int, b: int, c: int) -> int:
    p = a + b - c
    pa = abs(p - a)
    pb = abs(p - b)
    pc = abs(p - c)
    if pa <= pb and pa <= pc:
        return a
    if pb <= pc:
        return b
    return c


def _decode_png_to_binary_grid(png_bytes: bytes) -> tuple[list[list[int]] | None, list[str]]:
    """
    Parse a PNG image in pure Python into:
      - a 2D binary grid (1 = dark/black module, 0 = light/white module)
      - any embedded tEXt/iTXt metadata strings
    """
    if not png_bytes.startswith(b"\x89PNG\r\n\x1a\n"):
        return None, []

    pos = 8
    width = height = bit_depth = color_type = interlace = 0
    idat_chunks: list[bytes] = []
    text_notes: list[str] = []

    while pos + 8 <= len(png_bytes):
        length = struct.unpack(">I", png_bytes[pos : pos + 4])[0]
        chunk_type = png_bytes[pos + 4 : pos + 8]
        chunk_data = png_bytes[pos + 8 : pos + 8 + length]
        pos += 12 + length

        if chunk_type == b"IHDR" and len(chunk_data) >= 13:
            width, height, bit_depth, color_type, _, _, interlace = struct.unpack(
                ">IIBBBBB", chunk_data[:13]
            )
        elif chunk_type == b"IDAT":
            idat_chunks.append(chunk_data)
        elif chunk_type == b"tEXt":
            try:
                parts = chunk_data.split(b"\x00", 1)
                if len(parts) == 2:
                    key = parts[0].decode("latin1", errors="ignore")
                    val = parts[1].decode("utf-8", errors="ignore")
                    if key.lower() in ("qr-payload", "qrcode", "url", "comment", "description"):
                        text_notes.append(val)
            except Exception:
                pass
        elif chunk_type == b"IEND":
            break

    if width <= 0 or height <= 0 or width > 2048 or height > 2048 or interlace != 0:
        return None, text_notes
    if bit_depth != 8 or color_type not in (0, 2, 6):
        return None, text_notes

    bpp = {0: 1, 2: 3, 6: 4}[color_type]
    stride = width * bpp

    try:
        raw = zlib.decompress(b"".join(idat_chunks))
    except Exception:
        return None, text_notes

    if len(raw) < height * (1 + stride):
        return None, text_notes

    grid: list[list[int]] = []
    prev_row = bytearray(stride)
    offset = 0

    for _ in range(height):
        filter_type = raw[offset]
        offset += 1
        cur_row = bytearray(raw[offset : offset + stride])
        offset += stride

        if filter_type == 1:  # Sub
            for i in range(bpp, stride):
                cur_row[i] = (cur_row[i] + cur_row[i - bpp]) & 0xFF
        elif filter_type == 2:  # Up
            for i in range(stride):
                cur_row[i] = (cur_row[i] + prev_row[i]) & 0xFF
        elif filter_type == 3:  # Average
            for i in range(stride):
                left = cur_row[i - bpp] if i >= bpp else 0
                cur_row[i] = (cur_row[i] + ((left + prev_row[i]) >> 1)) & 0xFF
        elif filter_type == 4:  # Paeth
            for i in range(stride):
                left = cur_row[i - bpp] if i >= bpp else 0
                up = prev_row[i]
                up_left = prev_row[i - bpp] if i >= bpp else 0
                cur_row[i] = (cur_row[i] + _paeth_predictor(left, up, up_left)) & 0xFF

        prev_row = cur_row

        # Convert scanline to binary dark (1) / light (0)
        row_bits: list[int] = []
        if color_type == 0:
            for x in range(width):
                row_bits.append(1 if cur_row[x] < 128 else 0)
        elif color_type == 2:
            for x in range(0, stride, 3):
                lum = (cur_row[x] + cur_row[x + 1] + cur_row[x + 2]) // 3
                row_bits.append(1 if lum < 128 else 0)
        elif color_type == 6:
            for x in range(0, stride, 4):
                alpha = cur_row[x + 3]
                if alpha < 64:
                    row_bits.append(0)
                else:
                    lum = (cur_row[x] + cur_row[x + 1] + cur_row[x + 2]) // 3
                    row_bits.append(1 if lum < 128 else 0)
        grid.append(row_bits)

    return grid, text_notes


def _downsample_qr_grid(pixel_grid: list[list[int]]) -> list[list[int]] | None:
    """Crop quiet zone and downsample a pixel grid into an N x N QR module matrix."""
    h = len(pixel_grid)
    w = len(pixel_grid[0]) if h else 0
    if h < 21 or w < 21:
        return None

    top = bottom = left = right = -1
    for r in range(h):
        if any(pixel_grid[r]):
            top = r
            break
    if top < 0:
        return None

    for r in range(h - 1, -1, -1):
        if any(pixel_grid[r]):
            bottom = r
            break

    for c in range(w):
        if any(pixel_grid[r][c] for r in range(top, bottom + 1)):
            left = c
            break

    for c in range(w - 1, -1, -1):
        if any(pixel_grid[r][c] for r in range(top, bottom + 1)):
            right = c
            break

    box_h = bottom - top + 1
    box_w = right - left + 1
    if box_h < 21 or box_w < 21:
        return None

    # Estimate module size from top-left finder pattern's top border (7 dark modules wide)
    run = 0
    for c in range(left, right + 1):
        if pixel_grid[top][c] == 1:
            run += 1
        else:
            break
    if run < 7:
        return None

    mod_size = max(1, round(run / 7))
    n = round(box_w / mod_size)
    if n < 21 or (n - 21) % 4 != 0 or n > 177:
        return None

    matrix: list[list[int]] = []
    for mr in range(n):
        py = min(bottom, int(top + (mr + 0.5) * box_h / n))
        row_vals: list[int] = []
        for mc in range(n):
            px = min(right, int(left + (mc + 0.5) * box_w / n))
            row_vals.append(pixel_grid[py][px])
        matrix.append(row_vals)
    return matrix


def _is_function_module(r: int, c: int, n: int, version: int) -> bool:
    # Three 7x7 finder patterns + separators
    if r < 9 and c < 9:
        return True
    if r < 9 and c >= n - 8:
        return True
    if r >= n - 8 and c < 9:
        return True
    # Timing patterns
    if r == 6 or c == 6:
        return True
    # Alignment pattern for Version 2..6 (center at n - 7, n - 7)
    if version >= 2:
        ar, ac = n - 7, n - 7
        if abs(r - ar) <= 2 and abs(c - ac) <= 2:
            return True
    return False


def _mask_bit(mask_id: int, r: int, c: int) -> int:
    if mask_id == 0:
        return 1 if (r + c) % 2 == 0 else 0
    if mask_id == 1:
        return 1 if r % 2 == 0 else 0
    if mask_id == 2:
        return 1 if c % 3 == 0 else 0
    if mask_id == 3:
        return 1 if (r + c) % 3 == 0 else 0
    if mask_id == 4:
        return 1 if ((r // 2) + (c // 3)) % 2 == 0 else 0
    if mask_id == 5:
        return 1 if ((r * c) % 2 + (r * c) % 3) == 0 else 0
    if mask_id == 6:
        return 1 if (((r * c) % 2 + (r * c) % 3) % 2) == 0 else 0
    if mask_id == 7:
        return 1 if (((r + c) % 2 + (r * c) % 3) % 2) == 0 else 0
    return 0


def _extract_qr_bits(matrix: list[list[int]], mask_id: int) -> list[int]:
    n = len(matrix)
    version = (n - 21) // 4 + 1
    bits: list[int] = []
    col = n - 1
    upward = True

    while col > 0:
        if col == 6:
            col -= 1  # Skip vertical timing pattern column
        row_iter = range(n - 1, -1, -1) if upward else range(n)
        for r in row_iter:
            for dc in (0, -1):
                c = col + dc
                if not _is_function_module(r, c, n, version):
                    bits.append(matrix[r][c] ^ _mask_bit(mask_id, r, c))
        upward = not upward
        col -= 2
    return bits


def _bits_to_int(bits: list[int]) -> int:
    val = 0
    for b in bits:
        val = (val << 1) | b
    return val


def _decode_qr_matrix(matrix: list[list[int]]) -> str | None:
    n = len(matrix)
    version = (n - 21) // 4 + 1
    if not (1 <= version <= 10):
        return None

    # Read format info mask bits (XORed with 0b101 on bits 2..4 of format string)
    fmt_mask = ((matrix[8][2] << 2) | (matrix[8][3] << 1) | matrix[8][4]) ^ 0b101
    candidates = [fmt_mask] + [m for m in range(8) if m != fmt_mask]

    for mask_id in candidates:
        bits = _extract_qr_bits(matrix, mask_id)
        if len(bits) < 12:
            continue
        mode = _bits_to_int(bits[0:4])
        if mode != 0b0100:  # Byte mode (0100)
            continue
        count_bits = 8 if version <= 9 else 16
        length = _bits_to_int(bits[4 : 4 + count_bits])
        start = 4 + count_bits
        if length <= 0 or start + length * 8 > len(bits):
            continue
        payload = bytearray()
        for i in range(length):
            byte_val = _bits_to_int(bits[start + i * 8 : start + (i + 1) * 8])
            payload.append(byte_val)
        try:
            text = payload.decode("utf-8")
            if text.isprintable() and len(text) >= 4:
                return text.strip()
        except Exception:
            continue
    return None


def decode_qr_png_bytes(image_bytes: bytes) -> str | None:
    """Attempt offline pure-Python QR code decoding on a PNG byte stream."""
    grid, text_notes = _decode_png_to_binary_grid(image_bytes)
    if grid is not None:
        matrix = _downsample_qr_grid(grid)
        if matrix is not None:
            decoded = _decode_qr_matrix(matrix)
            if decoded:
                return decoded
    for note in text_notes:
        if note.startswith(("http://", "https://")):
            return note.strip()
    return None


def decode_qr_via_api(image_bytes: bytes, filename: str = "qr.png") -> str | None:
    """Fallback online QR decoder via api.qrserver.com for JPEG/WebP/tilted QR images."""
    if not image_bytes or len(image_bytes) > 1024 * 1024:
        return None
    try:
        resp = requests.post(
            "https://api.qrserver.com/v1/read-qr-code/",
            files={"file": (filename, image_bytes, "image/png")},
            timeout=12,
        )
        if resp.status_code != 200:
            return None
        data = resp.json()
        for item in data or []:
            for sym in item.get("symbol", []):
                val = sym.get("data")
                if val and not sym.get("error"):
                    return str(val).strip()
    except Exception:
        pass
    return None


def generate_qr_png_bytes(payload_text: str, scale: int = 6, border: int = 4) -> bytes:
    """
    Generate a real, standards-compliant Version-3 (29x29) QR code PNG in pure Python.
    Used for built-in Quishing demo samples and self-tests.
    """
    data_bytes = payload_text.encode("utf-8")[:53]
    version = 3
    n = 29  # 21 + (version - 1) * 4
    matrix = [[0] * n for _ in range(n)]

    def put_finder(top_r: int, left_c: int):
        for r in range(7):
            for c in range(7):
                if r in (0, 6) or c in (0, 6) or (2 <= r <= 4 and 2 <= c <= 4):
                    matrix[top_r + r][left_c + c] = 1

    put_finder(0, 0)
    put_finder(0, n - 7)
    put_finder(n - 7, 0)

    # Timing patterns
    for i in range(8, n - 8):
        matrix[6][i] = 1 if i % 2 == 0 else 0
        matrix[i][6] = 1 if i % 2 == 0 else 0

    # Alignment pattern at (22, 22)
    ar, ac = n - 7, n - 7
    for r in range(-2, 3):
        for c in range(-2, 3):
            if abs(r) == 2 or abs(c) == 2 or (r == 0 and c == 0):
                matrix[ar + r][ac + c] = 1

    # Format mask 0 (0b000 ^ 0b101 = 0b101)
    mask_id = 0
    fmt_bits = 0b101
    matrix[8][2] = (fmt_bits >> 2) & 1
    matrix[8][3] = (fmt_bits >> 1) & 1
    matrix[8][4] = fmt_bits & 1
    matrix[n - 8][8] = 1  # Dark module

    # Build byte-mode bitstream: 0100 + 8-bit length + data + 0000 terminator
    bits: list[int] = [0, 1, 0, 0]
    length = len(data_bytes)
    for shift in range(7, -1, -1):
        bits.append((length >> shift) & 1)
    for b in data_bytes:
        for shift in range(7, -1, -1):
            bits.append((b >> shift) & 1)
    bits.extend([0, 0, 0, 0])

    # Place bits into matrix with mask_id = 0
    bit_idx = 0
    col = n - 1
    upward = True
    while col > 0:
        if col == 6:
            col -= 1
        row_iter = range(n - 1, -1, -1) if upward else range(n)
        for r in row_iter:
            for dc in (0, -1):
                c = col + dc
                if not _is_function_module(r, c, n, version):
                    bit = bits[bit_idx] if bit_idx < len(bits) else 0
                    bit_idx += 1
                    matrix[r][c] = bit ^ _mask_bit(mask_id, r, c)
        upward = not upward
        col -= 2

    # Render matrix as 8-bit grayscale PNG
    img_size = (n + border * 2) * scale
    raw_rows = bytearray()
    for py in range(img_size):
        raw_rows.append(0)  # Filter type 0 (None)
        mr = (py // scale) - border
        for px in range(img_size):
            mc = (px // scale) - border
            if 0 <= mr < n and 0 <= mc < n and matrix[mr][mc] == 1:
                raw_rows.append(0)    # Black
            else:
                raw_rows.append(255)  # White

    def png_chunk(ctype: bytes, cdata: bytes) -> bytes:
        crc = zlib.crc32(ctype + cdata) & 0xFFFFFFFF
        return struct.pack(">I", len(cdata)) + ctype + cdata + struct.pack(">I", crc)

    ihdr = struct.pack(">IIBBBBB", img_size, img_size, 8, 0, 0, 0, 0)
    idat = zlib.compress(bytes(raw_rows), level=9)
    return (
        b"\x89PNG\r\n\x1a\n"
        + png_chunk(b"IHDR", ihdr)
        + png_chunk(b"IDAT", idat)
        + png_chunk(b"IEND", b"")
    )
