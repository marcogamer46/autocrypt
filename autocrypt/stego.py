"""Image/file steganography and binary-artifact solvers.

Images, appended archives, LSB-encoded text and QR codes are all handled
here. Each solver degrades gracefully (returns nothing) if an optional
dependency (Pillow / numpy / opencv) isn't installed.
"""
from __future__ import annotations

import io
import re
import struct
import zlib

from autocrypt.core import solver
from autocrypt.scoring import assess
import autocrypt.filetypes as filetypes

try:
    from PIL import Image, ExifTags
except ImportError:
    Image = None
try:
    import numpy as _np
except ImportError:
    _np = None
try:
    import cv2 as _cv2
except ImportError:
    _cv2 = None

_FLAG_HINT = re.compile(rb"[A-Za-z0-9_]{2,20}\{[^{}]{1,300}\}")


def _emit(ctx, plain, method, params=None, score=None):
    params = params or {}
    if score is None:
        score, _ = assess(plain)
    yield plain, method, params, score


# --------------------------------------------------------- EXIF/metadata ---
@solver("image-metadata", lambda fp: .5 if fp.get("filetype") in filetypes.IMAGE_TYPES else 0.0)
def solve_metadata(data, ctx):
    if Image is None:
        return
    try:
        im = Image.open(io.BytesIO(data))
        im.load()
    except Exception:
        return
    notes = []
    info_text = " | ".join(f"{k}={v}" for k, v in im.info.items()
                            if isinstance(v, (str, bytes, int, float)) and k != "exif")[:800]
    if info_text:
        notes.append(f"Image metadata: {info_text}")
    try:
        exif = im.getexif()
        if exif:
            pairs = []
            for tag_id, value in exif.items():
                name = ExifTags.TAGS.get(tag_id, str(tag_id))
                pairs.append(f"{name}={value}")
            if pairs:
                notes.append("EXIF: " + ", ".join(pairs)[:800])
    except Exception:
        pass
    if not notes:
        return
    blob = " | ".join(notes)
    ctx.findings.append(blob[:500])
    match = _FLAG_HINT.search(blob.encode("utf-8", "replace"))
    if match:
        yield from _emit(ctx, match.group(0), "image metadata (flag-like string)")


# -------------------------------------------------- appended/carved data ---
def _png_end(data):
    if not data.startswith(b"\x89PNG\r\n\x1a\n"):
        return None
    pos = 8
    while pos + 8 <= len(data):
        length = int.from_bytes(data[pos:pos + 4], "big")
        kind = data[pos + 4:pos + 8]
        pos += 8 + length + 4  # length + type + data + crc
        if kind == b"IEND":
            return pos
    return None


def _jpeg_end(data):
    if not data.startswith(b"\xff\xd8"):
        return None
    marker = data.rfind(b"\xff\xd9")
    return marker + 2 if marker != -1 else None


@solver("appended-data", lambda fp: .6 if fp.get("filetype") in
        (filetypes.IMAGE_TYPES | {"GIF image"}) and fp["length"] > 200 else 0.0)
def solve_appended(data, ctx):
    if ctx.depth > 0:
        return
    end = None
    ft = filetypes.detect_filetype(data)
    if ft == "PNG image":
        end = _png_end(data)
    elif ft == "JPEG image":
        end = _jpeg_end(data)
    if end is None or end >= len(data):
        return
    tail = data[end:]
    if len(tail.strip(b"\x00\r\n")) < 4:
        return
    ctx.findings.append(f"{len(tail)} bytes appended after the end of the {ft} "
                         f"(offset {end}); treating them as hidden data.")
    yield from _emit(ctx, tail, "appended data", {"offset": end})


@solver("carved-file", lambda fp: .45 if fp["length"] > 64 else 0.0)
def solve_carve(data, ctx):
    if ctx.depth > 0 or len(data) > 25_000_000:
        return
    found = 0
    for sig, label in filetypes.EMBEDDED:
        offset = data.find(sig, 8)  # skip the file's own header at offset 0
        if offset <= 0:
            continue
        found += 1
        if found > 4:
            break
        carved = data[offset:]
        ctx.findings.append(f"Found a {label} signature at offset {offset}; carved {len(carved)} "
                             "trailing bytes as a possible hidden file.")
        yield from _emit(ctx, carved, "carved file", {"type": label, "offset": offset}, score=.3)


# ---------------------------------------------------------------- LSB ------
def _lsb_extract_np(arr, channels, plane):
    bits = ((arr[..., channels] >> plane) & 1).reshape(-1)
    nbytes = min(len(bits) // 8, 60_000)
    if nbytes < 1:
        return b""
    return _np.packbits(bits[:nbytes * 8]).tobytes()


def _lsb_extract_plain(pixels, channels, plane):
    bits = []
    for px in pixels:
        for c in channels:
            bits.append((px[c] >> plane) & 1)
    nbytes = min(len(bits) // 8, 60_000)
    if nbytes < 1:
        return b""
    out = bytearray()
    for i in range(nbytes):
        v = 0
        for j in range(8):
            v = (v << 1) | bits[i * 8 + j]
        out.append(v)
    return bytes(out)


_channel_combos = (
    ("RGB", [0, 1, 2]),
    ("R", [0]),
    ("G", [1]),
    ("B", [2]),
)


def _paeth_predictor(a, b, c):
    p = a + b - c
    pa = abs(p - a)
    pb = abs(p - b)
    pc = abs(p - c)
    if pa <= pb and pa <= pc:
        return a
    if pb <= pc:
        return b
    return c


def _decode_png_rgb(data):
    """Pure-stdlib 8-bit PNG -> list of (R, G, B) pixel tuples.

    Supports color types 0 (L), 2 (RGB), 3 (indexed PLTE), 4 (LA), and 6 (RGBA)
    across all 5 PNG scanline filters (None, Sub, Up, Average, Paeth) so LSB
    steganography works even when Pillow/numpy are not installed.
    """
    if len(data) < 24 or data[:8] != b"\x89PNG\r\n\x1a\n":
        return None
    pos = 8
    width = height = bit_depth = color_type = interlace = None
    palette = None
    idat_parts = []
    while pos + 8 <= len(data):
        length = struct.unpack(">I", data[pos:pos + 4])[0]
        ctype = data[pos + 4:pos + 8]
        chunk_end = pos + 8 + length
        if chunk_end > len(data):
            return None
        chunk = data[pos + 8:chunk_end]
        pos = chunk_end + 4  # skip CRC
        if ctype == b"IHDR" and length >= 13:
            width, height, bit_depth, color_type, comp, filt, interlace = struct.unpack(
                ">IIBBBBB", chunk[:13])
            if comp != 0 or filt != 0 or interlace != 0 or bit_depth != 8:
                return None
            if width <= 0 or height <= 0 or width * height > 16_000_000:
                return None
        elif ctype == b"PLTE":
            palette = [(chunk[i], chunk[i + 1], chunk[i + 2])
                       for i in range(0, len(chunk) - 2, 3)]
        elif ctype == b"IDAT":
            idat_parts.append(chunk)
        elif ctype == b"IEND":
            break
    if width is None or not idat_parts:
        return None
    bpp_map = {0: 1, 2: 3, 3: 1, 4: 2, 6: 4}
    bpp = bpp_map.get(color_type)
    if bpp is None:
        return None
    stride = width * bpp
    expected = height * (1 + stride)
    if expected > 64_000_000:
        return None
    try:
        dec = zlib.decompressobj()
        raw = dec.decompress(b"".join(idat_parts), expected + 1)
    except zlib.error:
        return None
    if len(raw) < expected:
        return None
    rows = []
    prev = bytearray(stride)
    off = 0
    for _ in range(height):
        ftype = raw[off]
        off += 1
        cur = bytearray(raw[off:off + stride])
        off += stride
        if ftype == 1:  # Sub
            for i in range(bpp, stride):
                cur[i] = (cur[i] + cur[i - bpp]) & 0xFF
        elif ftype == 2:  # Up
            for i in range(stride):
                cur[i] = (cur[i] + prev[i]) & 0xFF
        elif ftype == 3:  # Average
            for i in range(stride):
                left = cur[i - bpp] if i >= bpp else 0
                cur[i] = (cur[i] + ((left + prev[i]) >> 1)) & 0xFF
        elif ftype == 4:  # Paeth
            for i in range(stride):
                left = cur[i - bpp] if i >= bpp else 0
                up_left = prev[i - bpp] if i >= bpp else 0
                cur[i] = (cur[i] + _paeth_predictor(left, prev[i], up_left)) & 0xFF
        elif ftype != 0:
            return None
        rows.append(cur)
        prev = cur
    pixels = []
    if color_type == 2:  # RGB
        for row in rows:
            for i in range(0, stride, 3):
                pixels.append((row[i], row[i + 1], row[i + 2]))
    elif color_type == 6:  # RGBA
        for row in rows:
            for i in range(0, stride, 4):
                pixels.append((row[i], row[i + 1], row[i + 2]))
    elif color_type == 0:  # Grayscale
        for row in rows:
            for v in row:
                pixels.append((v, v, v))
    elif color_type == 4:  # Grayscale+Alpha
        for row in rows:
            for i in range(0, stride, 2):
                v = row[i]
                pixels.append((v, v, v))
    elif color_type == 3:  # Indexed PLTE
        if not palette:
            return None
        plen = len(palette)
        for row in rows:
            for idx in row:
                pixels.append(palette[idx] if idx < plen else (0, 0, 0))
    return pixels


@solver("lsb-steganography", lambda fp: .5 if fp.get("filetype") == "PNG image" else 0.0)
def solve_lsb(data, ctx):
    arr = None
    pixels = None
    if Image is not None:
        try:
            im = Image.open(io.BytesIO(data)).convert("RGB")
            if _np is not None:
                try:
                    arr = _np.array(im)
                except Exception:
                    arr = None
            if arr is None:
                pixels = list(im.getdata())
        except Exception:
            arr = None
            pixels = None
    if arr is None and not pixels:
        pixels = _decode_png_rgb(data)
    if arr is None and not pixels:
        return
    best = None
    for chname, chans in _channel_combos:
        for plane in range(8):
            if ctx.expired():
                return
            try:
                if arr is not None:
                    raw = _lsb_extract_np(arr, chans, plane)
                else:
                    raw = _lsb_extract_plain(pixels, chans, plane)
            except Exception:
                continue
            if not raw:
                continue
            label = f"{chname} bit {plane}"
            match = _FLAG_HINT.search(raw)
            if match:
                yield from _emit(ctx, match.group(0), "LSB steganography",
                                 {"channel": chname, "plane": plane}, score=.9)
                continue
            cut = raw.find(b"\x00")
            text = raw[:cut] if cut > 4 else raw
            score, _ = assess(text)
            if best is None or score > best[0]:
                best = (score, text, label)
    if best and best[0] >= .3:
        score, text, label = best
        yield from _emit(ctx, text, "LSB steganography", {"channel": label}, score=score)


# -------------------------------------------------------------- WAV LSB ---
def _wav_data(data):
    if data[:4] != b"RIFF" or data[8:12] != b"WAVE":
        return None
    pos = 12
    bps = None
    channels = None
    while pos + 8 <= len(data):
        size = int.from_bytes(data[pos + 4:pos + 8], "little")
        if data[pos:pos + 4] == b"fmt ":
            fmt = data[pos + 8:pos + 8 + size]
            if len(fmt) >= 16:
                bps = int.from_bytes(fmt[14:16], "little")
                channels = int.from_bytes(fmt[2:4], "little")
        elif data[pos:pos + 4] == b"data":
            # Without a fmt chunk we cannot know bit depth / channels -> bail.
            if bps is None or channels is None:
                return None
            return data[pos + 8:pos + 8 + size], bps, channels
        pos += 8 + size + (size & 1)
    return None


@solver("wav-lsb", lambda fp: .5 if fp.get("filetype") == "WAV audio" or
        (fp["length"] > 44 and fp.get("_head", b"")[:4] == b"RIFF" and fp.get("_head", b"")[8:12] == b"WAVE") else 0.0)
def solve_wav_lsb(data, ctx):
    parsed = _wav_data(data)
    if parsed is None:
        return
    raw, bps, channels = parsed
    if raw is None or not channels:
        return
    step = bps // 8
    samples = []
    for i in range(0, len(raw) - step + 1, step):
        samples.append(int.from_bytes(raw[i:i + step], "little", signed=(bps == 16)))
    best = None
    for plane in range(8):
        if ctx.expired():
            break
        bits = []
        for s in samples:
            bits.append((s >> plane) & 1)
        nbytes = len(bits) // 8
        if nbytes < 4:
            continue
        out = bytearray()
        for j in range(nbytes):
            v = 0
            for k in range(8):
                v = (v << 1) | bits[j * 8 + k]
            out.append(v)
        raw_out = bytes(out)
        match = _FLAG_HINT.search(raw_out)
        if match:
            yield from _emit(ctx, match.group(0), "WAV LSB", {"plane": plane}, score=.9)
            continue
        cut = raw_out.find(b"\x00")
        text = raw_out[:cut] if cut > 4 else raw_out
        score, _ = assess(text)
        if best is None or score > best[0]:
            best = (score, text, plane)
    if best and best[0] >= .3:
        score, text, plane = best
        yield from _emit(ctx, text, "WAV LSB", {"plane": plane}, score=score)


# -------------------------------------------------------------- QR code ----
@solver("qr-code", lambda fp: .6 if fp.get("filetype") in filetypes.IMAGE_TYPES else 0.0)
def solve_qr(data, ctx):
    if _cv2 is None or _np is None:
        return
    try:
        arr = _np.frombuffer(data, dtype=_np.uint8)
        img = _cv2.imdecode(arr, _cv2.IMREAD_COLOR)
    except Exception:
        return
    if img is None:
        return
    try:
        detector = _cv2.QRCodeDetector()
    except Exception:
        return
    results = []
    try:
        ok, texts, *_rest = detector.detectAndDecodeMulti(img)
        if ok:
            results = [t for t in texts if t]
    except Exception:
        pass
    if not results:
        try:
            text, *_ = detector.detectAndDecode(img)
            results = [text] if text else []
        except Exception:
            results = []
    for text in results:
        yield from _emit(ctx, text.encode("utf-8", "replace"), "QR code", score=.9)


# -------------------------------------------------------- printable strings
@solver("binary-strings", lambda fp: .3 if fp["charset"] in ("binary", "mixed")
        and fp["length"] > 64 else 0.0)
def solve_strings(data, ctx):
    if ctx.depth > 0 or len(data) > 10_000_000:
        return
    found = _FLAG_HINT.findall(data)
    for match in dict.fromkeys(found[:5]):
        yield from _emit(ctx, match, "printable strings (flag-like)", score=.9)
    if not found:
        runs = re.findall(rb"[\x20-\x7e]{6,}", data)
        if runs:
            ctx.findings.append(f"{len(runs)} printable strings of 6+ chars found in the binary "
                                 f"(longest: {max(runs, key=len)[:80]!r}).")
