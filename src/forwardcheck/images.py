"""Look inside images for things that should not be there.

Structure checks (JPEG/PNG) need no dependencies. The LSB steganography test
needs Pillow and only runs on lossless images (PNG, BMP), because JPEG
compression destroys that kind of hiding anyway.
"""

from __future__ import annotations

import io
import math
import re
import struct
import zlib

from .report import Report

# Embedded things that make a hidden payload dangerous rather than just odd.
PAYLOAD_SIGS = [
    (re.compile(rb"PK\x03\x04[\x0a-\x3f]\x00"), "a zip archive or Android app"),
    (re.compile(rb"dex\n0[0-9]{2}\x00"), "Android app code (dex)"),
    (re.compile(rb"\x7fELF[\x01\x02][\x01\x02]\x01"), "a Linux/Android program (ELF)"),
    (re.compile(rb"MZ.{58}", re.S), "a Windows program"),
    (re.compile(rb"%PDF-1\.[0-7]"), "a PDF document"),
    (re.compile(rb"Rar!\x1a\x07"), "a RAR archive"),
    (re.compile(rb"7z\xbc\xaf\x27\x1c"), "a 7z archive"),
    (re.compile(rb"(?i)<script|powershell|eval\(|fromCharCode|cmd\.exe|/bin/sh"), "script code"),
]


def _is_pe(data: bytes, pos: int) -> bool:
    try:
        (e_lfanew,) = struct.unpack_from("<I", data, pos + 0x3C)
        return 0 < e_lfanew < 4096 and data[pos + e_lfanew : pos + e_lfanew + 4] == b"PE\x00\x00"
    except struct.error:
        return False


def find_payloads(blob: bytes) -> list[str]:
    found = []
    for rx, what in PAYLOAD_SIGS:
        for m in rx.finditer(blob):
            if what == "a Windows program" and not _is_pe(blob, m.start()):
                continue
            found.append(what)
            break
    return found


def _known_trailer(tail: bytes) -> str | None:
    """Phone cameras legitimately append data after JPEG end."""
    if tail[4:8] == b"ftyp" or b"ftypmp4" in tail[:64] or b"ftypisom" in tail[:64]:
        return "a motion-photo video (normal for many phone cameras)"
    if b"SEFH" in tail[-64:] or b"SEFT" in tail[:16] or tail.startswith(b"\x00\x00SEFT"):
        return "Samsung camera extra data (normal)"
    if b"Google" in tail[:256] or b"MotionPhoto" in tail[:512]:
        return "Google camera extra data (normal)"
    if tail.startswith(b"\xff\xd8\xff"):
        return "a second embedded picture (often a depth map or preview, usually normal)"
    return None


def _report_tail(rep: Report, fmt: str, tail: bytes) -> None:
    stripped = tail.strip(b"\x00\r\n \xff")
    if len(stripped) < 16:
        return
    payloads = find_payloads(tail)
    known = _known_trailer(tail)
    if payloads:
        rep.add("image", "critical", "A file is hidden after the picture",
                f"After the end of the {fmt} picture there are {len(tail):,} extra bytes containing {', '.join(payloads)}. "
                "Viewing the photo will not run it, but a malicious app or a trick can pull it out. Do not forward it.",
                f"{len(tail):,} bytes")
    elif known:
        rep.add("image", "info", "Extra camera data after the picture", f"Looks like {known}.", f"{len(tail):,} bytes")
    else:
        rep.add("image", "medium", "Hidden data after the picture",
                f"{len(tail):,} bytes are stuck on after the end of the {fmt} picture. Normal photos do not have this. "
                "It may be hidden text or a payload for another app.", f"{len(tail):,} bytes")


def check_jpeg(data: bytes, rep: Report) -> None:
    pos, n = 2, len(data)
    end = None
    big_comment = 0
    while pos + 4 <= n:
        if data[pos] != 0xFF:
            rep.add("image", "low", "Damaged JPEG structure", "The picture's internal layout is broken.", f"offset {pos}")
            return
        marker = data[pos + 1]
        if marker == 0xFF:
            pos += 1
            continue
        if marker in (0xD8, 0x01) or 0xD0 <= marker <= 0xD7:
            pos += 2
            continue
        if marker == 0xD9:
            end = pos + 2
            break
        (seglen,) = struct.unpack_from(">H", data, pos + 2)
        seg = data[pos + 4 : pos + 2 + seglen]
        if marker == 0xFE:
            big_comment += len(seg)
        if marker == 0xFE or (0xE0 <= marker <= 0xEF and not seg.startswith((b"Exif", b"http://ns.adobe.com", b"JFIF", b"ICC_PROFILE", b"MPF", b"Adobe", b"Ducky", b"Photoshop", b"JFXX"))):
            payloads = find_payloads(seg)
            if payloads:
                rep.add("image", "critical", "A file is hidden inside the picture's metadata",
                        f"Found {', '.join(payloads)} inside a {len(seg):,}-byte metadata block.", f"marker 0x{marker:02X}")
        if marker == 0xDA:
            # Skip entropy-coded data: FF followed by 00 or RSTn is still image data.
            p = pos + 2 + seglen
            while True:
                p = data.find(b"\xff", p)
                if p < 0 or p + 1 >= n:
                    rep.add("image", "low", "JPEG has no proper end", "The picture data stops without an end marker.")
                    return
                nxt = data[p + 1]
                if nxt == 0x00 or 0xD0 <= nxt <= 0xD7 or nxt == 0xFF:
                    p += 1 if nxt == 0xFF else 2
                    continue
                break
            pos = p
            continue
        pos += 2 + seglen
    if big_comment > 64 * 1024:
        rep.add("image", "medium", "Very large text comment inside the picture", "", f"{big_comment:,} bytes")
    if end is not None and end < n:
        # Multi-picture JPEGs (MPF) store more JPEGs after the first one.
        _report_tail(rep, "JPEG", data[end:])


def check_png(data: bytes, rep: Report) -> None:
    pos, n = 8, len(data)
    unknown_big = []
    while pos + 12 <= n:
        (length,) = struct.unpack_from(">I", data, pos)
        ctype = data[pos + 4 : pos + 8]
        body = data[pos + 8 : pos + 8 + length]
        if pos + 12 + length > n:
            rep.add("image", "low", "Damaged PNG structure", "A chunk runs past the end of the file.", ctype.decode("latin-1"))
            return
        (crc,) = struct.unpack_from(">I", data, pos + 8 + length)
        if zlib.crc32(ctype + body) & 0xFFFFFFFF != crc:
            rep.add("image", "low", "PNG checksum mismatch", "The file was edited by hand or is damaged.", ctype.decode("latin-1"))
        name = ctype.decode("latin-1")
        if name in ("tEXt", "zTXt", "iTXt"):
            text = body
            if name == "zTXt":
                k = body.find(b"\x00")
                try:
                    text = body[: k + 1] + zlib.decompressobj().decompress(body[k + 2 :], 1 << 20)
                except zlib.error:
                    pass
            payloads = find_payloads(text)
            b64 = re.search(rb"[A-Za-z0-9+/]{400,}={0,2}", text)
            if payloads:
                rep.add("image", "critical", "Code hidden in the picture's text fields", f"Found {', '.join(payloads)}.", name)
            elif b64:
                rep.add("image", "medium", "Long encoded text hidden in the picture",
                        "A big block of base64 is a common way to smuggle data inside an image.", f"{len(b64.group(0)):,} chars")
        elif name not in {"IHDR", "PLTE", "IDAT", "IEND", "tRNS", "cHRM", "gAMA", "iCCP", "sBIT", "sRGB", "bKGD",
                          "hIST", "pHYs", "sPLT", "tIME", "eXIf", "acTL", "fcTL", "fdAT", "iDOT", "cICP", "mDCv", "cLLi"}:
            if length > 1024:
                unknown_big.append(f"{name} ({length:,} bytes)")
            if find_payloads(body):
                rep.add("image", "critical", "A file is hidden in a private PNG block", "", name)
        pos += 12 + length
        if name == "IEND":
            if pos < n:
                _report_tail(rep, "PNG", data[pos:])
            break
    if unknown_big:
        rep.add("image", "medium", "Unusual hidden blocks inside the PNG", "Large non-standard chunks can carry hidden data.", ", ".join(unknown_big[:4]))


def _chi2_sf(x: float, k: int) -> float:
    """Survival function of the chi-square distribution (regularised upper gamma)."""
    a, x = k / 2.0, x / 2.0
    if x <= 0:
        return 1.0
    if x < a + 1:  # series for the lower gamma
        term = total = 1.0 / a
        ap = a
        for _ in range(500):
            ap += 1
            term *= x / ap
            total += term
            if term < total * 1e-12:
                break
        return max(0.0, 1.0 - total * math.exp(-x + a * math.log(x) - math.lgamma(a)))
    b, c, d = x + 1 - a, 1e300, 1 / (x + 1 - a)  # continued fraction for the upper gamma
    h = d
    for i in range(1, 500):
        an = -i * (i - a)
        b += 2
        d = an * d + b
        d = 1e-300 if abs(d) < 1e-300 else d
        c = b + an / c
        c = 1e-300 if abs(c) < 1e-300 else c
        d = 1 / d
        delta = d * c
        h *= delta
        if abs(delta - 1) < 1e-12:
            break
    return min(1.0, math.exp(-x + a * math.log(x) - math.lgamma(a)) * h)


def lsb_chi_square(values: list[int]) -> float | None:
    """Westfeld-Pfitzmann chi-square attack. A p-value near 1 means pairs of
    values (2k, 2k+1) are suspiciously equal, which is what LSB embedding does."""
    hist = [0] * 256
    for v in values:
        hist[v] += 1
    chi, dof = 0.0, 0
    for k in range(128):
        expected = (hist[2 * k] + hist[2 * k + 1]) / 2
        if expected > 4:
            chi += (hist[2 * k] - expected) ** 2 / expected
            dof += 1
    if dof < 16:
        return None
    return _chi2_sf(chi, dof - 1)


def check_lsb(data: bytes, rep: Report) -> None:
    try:
        from PIL import Image
    except ImportError:
        return
    try:
        with Image.open(io.BytesIO(data)) as im:
            if im.format not in ("PNG", "BMP", "TIFF") or im.width * im.height < 64 * 64:
                return
            im = im.convert("RGB")
            w, h = im.size
            if w * h > 4_000_000:  # keep it quick on huge images
                im = im.crop((0, 0, w, max(1, 4_000_000 // w)))
            raw = im.tobytes()
    except Exception:  # noqa: BLE001 - any decoding problem just means we skip this test
        return
    # Sequential embedding starts at the top of the image; test the first 1/8.
    head = raw[: max(len(raw) // 8, 3 * 4096)]
    distinct = len(set(head))
    if distinct < 96:  # screenshots and flat graphics fool this test
        return
    p_head = lsb_chi_square(list(head))
    p_all = lsb_chi_square(list(raw))
    if p_head is not None and p_head > 0.98:
        rep.add("image", "medium", "Pixel pattern suggests hidden data (steganography)",
                "The lowest bits of the colours look randomised, which is how data is hidden inside pictures. "
                "This alone cannot harm you; it needs a separate app to pull the data out. It can also be a false alarm.",
                f"chi-square p={p_head:.3f} (top), {p_all:.3f} (whole)" if p_all is not None else f"p={p_head:.3f}")
