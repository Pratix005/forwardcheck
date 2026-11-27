"""Build test files in memory (fake APKs, doctored images) so no real malware
ever lives in this repo."""

from __future__ import annotations

import io
import random
import struct
import zipfile

ANDROID_NS = "http://schemas.android.com/apk/res/android"


def axml(elements: list[tuple[str, dict[str, str]]], utf8: bool = False) -> bytes:
    """Encode a flat list of (tag, {attr: value}) as Android binary XML.
    Attributes named "android:x" go in the android namespace."""
    strings: list[str] = []

    def idx(s: str) -> int:
        if s not in strings:
            strings.append(s)
        return strings.index(s)

    idx(ANDROID_NS)
    idx("android")
    for tag, attrs in elements:
        idx(tag)
        for k, v in attrs.items():
            idx(k.split(":", 1)[-1])
            idx(v)

    # string pool
    offsets, blob = [], b""
    for s in strings:
        offsets.append(len(blob))
        if utf8:
            raw = s.encode("utf-8")
            blob += bytes([len(s), len(raw)]) + raw + b"\x00"
        else:
            blob += struct.pack("<H", len(s)) + s.encode("utf-16-le") + b"\x00\x00"
    while len(blob) % 4:
        blob += b"\x00"
    header_size = 28
    strings_start = header_size + 4 * len(strings)
    pool = struct.pack("<HHIIIIII", 0x0001, header_size, strings_start + len(blob), len(strings), 0,
                       0x100 if utf8 else 0, strings_start, 0)
    pool += struct.pack(f"<{len(strings)}I", *offsets) + blob

    nodes = b""
    ns_node = struct.pack("<HHIII", 0x0100, 16, 24, 1, 0xFFFFFFFF) + struct.pack("<II", idx("android"), idx(ANDROID_NS))
    nodes += ns_node
    for tag, attrs in elements:
        attr_bytes = b""
        for k, v in attrs.items():
            ns = idx(ANDROID_NS) if k.startswith("android:") else 0xFFFFFFFF
            name = idx(k.split(":", 1)[-1])
            attr_bytes += struct.pack("<IIIHBBI", ns, name, idx(v), 8, 0, 0x03, idx(v))
        ext = struct.pack("<IIHHHHHH", 0xFFFFFFFF, idx(tag), 20, 20, len(attrs), 0, 0, 0)
        body = ext + attr_bytes
        nodes += struct.pack("<HHIII", 0x0102, 16, 16 + len(body), 1, 0xFFFFFFFF) + body
        end = struct.pack("<II", 0xFFFFFFFF, idx(tag))
        nodes += struct.pack("<HHIII", 0x0103, 16, 24, 1, 0xFFFFFFFF) + end
    body = pool + nodes
    return struct.pack("<HHI", 0x0003, 8, 8 + len(body)) + body


def apk(package: str, permissions: list[str], extra: dict[str, bytes] | None = None, actions: list[str] = ()) -> bytes:
    elements = [("manifest", {"package": package})]
    elements += [("uses-permission", {"android:name": f"android.permission.{p}"}) for p in permissions]
    elements.append(("application", {"android:label": "App"}))
    for a in actions:
        elements.append(("action", {"android:name": a}))
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("AndroidManifest.xml", axml(elements))
        z.writestr("classes.dex", b"dex\n035\x00" + b"\x00" * 100)
        for name, data in (extra or {}).items():
            z.writestr(name, data)
    return buf.getvalue()


def photo_jpeg(w: int = 160, h: int = 120) -> bytes:
    from PIL import Image

    rnd = random.Random(1)
    im = Image.new("RGB", (w, h))
    im.putdata([(x * 255 // w, y * 255 // h, rnd.randrange(60, 200)) for y in range(h) for x in range(w)])
    buf = io.BytesIO()
    im.save(buf, "JPEG", quality=85)
    return buf.getvalue()


def natural_png(w: int = 200, h: int = 200, hide: bytes | None = None) -> bytes:
    """A photo-like PNG (uneven histogram). Optionally hides bytes in the LSBs
    of the first pixels, the way simple steganography tools do."""
    from PIL import Image

    rnd = random.Random(7)
    vals = []
    for y in range(h):
        for x in range(w):
            base = 90 + int(60 * ((x + y) % 50) / 50)
            for c in range(3):
                v = base + c * 20 + int(rnd.gauss(0, 6))
                v = max(0, min(255, v)) & ~1 if rnd.random() < 0.7 else max(0, min(255, v))
                vals.append(v)
    if hide is not None:
        bits = [(b >> i) & 1 for b in hide for i in range(8)]
        for i, bit in enumerate(bits[: len(vals)]):
            vals[i] = (vals[i] & ~1) | bit
    im = Image.frombytes("RGB", (w, h), bytes(vals))
    buf = io.BytesIO()
    im.save(buf, "PNG")
    return buf.getvalue()


def qr_png(text: str) -> bytes:
    import qrcode

    buf = io.BytesIO()
    qrcode.make(text).save(buf, "PNG")
    return buf.getvalue()
