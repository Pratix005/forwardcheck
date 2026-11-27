"""Read QR codes from images (optional: needs zxing-cpp and Pillow)."""

from __future__ import annotations

import io


def available() -> bool:
    try:
        import zxingcpp  # noqa: F401
        from PIL import Image  # noqa: F401
    except ImportError:
        return False
    return True


def decode(data: bytes) -> list[str]:
    try:
        import zxingcpp
        from PIL import Image
    except ImportError:
        return []
    try:
        with Image.open(io.BytesIO(data)) as im:
            im.load()
            if im.width * im.height > 40_000_000:
                return []
            results = zxingcpp.read_barcodes(im.convert("RGB"))
    except Exception:  # noqa: BLE001 - unreadable image means no QR
        return []
    out = []
    for r in results:
        if r.text and r.text not in out:
            out.append(r.text)
    return out
