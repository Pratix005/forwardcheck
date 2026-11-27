"""Work out what a file really is (by its bytes, not its name) and check it."""

from __future__ import annotations

import io
import re
import zipfile

from . import images, qr
from .apk import check_apk
from .links import check_url
from .report import Report
from .text import check_text

MAX_BYTES = 64 * 1024 * 1024

EXT_TYPES = {
    "jpg": "jpeg", "jpeg": "jpeg", "jfif": "jpeg", "png": "png", "gif": "gif", "webp": "webp", "bmp": "bmp",
    "heic": "heic", "pdf": "pdf", "apk": "apk", "xapk": "zip", "apks": "zip", "zip": "zip", "exe": "exe", "msi": "ole",
    "doc": "ole", "xls": "ole", "ppt": "ole", "docx": "docx", "xlsx": "xlsx", "pptx": "pptx", "docm": "docx",
    "xlsm": "xlsx", "rar": "rar", "7z": "7z", "mp4": "mp4", "mov": "mp4", "mp3": "mp3", "ogg": "ogg", "opus": "ogg",
    "txt": "text", "vcf": "text", "html": "html", "htm": "html", "js": "text", "bat": "text", "cmd": "text",
    "vbs": "text", "ps1": "text", "lnk": "lnk", "jar": "zip", "dex": "dex",
}
DANGEROUS_EXT = {"apk", "xapk", "apks", "exe", "msi", "bat", "cmd", "vbs", "ps1", "js", "jar", "scr", "lnk", "dex", "hta", "com", "pif"}
MEDIA = {"jpeg", "png", "gif", "webp", "bmp", "heic", "mp4", "mp3", "ogg", "pdf", "text"}
EXECUTABLE = {"apk", "exe", "elf", "dex", "lnk"}
LURE_NAME = re.compile(
    r"(?i)(challan|rto|e-?challan|pm[ _-]?kisan|kisan|sbi|yono|hdfc|icici|axis|kotak|reward|points|kyc|aadhaa?r|pan[ _-]?card|"
    r"electric|bijli|bescom|invitation|invite|wedding|shaadi|marriage|customer[ _-]?care|refund|income[ _-]?tax|"
    r"gas|lpg|subsidy|bank|loan|courier|fedex|delivery|bill|scheme|yojana|whatsapp[ _-]?(gold|pink|plus))"
)
NAMES = {
    "jpeg": "JPEG picture", "png": "PNG picture", "gif": "GIF picture", "webp": "WebP picture", "bmp": "bitmap picture",
    "heic": "HEIC picture", "pdf": "PDF document", "apk": "Android app (APK)", "zip": "zip archive", "exe": "Windows program",
    "elf": "Linux/Android program", "dex": "Android app code", "ole": "old Office document", "docx": "Word document",
    "xlsx": "Excel sheet", "pptx": "PowerPoint file", "rar": "RAR archive", "7z": "7z archive", "mp4": "video",
    "mp3": "audio", "ogg": "audio", "text": "text file", "html": "web page", "lnk": "Windows shortcut", "unknown": "unknown file",
}


def sniff(data: bytes) -> str:
    h = data[:16]
    if h.startswith(b"\xff\xd8\xff"):
        return "jpeg"
    if h.startswith(b"\x89PNG\r\n\x1a\n"):
        return "png"
    if h[:6] in (b"GIF87a", b"GIF89a"):
        return "gif"
    if h[:4] == b"RIFF" and h[8:12] == b"WEBP":
        return "webp"
    if h[:2] == b"BM" and len(data) > 26:
        return "bmp"
    if h[4:12] in (b"ftypheic", b"ftypheix", b"ftypmif1", b"ftypmsf1"):
        return "heic"
    if h[4:8] == b"ftyp":
        return "mp4"
    if h.startswith(b"%PDF") or b"%PDF-" in data[:1024]:
        return "pdf"
    if h.startswith(b"MZ"):
        return "exe"
    if h.startswith(b"\x7fELF"):
        return "elf"
    if h.startswith(b"dex\n"):
        return "dex"
    if h.startswith(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"):
        return "ole"
    if h.startswith(b"Rar!\x1a\x07"):
        return "rar"
    if h.startswith(b"7z\xbc\xaf\x27\x1c"):
        return "7z"
    if h.startswith(b"L\x00\x00\x00\x01\x14\x02\x00"):
        return "lnk"
    if h.startswith((b"ID3", b"\xff\xfb", b"\xff\xf3")):
        return "mp3"
    if h.startswith(b"OggS"):
        return "ogg"
    if h.startswith(b"PK\x03\x04") or h.startswith(b"PK\x05\x06"):
        try:
            names = set(zipfile.ZipFile(io.BytesIO(data)).namelist())
        except zipfile.BadZipFile:
            return "zip"
        if "AndroidManifest.xml" in names:
            return "apk"
        if any(n.startswith("word/") for n in names):
            return "docx"
        if any(n.startswith("xl/") for n in names):
            return "xlsx"
        if any(n.startswith("ppt/") for n in names):
            return "pptx"
        return "zip"
    sample = data[:4096]
    if re.search(rb"(?i)<(html|script|!doctype html)", sample):
        return "html"
    try:
        sample.decode("utf-8")
        return "text"
    except UnicodeDecodeError:
        return "unknown"


def check_name(name: str, real: str, rep: Report) -> None:
    if not name:
        return
    if any(c in name for c in "‮‭‎‏⁦⁧⁨"):
        visible = name.replace("‮", "").replace("‭", "")
        rep.add("file", "critical", "File name is written backwards to fool you",
                "A hidden 'right-to-left' character makes the end of the name display reversed, so 'gpj.apk' shows as 'kpa.jpg'.", repr(visible))
    base = name.rsplit("/", 1)[-1].rsplit("\\", 1)[-1]
    parts = base.lower().split(".")
    ext = parts[-1] if len(parts) > 1 else ""
    if len(parts) > 2 and parts[-2] in EXT_TYPES and ext in DANGEROUS_EXT:
        rep.add("file", "critical", "Double extension disguise",
                f"The name ends in '.{parts[-2]}.{ext}'. It pretends to be a {parts[-2].upper()} but is really a .{ext}.", base)
    if re.search(r"\s{5,}\.\w+$", base) or re.search(r"\.(jpe?g|png|pdf)_+\.\w+$", base.lower()):
        rep.add("file", "high", "Real file type pushed out of sight", "Lots of spaces push the true extension off screen.", base)
    claimed = EXT_TYPES.get(ext)
    if claimed and claimed != real and real != "unknown":
        bad = real in EXECUTABLE or real in {"zip", "html"} and claimed in MEDIA
        harmless = {claimed, real} <= {"jpeg", "png", "gif", "webp", "bmp", "heic"} or {claimed, real} <= {"zip", "docx", "xlsx", "pptx"}
        if not harmless:
            rep.add("file", "critical" if bad else "medium", "File is not what its name says",
                    f"It is named '.{ext}' ({NAMES.get(claimed, claimed)}) but it is really a {NAMES.get(real, real)}.", base)
    if real in EXECUTABLE or ext in DANGEROUS_EXT:
        lure = LURE_NAME.search(base)
        if lure:
            rep.add("file", "critical", f"Known scam app name ('{lure.group(1)}')",
                    "Fake RTO challan, PM Kisan, bank reward, wedding invitation and electricity bill apps are the most common "
                    "WhatsApp malware in India.", base)


def _check_zip(data: bytes, rep: Report) -> None:
    try:
        zf = zipfile.ZipFile(io.BytesIO(data))
        infos = zf.infolist()
    except zipfile.BadZipFile:
        rep.add("file", "low", "Damaged zip file")
        return
    total = sum(i.file_size for i in infos)
    comp = sum(i.compress_size for i in infos) or 1
    if total > 1_000_000_000 or total / comp > 200:
        rep.add("file", "high", "Zip bomb", "It would expand to a huge size to crash scanners or your phone.", f"{total:,} bytes")
    if any(i.flag_bits & 0x1 for i in infos):
        rep.add("file", "medium", "Password-protected zip", "Scammers lock files with a password so virus scanners cannot look inside.")
    for i in infos[:500]:
        sub = Report(i.filename, "file")
        check_name(i.filename, "unknown", sub)
        ext = i.filename.lower().rsplit(".", 1)[-1]
        if ext in DANGEROUS_EXT:
            sub.add("file", "high", f"Contains a program ({i.filename})", "Archives sent on WhatsApp should not hold apps or programs.", i.filename)
        for f in sub.findings:
            rep.add(f.kind, f.severity, f.title, f.detail, f.evidence)


def _check_pdf(data: bytes, rep: Report) -> None:
    flags = {
        rb"/JavaScript|/JS\b": ("high", "PDF contains JavaScript", "Normal bills and letters do not need code."),
        rb"/Launch": ("critical", "PDF tries to start a program", "The /Launch action can run files on a computer."),
        rb"/EmbeddedFile": ("medium", "PDF has a file attached inside", "Check what it is before opening it."),
        rb"/OpenAction|/AA\b": ("low", "PDF does something as soon as it opens", ""),
        rb"/AcroForm": ("info", "PDF has a fillable form", ""),
    }
    for rx, (sev, title, detail) in flags.items():
        if re.search(rx, data):
            rep.add("file", sev, title, detail)
    uris = re.findall(rb"/URI\s*\(([^)]{4,500})\)", data)
    for u in dict.fromkeys(uris):
        check_url(u.decode("latin-1"), rep)
    text = b" ".join(re.findall(rb"\(([^()]{3,200})\)\s*Tj", data[:2_000_000])).decode("latin-1", "ignore")
    if text:
        check_text(text, rep)


def check_bytes(data: bytes, name: str = "", rep: Report | None = None) -> Report:
    rep = rep or Report(name or "file", "file")
    if len(data) > MAX_BYTES:
        rep.add("file", "info", "File too large to check fully", "Only the first 64 MB were checked.")
        data = data[:MAX_BYTES]
    real = sniff(data)
    rep.note("file_type", NAMES.get(real, real))
    check_name(name, real, rep)

    if real == "apk":
        check_apk(data, rep, name)
    elif real in ("exe", "elf", "dex", "lnk"):
        rep.add("file", "critical" if real != "lnk" else "high", f"This is a program ({NAMES[real]})",
                "Never open programs sent on WhatsApp or by email.", name)
    elif real == "jpeg":
        images.check_jpeg(data, rep)
    elif real == "png":
        images.check_png(data, rep)
        images.check_lsb(data, rep)
    elif real == "bmp":
        images.check_lsb(data, rep)
    elif real == "zip":
        _check_zip(data, rep)
    elif real == "pdf":
        _check_pdf(data, rep)
    elif real == "ole":
        if re.search(rb"_VBA_PROJECT|VBA\x00|Attribut\x00e", data):
            rep.add("file", "high", "Office document with macros", "Macros are programs. Do not click 'Enable content'.")
    elif real in ("docx", "xlsx", "pptx"):
        names = zipfile.ZipFile(io.BytesIO(data)).namelist()
        if any(n.endswith("vbaProject.bin") for n in names):
            rep.add("file", "high", "Office document with macros", "Macros are programs. Do not click 'Enable content'.")
        if any("oleObject" in n or n.endswith(".bin") and "embeddings" in n for n in names):
            rep.add("file", "medium", "Office document with embedded objects", "Embedded objects can hide programs.")
    elif real in ("text", "html"):
        txt = data[:2_000_000].decode("utf-8", "replace")
        if real == "html":
            if re.search(r"(?i)<input[^>]+type=.?password|(otp|upi pin|cvv|card number)", txt):
                rep.add("file", "high", "Web page that asks for passwords or bank details",
                        "Saved web pages sent on WhatsApp are used as offline phishing forms.")
            if re.search(r"(?i)<script", txt):
                rep.add("file", "medium", "Web page file with scripts", "Opening it runs code in your browser.")
        check_text(txt, rep)

    if real in ("jpeg", "png", "gif", "webp", "bmp"):
        for text in qr.decode(data):
            rep.note("qr", text)
            low = text.lower()
            if low.startswith("upi:"):
                check_url(text, rep)
            elif low.startswith(("http://", "https://", "www.")):
                check_url(text, rep)
            else:
                check_text(text, rep)
        if not qr.available():
            rep.note("skipped", "QR reading (pip install forwardcheck[image])")
    return rep
