"""Read an APK's AndroidManifest.xml (binary XML) without running anything.

Only the manifest is read, with size limits, straight from the zip in memory.
"""

from __future__ import annotations

import io
import re
import struct
import zipfile

from .report import Report

MAX_MANIFEST = 4 * 1024 * 1024
ANDROID_NS = "http://schemas.android.com/apk/res/android"
# Resource IDs for android: attributes, used when an obfuscated APK blanks the names.
ATTR_IDS = {0x01010003: "name", 0x01010006: "permission", 0x01010001: "label"}

# permission -> (severity, plain-language meaning)
PERMS = {
    "READ_SMS": ("critical", "can read your SMS, including bank OTPs"),
    "RECEIVE_SMS": ("critical", "can catch incoming SMS, including bank OTPs"),
    "SEND_SMS": ("high", "can send SMS from your number (used to register your UPI on their phone)"),
    "BIND_ACCESSIBILITY_SERVICE": ("critical", "can see your screen and tap buttons for you, including in bank apps"),
    "BIND_NOTIFICATION_LISTENER_SERVICE": ("high", "can read every notification, including OTPs"),
    "SYSTEM_ALERT_WINDOW": ("high", "can draw fake screens on top of your bank or UPI app"),
    "REQUEST_INSTALL_PACKAGES": ("high", "can install more apps"),
    "BIND_DEVICE_ADMIN": ("high", "asks to be device admin so it is hard to uninstall"),
    "CALL_PHONE": ("medium", "can make calls (used to set up call forwarding of OTP calls)"),
    "READ_CALL_LOG": ("medium", "can read your call history"),
    "ANSWER_PHONE_CALLS": ("medium", "can answer or block calls"),
    "PROCESS_OUTGOING_CALLS": ("medium", "can see and redirect outgoing calls"),
    "READ_CONTACTS": ("medium", "can read your contacts (to spread itself to them)"),
    "READ_PHONE_STATE": ("low", "can read your phone and SIM details"),
    "READ_PHONE_NUMBERS": ("low", "can read your phone number"),
    "QUERY_ALL_PACKAGES": ("medium", "can see which bank and UPI apps you have"),
    "RECEIVE_BOOT_COMPLETED": ("low", "starts itself when the phone turns on"),
    "REQUEST_IGNORE_BATTERY_OPTIMIZATIONS": ("low", "asks to keep running in the background"),
    "READ_EXTERNAL_STORAGE": ("low", "can read your files and photos"),
    "MANAGE_EXTERNAL_STORAGE": ("medium", "can read and change all your files"),
    "CAMERA": ("low", "can use the camera"),
    "RECORD_AUDIO": ("medium", "can record audio"),
}

# Real package names of popular Indian money apps; anything else using these
# names in its package is pretending.
REAL_PACKAGES = {
    "com.sbi.lotusintouch", "com.sbi.SBIFreedomPlus", "com.sbi.upi", "com.snapwork.hdfc",
    "com.csam.icici.bank.imobile", "com.axis.mobile", "com.msf.kbank.mobile",
    "com.phonepe.app", "net.one97.paytm", "com.google.android.apps.nbu.paisa.user",
    "in.org.npci.upiapp", "in.gov.uidai.mAadhaarPlus", "in.gov.mparivahan",
    "com.pnb.pnbone", "com.bankofbaroda.mconnect", "com.canarabank.mobility",
    "cris.org.in.prs.ima", "in.amazon.mShop.android.shopping", "com.flipkart.android",
    "com.whatsapp", "in.gov.umang.negd.g2c", "com.digilocker.android",
}
BRAND_HINTS = re.compile(
    r"(?i)(sbi|yono|hdfc|icici|axis|kotak|pnb|baroda|canara|paytm|phonepe|gpay|npci|bhim|"
    r"aadhaa?r|uidai|pmkisan|kisan|parivahan|challan|rto|incometax|epfo|bescom|electric|"
    r"customercare|support|reward|kyc|whatsapp)"
)


class AxmlError(ValueError):
    pass


def _strings(data: bytes, off: int) -> list[str]:
    (_t, _hs, size, count, _styles, flags, s_start, _st_start) = struct.unpack_from("<HHIIIIII", data, off)
    utf8 = bool(flags & 0x100)
    offsets = struct.unpack_from(f"<{count}I", data, off + 28)
    base = off + s_start
    out = []
    for o in offsets:
        p = base + o
        try:
            if utf8:
                n = data[p]
                p += 2 if n & 0x80 else 1
                n = data[p]
                if n & 0x80:
                    n = ((n & 0x7F) << 8) | data[p + 1]
                    p += 2
                else:
                    p += 1
                out.append(data[p : p + n].decode("utf-8", "replace"))
            else:
                (n,) = struct.unpack_from("<H", data, p)
                p += 2
                if n & 0x8000:
                    (lo,) = struct.unpack_from("<H", data, p)
                    n = ((n & 0x7FFF) << 16) | lo
                    p += 2
                out.append(data[p : p + 2 * n].decode("utf-16-le", "replace"))
        except (IndexError, struct.error):
            out.append("")
    if off + size > len(data):
        raise AxmlError("string pool runs past end")
    return out


def parse_manifest(data: bytes) -> list[tuple[str, dict[str, str]]]:
    """Return [(element_name, {attr: value})] in document order."""
    if len(data) < 8 or struct.unpack_from("<H", data, 0)[0] != 0x0003:
        raise AxmlError("not binary XML")
    pos = struct.unpack_from("<H", data, 2)[0]
    strings: list[str] = []
    res_ids: list[int] = []
    elements: list[tuple[str, dict[str, str]]] = []
    guard = 0
    while pos + 8 <= len(data):
        guard += 1
        if guard > 200_000:
            raise AxmlError("too many chunks")
        ctype, hsize, csize = struct.unpack_from("<HHI", data, pos)
        if csize < 8 or pos + csize > len(data):
            break
        if ctype == 0x0001:
            strings = _strings(data, pos)
        elif ctype == 0x0180:
            res_ids = list(struct.unpack_from(f"<{(csize - hsize) // 4}I", data, pos + hsize))
        elif ctype == 0x0102:
            ext = pos + hsize
            _ns, name_i, a_start, a_size, a_count = struct.unpack_from("<IIHHH", data, ext)
            attrs: dict[str, str] = {}
            for k in range(a_count):
                a = ext + a_start + k * a_size
                if a + 20 > len(data):
                    break
                _ans, an, raw, _sz, _r, dtype, val = struct.unpack_from("<IIIHBBI", data, a)
                aname = strings[an] if an < len(strings) else ""
                if not aname and an < len(res_ids):
                    aname = ATTR_IDS.get(res_ids[an], "")
                if raw != 0xFFFFFFFF and raw < len(strings):
                    value = strings[raw]
                elif dtype == 0x03 and val < len(strings):
                    value = strings[val]
                elif dtype == 0x12:
                    value = "true" if val else "false"
                else:
                    value = str(val)
                if aname:
                    attrs[aname] = value
            elements.append((strings[name_i] if name_i < len(strings) else "", attrs))
        pos += csize
    return elements


def _short(perm: str) -> str:
    return perm.rsplit(".", 1)[-1]


def check_apk(data: bytes, rep: Report, name: str = "") -> None:
    rep.add("apk", "high", "This is an Android app (APK)",
            "Real apps come from the Play Store. APKs shared on WhatsApp, even from friends or family groups, are the "
            "main way bank OTPs get stolen in India. Do not install it.", name)
    try:
        zf = zipfile.ZipFile(io.BytesIO(data))
    except zipfile.BadZipFile:
        rep.add("apk", "medium", "Damaged app file", "The APK could not be opened, which is common with malware that dodges scanners.")
        return
    names = zf.namelist()
    nested = [n for n in names if n.lower().endswith((".apk", ".dex", ".jar")) and n != "classes.dex" and not re.fullmatch(r"classes\d+\.dex", n)]
    if nested:
        rep.add("apk", "high", "Hides more app code inside",
                "It carries extra app files that it can install or load later (a 'dropper').", ", ".join(nested[:5]))

    try:
        info = zf.getinfo("AndroidManifest.xml")
    except KeyError:
        rep.add("apk", "medium", "App manifest missing", "Could not read what this app asks for.")
        return
    if info.file_size > MAX_MANIFEST:
        rep.add("apk", "medium", "App manifest is unusually large", "", str(info.file_size))
        return
    try:
        elements = parse_manifest(zf.read(info))
    except (AxmlError, struct.error, IndexError, zipfile.BadZipFile, RuntimeError, NotImplementedError) as e:
        rep.add("apk", "medium", "App manifest could not be read", "It may be deliberately broken to confuse scanners.", str(e)[:80])
        return

    package, label = "", ""
    perms: set[str] = set()
    actions: set[str] = set()
    for el, attrs in elements:
        if el == "manifest":
            package = attrs.get("package", "")
        elif el in ("uses-permission", "uses-permission-sdk-23") and attrs.get("name"):
            perms.add(_short(attrs["name"]))
        elif el in ("service", "receiver", "activity") and attrs.get("permission"):
            perms.add(_short(attrs["permission"]))
        elif el == "action" and attrs.get("name"):
            actions.add(attrs["name"])
        elif el == "application":
            label = attrs.get("label", "")
    rep.note("apk_package", package or "?")
    if perms:
        rep.note("apk_permissions", *sorted(perms))

    for perm in sorted(perms):
        if perm in PERMS:
            sev, meaning = PERMS[perm]
            rep.add("apk", sev, f"App {meaning}", f"Permission: {perm}", perm)
    if "android.provider.Telephony.SMS_RECEIVED" in actions:
        rep.add("apk", "critical", "App can catch incoming SMS, including bank OTPs", "Listens for SMS_RECEIVED.", "SMS_RECEIVED")

    claims = BRAND_HINTS.search(f"{package} {label} {name}")
    if claims and package not in REAL_PACKAGES:
        rep.add("apk", "critical", f"Pretends to be a '{claims.group(1).upper()}' app",
                f"Its package is '{package}', which is not the real app. Fake bank, RTO challan, PM Kisan and electricity "
                "apps are a known OTP-stealing trick.", package)
    if package in REAL_PACKAGES:
        rep.add("apk", "medium", "Uses a real app's name, but was not downloaded from the Play Store",
                "Even if the name matches, an APK file can be a modified copy. Install the real one from the Play Store.", package)
