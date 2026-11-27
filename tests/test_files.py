import io
import zipfile

import pytest

from forwardcheck import check_bytes
from forwardcheck.apk import parse_manifest
from forwardcheck.files import sniff
from forwardcheck.upi import check_upi

from samples import apk, axml, natural_png, photo_jpeg, qr_png


def titles(rep):
    return " | ".join(f.title for f in rep.findings)


# ---- APKs ----------------------------------------------------------------

@pytest.mark.parametrize("utf8", [False, True])
def test_axml_roundtrip(utf8):
    data = axml([("manifest", {"package": "com.x.y"}), ("uses-permission", {"android:name": "android.permission.READ_SMS"})], utf8)
    els = parse_manifest(data)
    assert els[0] == ("manifest", {"package": "com.x.y"})
    assert els[1][1]["name"] == "android.permission.READ_SMS"


def test_banking_trojan_apk():
    data = apk("com.rto.echallan.pay", ["READ_SMS", "RECEIVE_SMS", "SYSTEM_ALERT_WINDOW", "INTERNET"])
    rep = check_bytes(data, "RTO Challan.apk")
    t = titles(rep)
    assert rep.verdict == "scam"
    assert "read your SMS" in t
    assert "Known scam app name" in t
    assert "READ_SMS" in rep.extracted["apk_permissions"]
    assert rep.extracted["apk_package"] == ["com.rto.echallan.pay"]


def test_apk_disguised_as_photo():
    rep = check_bytes(apk("com.photo.view", []), "IMG-20261127-WA0004.jpg")
    assert rep.verdict == "scam"
    assert "not what its name says" in titles(rep)


def test_any_apk_is_at_least_suspicious():
    rep = check_bytes(apk("org.example.calculator", ["INTERNET"]), "calc.apk")
    assert rep.verdict in ("suspicious", "scam")


def test_dropper_apk():
    rep = check_bytes(apk("com.x.loader", [], extra={"assets/payload.apk": b"PK\x03\x04"}), "update.apk")
    assert "Hides more app code" in titles(rep)


def test_accessibility_service_permission_on_service():
    rep = check_bytes(apk("com.wedding.invite", ["BIND_ACCESSIBILITY_SERVICE"]), "Wedding Invitation.apk")
    assert "see your screen" in titles(rep)


# ---- file names ------------------------------------------------------------

def test_rtlo_name():
    rep = check_bytes(apk("a.b", []), "photo‮gpj.apk")
    assert "backwards" in titles(rep)


def test_double_extension():
    rep = check_bytes(b"MZ" + b"\x00" * 200, "invoice.pdf.exe")
    assert "Double extension" in titles(rep)
    assert rep.verdict == "scam"


def test_sniff_types():
    assert sniff(b"\xff\xd8\xff\xe0") == "jpeg"
    assert sniff(b"%PDF-1.7\n") == "pdf"
    assert sniff(apk("a.b", [])) == "apk"
    assert sniff("hello".encode()) == "text"


# ---- images ----------------------------------------------------------------

def test_clean_photo():
    rep = check_bytes(photo_jpeg(), "photo.jpg")
    assert rep.verdict == "no_red_flags", titles(rep)


def test_apk_hidden_after_jpeg():
    rep = check_bytes(photo_jpeg() + apk("com.evil", ["READ_SMS"]), "good_morning.jpg")
    assert rep.verdict == "scam"
    assert "hidden after the picture" in titles(rep)


def test_text_after_jpeg_is_suspicious_not_scam():
    rep = check_bytes(photo_jpeg() + b"secret message that someone stuck on the end of the file" * 4, "a.jpg")
    assert rep.verdict == "suspicious"


def test_motion_photo_trailer_is_fine():
    mp4 = b"\x00\x00\x00\x18ftypmp42" + b"\x00" * 400
    rep = check_bytes(photo_jpeg() + mp4, "PXL_2026.MP.jpg")
    assert rep.verdict == "no_red_flags", titles(rep)


def test_zip_hidden_after_png():
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("run.bat", "echo hi")
    rep = check_bytes(natural_png(64, 64) + buf.getvalue(), "meme.png")
    assert rep.verdict == "scam"


def test_lsb_steganography_detected():
    import random
    rnd = random.Random(3)
    secret = bytes(rnd.randrange(256) for _ in range(15000))  # an encrypted-looking payload
    assert "steganography" in titles(check_bytes(natural_png(hide=secret), "x.png"))


def test_lsb_clean_png_not_flagged():
    assert "steganography" not in titles(check_bytes(natural_png(), "x.png"))


# ---- QR / UPI --------------------------------------------------------------

def test_refund_qr_photo():
    png = qr_png("upi://pay?pa=9876543210@ybl&pn=Refund&am=4999&tn=Scan%20to%20receive%20refund")
    rep = check_bytes(png, "refund.png")
    assert rep.verdict == "scam", titles(rep)
    assert rep.extracted["qr"][0].startswith("upi://")


def test_qr_with_phishing_link():
    rep = check_bytes(qr_png("http://sbi-kyc-update.top/login"), "kyc.png")
    assert rep.verdict == "scam"


def test_shop_qr_is_only_info():
    rep = check_upi("upi://pay?pa=ramstores@okaxis&pn=Ram%20Stores&mc=5411")
    assert rep.verdict == "no_red_flags"
    assert "payment request" in titles(rep)


def test_upi_mandate():
    rep = check_upi("upi://mandate?pa=x@ybl&pn=Loan&am=999&recur=MONTHLY")
    assert "repeated payments" in titles(rep)


# ---- other formats ---------------------------------------------------------

def test_pdf_with_launch_and_phishing_link():
    pdf = b"%PDF-1.4\n1 0 obj << /OpenAction << /S /Launch /F (cmd.exe) >> >> endobj\n" \
          b"2 0 obj << /A << /URI (http://sbi-kyc-update.top/login) >> >> endobj\n%%EOF"
    rep = check_bytes(pdf, "bill.pdf")
    assert "start a program" in titles(rep)
    assert rep.verdict == "scam"


def test_zip_with_apk_and_password():
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("PM Kisan.apk", b"x")
    data = bytearray(buf.getvalue())
    rep = check_bytes(bytes(data), "documents.zip")
    assert rep.verdict == "scam", titles(rep)


def test_zip_bomb_ratio():
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("a.txt", b"\x00" * 50_000_000)
    assert "Zip bomb" in titles(check_bytes(buf.getvalue(), "x.zip"))


def test_html_phishing_page():
    html = b"<html><body><form>Enter UPI PIN <input type=password name=p></form><script>x()</script></body></html>"
    rep = check_bytes(html, "SBI_KYC.html")
    assert "asks for passwords" in titles(rep)


def test_garbage_does_not_crash():
    import random
    rnd = random.Random(0)
    for n in (0, 1, 10, 1000):
        blob = bytes(rnd.randrange(256) for _ in range(n))
        check_bytes(blob, "x.bin")
        check_bytes(b"\xff\xd8\xff" + blob, "x.jpg")
        check_bytes(b"\x89PNG\r\n\x1a\n" + blob, "x.png")
        check_bytes(b"PK\x03\x04" + blob, "x.apk")
