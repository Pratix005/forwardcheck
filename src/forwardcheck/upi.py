"""UPI payment links (upi://pay?...) as found in QR codes and messages."""

from __future__ import annotations

import re
from urllib.parse import parse_qs, unquote, urlsplit

from .report import Report

# Common UPI handles. Anything "name@handle" with no dot after the @ is treated
# as a possible UPI ID; this list just raises confidence.
HANDLES = {
    "okaxis", "okhdfcbank", "okicici", "oksbi", "ybl", "ibl", "axl", "paytm", "ptyes",
    "ptaxis", "pthdfc", "ptsbi", "upi", "apl", "yapl", "rapl", "axisbank", "icici",
    "sbi", "hdfcbank", "kotak", "pnb", "barodampay", "idfcbank", "freecharge", "jio",
    "airtel", "fbl", "waicici", "wahdfcbank", "waaxis", "wasbi", "axisb", "kmbl",
    "indus", "yesbank", "aubank", "federal", "boi", "cnrb", "unionbank", "pingpay",
    "superyes", "naviaxis", "abfspay", "jupiteraxis", "slc", "dbs", "hsbc", "citi",
}
UPI_ID_RE = re.compile(r"(?<![\w.@-])([a-zA-Z0-9][a-zA-Z0-9._-]{1,63})@([a-zA-Z][a-zA-Z0-9]{1,24})(?![\w.@-]*\.[a-zA-Z])")

RECEIVE_WORDS = re.compile(
    r"(?i)(receive|refund|cash ?back|reward|prize|won|winner|lottery|lucky|gift|bonus|"
    r"credit(ed)?|claim|return|सीधे खाते|प्राप्त|रिफंड|इनाम|ಬಹುಮಾನ|ಮರುಪಾವತಿ)"
)
AUTHORITY_WORDS = re.compile(
    r"(?i)\b(sbi|hdfc|icici|axis|kotak|rbi|npci|police|cbi|income ?tax|gst|court|customs|"
    r"govt|government|ministry|cyber ?cell|electricity|bescom|uidai|aadhaar|trai|"
    r"customer ?care|helpdesk|support)\b"
)


def extract_upi_ids(text: str) -> list[str]:
    out = []
    for m in UPI_ID_RE.finditer(text):
        uid = f"{m.group(1)}@{m.group(2)}"
        if uid not in out:
            out.append(uid)
    return out


def check_upi_id(uid: str, rep: Report) -> None:
    rep.note("upi_ids", uid)
    name, _, handle = uid.partition("@")
    if handle.lower() not in HANDLES:
        rep.add("upi", "low", "Unusual UPI handle", f"'@{handle}' is not a common bank handle.", uid)
    if AUTHORITY_WORDS.search(name):
        rep.add("upi", "high", "UPI ID pretends to be an official body",
                "Banks, police and government offices never ask you to pay a personal UPI ID.", uid)


def check_upi(link: str, report: Report | None = None) -> Report:
    rep = report or Report(link, "url")
    rep.note("upi_links", link)
    parts = urlsplit(link)
    action = (parts.netloc or parts.path).lower().strip("/")
    q = {k.lower(): unquote(v[0]) for k, v in parse_qs(parts.query, keep_blank_values=True).items()}
    pa, pn, am, tn = q.get("pa", ""), q.get("pn", ""), q.get("am", ""), q.get("tn", "")

    if action == "mandate" or "recur" in q or "recurrence" in q:
        rep.add("upi", "high", "Sets up automatic repeated payments",
                "This is a UPI AutoPay mandate. Approving it lets money be taken again and again.", link)

    who = f"{pn} ({pa})" if pn else pa or "someone"
    amount = f" Rs {am}" if am else ""
    rep.add("upi", "info", "This is a payment request",
            f"Scanning or opening this makes YOU pay{amount} to {who}. You never need to scan a QR code or enter your PIN to receive money.",
            link)

    text = f"{pn} {tn}"
    if RECEIVE_WORDS.search(text):
        rep.add("upi", "critical", "Says you will get money, but it takes money",
                f"The note says '{(tn or pn).strip()}', but a UPI QR or link can only send money FROM you.", link)
    if pa:
        check_upi_id(pa, rep)
    if AUTHORITY_WORDS.search(pn) and pa:
        rep.add("upi", "high", "Payee name claims to be official",
                f"The payee calls itself '{pn}'. Officials and banks do not collect fines or fees by QR to a personal account.", link)
    if am:
        try:
            value = float(am)
        except ValueError:
            value = 0
        if value >= 1000 and not q.get("mc"):
            rep.add("upi", "medium", "Large amount already filled in",
                    f"Rs {am} is pre-filled for a personal (non-shop) account.", link)
    if pa and re.fullmatch(r"[6-9]\d{9}", pa.split("@")[0]) and not q.get("mc"):
        rep.add("upi", "low", "Personal account, not a registered shop",
                "The money goes to someone's phone-number UPI ID.", pa)
    return rep
