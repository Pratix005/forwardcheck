"""Offline checks for links: lookalike Indian brands, shorteners, risky hosting."""

from __future__ import annotations

import ipaddress
import re
import unicodedata
from urllib.parse import unquote, urlsplit

from .report import Report

# Official registrable domains of brands that scammers copy most in India.
OFFICIAL: dict[str, set[str]] = {
    "sbi": {"sbi.co.in", "onlinesbi.sbi", "sbi", "sbicard.com", "sbilife.co.in", "yonobusiness.sbi"},
    "yono": {"onlinesbi.sbi", "sbi.co.in", "yonobusiness.sbi"},
    "hdfc": {"hdfcbank.com", "hdfc.com", "hdfclife.com", "hdfcergo.com", "hdfcfund.com"},
    "icici": {"icicibank.com", "icicidirect.com", "iciciprulife.com", "icicilombard.com"},
    "axis": {"axisbank.com", "axisbank.co.in", "axismf.com"},
    "kotak": {"kotak.com", "kotaksecurities.com"},
    "pnb": {"pnbindia.in", "pnb.co.in", "pnbhousing.com"},
    "canara": {"canarabank.com", "canarabank.in"},
    "baroda": {"bankofbaroda.in", "bankofbaroda.com"},
    "paytm": {"paytm.com", "paytm.in", "paytmbank.com", "paytmmoney.com"},
    "phonepe": {"phonepe.com"},
    "gpay": {"google.com"},
    "bhim": {"bhimupi.org.in", "npci.org.in"},
    "npci": {"npci.org.in", "bhimupi.org.in"},
    "uidai": {"uidai.gov.in"},
    "aadhaar": {"uidai.gov.in"},
    "incometax": {"incometax.gov.in", "incometaxindia.gov.in"},
    "epfo": {"epfindia.gov.in"},
    "parivahan": {"parivahan.gov.in"},
    "echallan": {"parivahan.gov.in"},
    "indiapost": {"indiapost.gov.in"},
    "irctc": {"irctc.co.in"},
    "bescom": {"bescom.co.in", "bescom.org"},
    "mahadiscom": {"mahadiscom.in"},
    "amazon": {"amazon.in", "amazon.com", "amazonpay.in", "amzn.in", "amzn.to", "amzn.eu"},
    "flipkart": {"flipkart.com", "fkrt.it", "fkrt.cc"},
    "myntra": {"myntra.com"},
    "meesho": {"meesho.com"},
    "ajio": {"ajio.com"},
    "nykaa": {"nykaa.com"},
    "swiggy": {"swiggy.com", "swiggy.in"},
    "zomato": {"zomato.com"},
    "delhivery": {"delhivery.com"},
    "ekart": {"ekartlogistics.com", "flipkart.com"},
    "dtdc": {"dtdc.in", "dtdc.com"},
    "xpressbees": {"xpressbees.com"},
    "shadowfax": {"shadowfax.in"},
    "shiprocket": {"shiprocket.in", "shiprocket.co"},
    "airtel": {"airtel.in", "airtel.com"},
    "jio": {"jio.com", "jiomart.com"},
    "fedex": {"fedex.com"},
    "bluedart": {"bluedart.com"},
    "dhl": {"dhl.com", "dhl.co.in"},
    "trai": {"trai.gov.in"},
    "rbi": {"rbi.org.in"},
    "cybercrime": {"cybercrime.gov.in"},
    "pmkisan": {"pmkisan.gov.in"},
    "whatsapp": {"whatsapp.com", "whatsapp.net", "wa.me"},
}

# Multi-label public suffixes we care about, plus hosting platforms where every
# subdomain belongs to a different person (so "sbi.netlify.app" is not SBI).
SUFFIXES = {
    "co.in", "net.in", "org.in", "gov.in", "nic.in", "ac.in", "edu.in", "res.in",
    "firm.in", "gen.in", "ind.in", "co.uk", "org.uk", "com.au", "co.id",
    "netlify.app", "vercel.app", "web.app", "firebaseapp.com", "github.io",
    "pages.dev", "workers.dev", "herokuapp.com", "glitch.me", "repl.co",
    "000webhostapp.com", "weebly.com", "wixsite.com", "blogspot.com",
    "wordpress.com", "ngrok.io", "ngrok-free.app", "ngrok.app", "trycloudflare.com",
    "onrender.com", "surge.sh", "godaddysites.com", "square.site", "mystrikingly.com",
}
FREE_HOSTING = SUFFIXES - {
    "co.in", "net.in", "org.in", "gov.in", "nic.in", "ac.in", "edu.in", "res.in",
    "firm.in", "gen.in", "ind.in", "co.uk", "org.uk", "com.au", "co.id",
}
FORM_HOSTS = {"forms.gle", "docs.google.com", "sites.google.com", "form.jotform.com", "forms.office.com"}

SHORTENERS = {
    "bit.ly", "tinyurl.com", "cutt.ly", "is.gd", "t.ly", "rb.gy", "shorturl.at",
    "tiny.cc", "ow.ly", "goo.su", "s.id", "rebrand.ly", "t.co", "v.gd", "shrtco.de",
    "tny.im", "bitly.ws", "short.gy", "urlz.fr", "u.to", "clck.ru", "qr.ae", "lnkd.in",
}

RISKY_TLDS = {
    "top", "xyz", "icu", "click", "buzz", "cyou", "sbs", "cfd", "shop", "vip", "rest",
    "monster", "lol", "online", "site", "store", "live", "fun", "space", "website",
    "quest", "bond", "work", "support", "help", "loan", "win", "bid", "zip", "mov",
    "tk", "ml", "ga", "cf", "gq", "life", "today", "pw", "cc",
}

LURE_WORDS = {
    "kyc", "update", "verify", "verification", "login", "signin", "secure", "reward",
    "rewards", "points", "refund", "blocked", "block", "suspend", "challan", "redeem",
    "bonus", "cashback", "prize", "claim", "gift", "otp", "unlock", "pan", "aadhar",
    "aadhaar", "electricity", "bill", "subsidy", "apk", "download", "helpdesk", "care",
}

HOMOGLYPHS = str.maketrans({"0": "o", "1": "l", "3": "e", "4": "a", "5": "s", "7": "t", "@": "a", "$": "s"})

URL_RE = re.compile(
    r"""(?ix)
    \b(?:
        (?:https?://|hxxps?://|www\.)[^\s<>"'`]+
      | upi://[^\s<>"'`]+
      | (?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:[a-z]{2,24})(?:/[^\s<>"'`]*)?
    )""",
)
BARE_OK_TLDS = RISKY_TLDS | {"com", "in", "net", "org", "info", "io", "me", "co", "app", "dev", "ly", "gl", "gd", "at", "id", "ru", "sbi"}


def extract_urls(text: str) -> list[str]:
    out: list[str] = []
    for m in URL_RE.finditer(text):
        url = m.group(0).rstrip(".,;:!?)]}'\"")
        low = url.lower()
        if not low.startswith(("http", "hxxp", "www.", "upi:")):
            # Bare "word.word": only keep it if the ending is a real-looking TLD,
            # so "Mr.Sharma" or "e.g" do not count as links.
            host = low.split("/")[0]
            tld = host.rsplit(".", 1)[-1]
            if tld not in BARE_OK_TLDS or "@" in text[max(0, m.start() - 1) : m.start()]:
                continue
        if low.startswith("hxxp"):
            url = "http" + url[4:]
        if url not in out:
            out.append(url)
    return out


def registered_domain(host: str) -> str:
    labels = host.split(".")
    for n in (3, 2):
        if len(labels) > n and ".".join(labels[-n:]) in SUFFIXES:
            return ".".join(labels[-(n + 1) :])
    if host in SUFFIXES:
        return host
    return ".".join(labels[-2:]) if len(labels) >= 2 else host


def _edit_distance(a: str, b: str, limit: int = 2) -> int:
    if abs(len(a) - len(b)) > limit:
        return limit + 1
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]


def _brands_in(text: str) -> set[str]:
    """Brands mentioned in a host or path, after undoing common character swaps."""
    found: set[str] = set()
    norm = text.lower().translate(HOMOGLYPHS).replace("rn", "m").replace("vv", "w")
    tokens = [t for t in re.split(r"[^a-z]+", norm) if t]
    for brand in OFFICIAL:
        for tok in tokens:
            if tok == brand or (len(tok) > len(brand) and (tok.startswith(brand) or tok.endswith(brand))):
                found.add(brand)
            elif len(brand) >= 5 and len(tok) >= 5 and _edit_distance(tok, brand) == 1:
                found.add(brand)
    # Short brands like "sbi" inside longer words are too noisy; long ones are fine.
    for brand in OFFICIAL:
        if len(brand) >= 5 and brand in norm.replace("-", "").replace(".", ""):
            found.add(brand)
    return found


def _is_official(reg: str, brand: str) -> bool:
    official = OFFICIAL[brand]
    return reg in official or reg.rsplit(".", 1)[-1] in official  # the .sbi TLD belongs to SBI


CONFUSABLES = str.maketrans({
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "у": "y", "х": "x", "і": "i", "ј": "j", "ѕ": "s",
    "ԁ": "d", "һ": "h", "ӏ": "l", "ԛ": "q", "ԝ": "w", "к": "k", "м": "m", "т": "t", "в": "b", "н": "h",
    "α": "a", "ο": "o", "ρ": "p", "ε": "e", "ι": "i", "κ": "k", "ν": "v", "τ": "t", "υ": "u", "χ": "x",
    "ɡ": "g", "ı": "i", "ȷ": "j", "ⅼ": "l",
})


def skeleton(text: str) -> str:
    """Map lookalike letters to plain a-z: 'pаytm' (Cyrillic а) -> 'paytm', 'é' -> 'e'."""
    decomposed = unicodedata.normalize("NFKD", text.lower())
    plain = "".join(c for c in decomposed if not unicodedata.combining(c))
    return plain.translate(CONFUSABLES)


ALL_OFFICIAL = set().union(*OFFICIAL.values())


def is_official(url: str) -> bool:
    """True if the link's registered domain belongs to one of the known brands."""
    raw = url if re.match(r"(?i)^[a-z][a-z0-9+.-]*://", url) else "http://" + url
    try:
        host = (urlsplit(raw).hostname or "").rstrip(".")
    except ValueError:
        return False
    if not host or any(ord(c) > 127 for c in host) or "xn--" in host:
        return False
    reg = registered_domain(host)
    return reg in ALL_OFFICIAL or reg.rsplit(".", 1)[-1] == "sbi"


def _mixed_script(label: str) -> bool:
    scripts = set()
    for ch in label:
        if ch.isalpha():
            name = unicodedata.name(ch, "")
            scripts.add(name.split(" ")[0])
    return len(scripts) > 1


def check_url(url: str, report: Report | None = None) -> Report:
    rep = report or Report(url, "url")
    raw = url.strip()
    if raw.lower().startswith("upi:"):
        from .upi import check_upi

        return check_upi(raw, rep)
    if not re.match(r"(?i)^[a-z][a-z0-9+.-]*://", raw):
        raw = "http://" + raw
    rep.note("links", url.strip())
    try:
        parts = urlsplit(raw)
        host = (parts.hostname or "").rstrip(".")
    except ValueError:
        rep.add("link", "medium", "Broken or disguised link", "The link could not be read normally.", url)
        return rep
    if not host:
        return rep

    path = unquote(parts.path or "") + ("?" + unquote(parts.query) if parts.query else "")

    if "@" in (parts.netloc or "").split("/")[0] and parts.username:
        rep.add("link", "high", "Link hides its real address",
                f"Everything before '@' is ignored by the browser. The real site is {host}.", url)

    try:
        ipaddress.ip_address(host.strip("[]"))
        rep.add("link", "high", "Link uses a raw IP address",
                "Real banks and government sites use names, not numbers like this.", host)
        return rep
    except ValueError:
        pass

    # Internationalised names: decode punycode and look for mixed alphabets.
    display = host
    if "xn--" in host:
        try:
            display = host.encode("ascii").decode("idna")
        except UnicodeError:
            display = host
    if display != host or any(ord(c) > 127 for c in host):
        host_ascii = skeleton(display)
        if _mixed_script(display.replace(".", "")) or _brands_in(host_ascii):
            rep.add("link", "critical", "Lookalike letters in the web address",
                    f"'{display}' uses letters from another alphabet so it looks like '{host_ascii}'.", host)
        else:
            rep.add("link", "low", "Non-English web address", f"Shown as {display}.", host)
    else:
        host_ascii = host

    reg = registered_domain(host)
    tld = host.rsplit(".", 1)[-1]
    lure = sorted({w for w in re.split(r"[^a-z]+", (host_ascii + " " + path).lower()) if w in LURE_WORDS})

    if reg in SHORTENERS or host in SHORTENERS:
        rep.add("link", "medium", "Shortened link hides the real website",
                "You cannot see where this goes until you open it. Scammers use these to hide fake bank pages.", host)

    hosted = next((s for s in FREE_HOSTING if host.endswith("." + s)), None)
    form = host in FORM_HOSTS and ("form" in path.lower() or host in {"forms.gle", "forms.office.com", "form.jotform.com"})

    brands = _brands_in(host_ascii) | (_brands_in(path) if (hosted or form) else set())
    impersonated = sorted(b for b in brands if not _is_official(reg, b))
    official = sorted(b for b in brands if _is_official(reg, b))

    if impersonated:
        names = ", ".join(b.upper() for b in impersonated)
        risky = tld in RISKY_TLDS or hosted or form or lure or parts.scheme == "http"
        rep.add("link", "critical" if risky else "high", f"Pretends to be {names}",
                f"The link mentions {names} but the real website is {reg}, which does not belong to {names}.", host)
    elif official:
        rep.add("link", "info", f"Official {'/'.join(b.upper() for b in official)} website",
                f"{reg} belongs to the real company. Still check the full address carefully.", host)

    if hosted:
        rep.add("link", "medium", "Free website hosting",
                f"Anyone can make a site on {hosted} in minutes. Banks and the government never use these.", host)
    if form:
        rep.add("link", "medium", "Online form", "Never type bank details, OTPs or Aadhaar into a form sent on WhatsApp.", host)
    if tld in RISKY_TLDS and not impersonated:
        rep.add("link", "medium", f"Cheap domain ending .{tld}",
                f"Most .{tld} sites in scam messages are throwaway sites. Real Indian banks use .com, .co.in, .in or .sbi.", host)
    elif tld in RISKY_TLDS:
        rep.add("link", "medium", f"Cheap domain ending .{tld}", "A throwaway-style domain.", host)
    if re.search(r"\.apk(\b|$)", path.lower()):
        rep.add("link", "critical", "Link downloads an Android app (.apk)",
                "Apps sent as links on WhatsApp are the most common way money is stolen in India. Real apps come only from the Play Store.", url)
    if lure and not impersonated and (hosted or tld in RISKY_TLDS or reg in SHORTENERS):
        rep.add("link", "medium", "Bait words in the link", "Words like " + ", ".join(lure[:4]) + " are used to rush you.", url)
    if host.count(".") >= 4 and not official:
        rep.add("link", "low", "Very long web address", "Long chains of names are often used to hide the real site.", host)
    if parts.scheme == "http" and (lure or impersonated):
        rep.add("link", "low", "Not a secure (https) page", "Never type passwords or card numbers on an http page.", host)
    if host in {"chat.whatsapp.com"}:
        rep.add("link", "low", "WhatsApp group invite",
                "Trading-tip and part-time-job scams pull people into groups like this.", url)
    return rep
