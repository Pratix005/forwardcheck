import pytest

from forwardcheck.links import extract_urls, registered_domain
from forwardcheck.report import Report
from forwardcheck import check_url


def titles(rep: Report) -> str:
    return " | ".join(f.title for f in rep.findings)


@pytest.mark.parametrize("url", [
    "http://sbi-kyc-update.top/login",
    "https://onlinesbi-rewards.xyz",
    "https://hdfcbank-netbanking.web.app/",
    "https://paytrn-cashback.online/claim",
    "http://192.168.10.5/sbi/login.php",
    "https://" + "pаytm.com".encode("idna").decode() + "/kyc",   # Cyrillic а in paytm
    "https://pаytm.com/kyc",                                      # same, not encoded
    "https://hdfçbank.com/login",                                 # ç instead of c
    "https://parivahan-echallan.vercel.app/pay",
    "https://example.com/app/RTO_Challan.apk",
    "https://www.sbi.co.in@evil-site.top/login",
])
def test_bad_links(url):
    rep = check_url(url)
    assert rep.verdict in ("scam", "suspicious"), titles(rep)


@pytest.mark.parametrize("url", [
    "https://www.onlinesbi.sbi/",
    "https://retail.onlinesbi.sbi/retail/login.htm",
    "https://www.hdfcbank.com/personal/pay/cards",
    "https://www.amazon.in/dp/B0C1234",
    "https://parivahan.gov.in/rcdlstatus",
    "https://github.com/Pratix005",
    "https://www.wikipedia.org/",
    "https://pubs.example.com/sbistudy",    # unrelated, nothing official claimed
])
def test_good_links(url):
    rep = check_url(url)
    assert rep.verdict == "no_red_flags", titles(rep)


def test_impersonation_is_critical_on_throwaway_domain():
    rep = check_url("http://sbi-kyc-update.top/login")
    assert rep.verdict == "scam"
    assert "Pretends to be SBI" in titles(rep)


def test_shortener():
    assert "Shortened link" in titles(check_url("https://bit.ly/3abcd"))


def test_registered_domain():
    assert registered_domain("retail.onlinesbi.sbi") == "onlinesbi.sbi"
    assert registered_domain("www.sbi.co.in") == "sbi.co.in"
    assert registered_domain("sbi-kyc.netlify.app") == "sbi-kyc.netlify.app"


def test_extract_urls_ignores_names():
    urls = extract_urls("Mr.Sharma said e.g. visit sbi-kyc.top/a or https://x.com/y, and pay hxxp://bad.xyz")
    assert "sbi-kyc.top/a" in urls
    assert "https://x.com/y" in urls
    assert "http://bad.xyz" in urls
    assert not any("Sharma" in u for u in urls)
