"""Scam-script detection for messages in English, Hinglish, Hindi and Kannada.

Each signal is a small list of patterns. Scams are recognised by combinations
of signals (authority + threat + secrecy = digital arrest), which keeps single
innocent words like "police" or "parcel" from raising alarms on their own.
"""

from __future__ import annotations

import re
import unicodedata

from urllib.parse import urlsplit

from .links import RISKY_TLDS, SHORTENERS, check_url, extract_urls, is_official, registered_domain

SHOPS = re.compile(
    r"(?i)\b(?:amazon|flipkart|myntra|meesho|ajio|nykaa|swiggy|zomato|blinkit|zepto|bigbasket|jiomart|tata ?cliq|"
    r"delhivery|ekart|blue ?dart|dtdc|xpressbees|ecom express|shadowfax|india ?post|speed ?post|fedex|dhl|shiprocket)\b"
)


def _host(url: str) -> str:
    raw = url if "://" in url else "http://" + url
    try:
        return (urlsplit(raw).hostname or "").lower()
    except ValueError:
        return ""
from .report import Report
from .upi import check_upi_id, extract_upi_ids

S: dict[str, list[str]] = {
    "authority": [
        r"\bpolice\b", r"\bcbi\b", r"\bed\b(?= (?:officer|office|department|notice|case))",
        r"enforcement directorate", r"\bcustoms?\b", r"narcotics", r"\bncb\b", r"\btrai\b",
        r"\brbi\b", r"cyber ?(?:cell|crime|police)", r"crime branch", r"income ?tax", r"\bcourt\b",
        r"\bjudge\b", r"\bdcp\b", r"\bips\b", r"supreme court", r"mumbai police", r"\bmha\b",
        r"पुलिस", r"सीबीआई", r"साइबर", r"कस्टम", r"अदालत", r"ಪೊಲೀಸ್", r"ಸಿಬಿಐ", r"ನ್ಯಾಯಾಲಯ",
    ],
    "threat": [
        r"\barrest", r"warrant", r"\bfir\b", r"case (?:is )?(?:registered|filed|booked)",
        r"money laundering", r"illegal", r"\bdrugs?\b", r"mdma", r"suspended", r"legal action",
        r"jail", r"giraft?ar", r"गिरफ्तार", r"गिरफ़्तार", r"वारंट", r"जेल", r"ಬಂಧನ", r"ಬಂಧಿಸ",
        r"criminal", r"non[- ]bailable", r"digital(?:ly)? arrest",
    ],
    "secrecy": [
        r"(?:do ?n[o']?t|never) (?:tell|inform|share (?:this )?with) (?:anyone|anybody|your family|family|others)",
        r"keep (?:this|it) (?:secret|confidential)", r"confidential (?:matter|investigation|case)",
        r"stay on (?:the )?(?:video )?call", r"do ?n[o']?t (?:disconnect|cut) the call",
        r"kisi ko (?:mat|na) bata", r"किसी को (?:मत|न) बता", r"ಯಾರಿಗೂ ಹೇಳಬೇಡ",
        r"skype", r"video call (?:verification|statement)",
    ],
    "parcel": [
        r"parcel", r"courier", r"fedex", r"\bdhl\b", r"blue ?dart", r"package (?:is )?(?:seized|held|stuck)",
        r"shipment", r"पार्सल", r"कूरियर", r"ಪಾರ್ಸೆಲ್",
    ],
    "delivery": [
        r"out for delivery", r"deliver(?:y|ed)? (?:attempt|failed|unsuccessful|pending|on hold|rescheduled)",
        r"could not be delivered", r"(?:your|ur) (?:order|package|parcel|shipment|consignment)\b",
        r"track (?:your |live |the )?(?:order|status|package|parcel|shipment)", r"(?:update|confirm) (?:your )?(?:delivery )?address",
        r"redeliver", r"डिलीवरी", r"ಡೆಲಿವರಿ",
    ],
    "id_misuse": [
        r"(?:your|ur|aapke|aapka) (?:aadhaa?r|pan|sim|mobile number)\b.{0,40}(?:used|linked|misused|involved|registered)",
        r"(?:aadhaa?r|pan) (?:card )?(?:is )?(?:being )?misused", r"आधार.{0,30}(?:दुरुपयोग|इस्तेमाल)",
    ],
    "urgency": [
        r"\bimmediately\b", r"\burgent", r"within (?:\d+|24|48) ?(?:hours|hrs|minutes|mins)",
        r"\btoday\b", r"last (?:warning|chance|date|reminder)", r"\bturant\b", r"\babhi\b",
        r"तुरंत", r"अभी", r"ಈಗಲೇ", r"ತಕ್ಷಣ", r"before (?:it'?s too late|midnight)", r"tonight",
        r"\bexpir(?:e|es|ing|ed) (?:today|soon)",
    ],
    "blocked": [
        r"(?:account|a/c|card|sim|number|wallet|yono|net ?banking|whatsapp)\b.{0,30}(?:will be |has been |is |be )?(?:blocked|suspended|freezed?|frozen|deactivated|closed|disabled|banned)",
        r"(?:kyc|pan|aadhaa?r)\b.{0,30}(?:expired|pending|not (?:updated|linked|verified)|update (?:now|immediately|your|kare|karein)|(?:to|must|please) update)",
        r"(?:update|complete|verify) (?:your )?(?:kyc|pan|aadhaa?r)\b(?!.{0,20}(?:completed|successful))",
        r"(?:block|band) ho (?:jayega|jaega|gaya)", r"बंद हो (?:जाएगा|जायेगा)", r"ब्लॉक", r"ಬ್ಲಾಕ್",
        r"निष्क्रिय", r"(?:kyc|पैन|आधार|केवाईसी).{0,30}अपडेट कर", r"ನಿಷ್ಕ್ರಿಯ",
    ],
    "power": [
        r"electricity (?:connection|power|supply|bill)", r"power (?:cut|will be disconnected)",
        r"bijli", r"बिजली", r"ವಿದ್ಯುತ್", r"(?:will be |be )disconnected", r"9[:.]30 ?(?:pm|बजे)",
        r"(?:कनेक्शन|बिजली).{0,30}(?:काट|कट)", r"ಸಂಪರ್ಕ ಕಡಿತ",
    ],
    "pay": [
        r"\bpay\b", r"\bpayment\b", r"transfer", r"send (?:money|rs|₹|inr|\d)", r"deposit",
        r"\d[\d,]{2,} (?:to|in|into) (?:this|my|the following|below) (?:account|a/c|upi|number)",
        r"(?:verification|processing|registration|clearance|release|security|customs|gst|tax) (?:fee|charge|amount|deposit)",
        r"refundable", r"\bfine\b", r"penalty", r"paise? (?:bhej|transfer|daal)", r"भुगतान", r"पैसे भेज",
        r"ಹಣ ಕಳುಹಿಸ", r"₹ ?\d", r"\brs\.? ?\d", r"\binr ?\d",
    ],
    "creds": [
        r"\b(?:share|send|sending|tell|give|forward|provide|confirm|read out|batao|bata do|bhejo|bhej do)\b.{0,30}?(?:\b(?:otp|upi pin|m?pin|cvv|password|code)\b|ओटीपी)",
        r"(?:बताएं|बताओ|भेजें|बता दें).{0,30}?(?:\b(?:otp|pin)\b|ओटीपी)",
        r"(?:\b(?:otp|cvv|upi pin)\b|ओटीपी|ಒಟಿಪಿ).{0,30}?(?:\b(?:share|send|tell|batao|bhejo|bhej)\b|बताएं|भेजें|ಹೇಳಿ|ಕಳುಹಿಸಿ)",
        r"enter (?:your )?(?:upi )?pin",
    ],
    "remote": [
        r"anydesk", r"teamviewer", r"quick ?support", r"rustdesk", r"airdroid", r"screen ?shar(?:e|ing)",
    ],
    "prize": [
        r"(?:you|u) (?:have )?won", r"winner", r"lottery", r"lucky draw", r"\bkbc\b", r"kaun banega",
        r"\bprize\b", r"reward points?", r"\bcashback\b", r"gift (?:card|voucher|hamper)", r"jackpot",
        r"लॉटरी", r"इनाम", r"ಬಹುಮಾನ", r"redeem",
    ],
    "receive": [
        r"(?:scan|enter (?:your )?(?:upi )?pin|approve).{0,40}(?:receive|get|credit)",
        r"(?:receive|get).{0,30}(?:refund|money|amount|payment).{0,40}(?:scan|pin|approve|qr)",
        r"refund.{0,40}(?:qr|scan|upi pin)", r"pin (?:daal|dalo|डाल)",
        r"\b(?:to )?receive\b.{0,40}(?:scan|upi pin|enter (?:your )?pin)",
    ],
    "job": [
        r"part[- ]time (?:job|work)", r"work from home", r"(?:earn|kamaye?|income).{0,30}(?:daily|per day|/day|a day|ghar baithe)",
        r"(?:like|subscribe|rate|review).{0,25}(?:videos?|youtube|hotels?|products?|google maps).{0,40}(?:earn|paid|₹|rs)",
        r"prepaid task", r"\btasks?\b.{0,30}(?:commission|earn|profit)", r"telegram", r"hr (?:manager|team)",
        r"daily (?:income|payout|salary)", r"घर बैठे", r"ಮನೆಯಿಂದಲೇ",
    ],
    "invest": [
        r"guaranteed.{0,15}(?:returns?|profit)", r"double (?:your )?money", r"\d{1,3} ?% (?:returns?|profit|monthly|daily|weekly)",
        r"pre[- ]ipo",
        r"stock (?:tips|market tips)", r"\bipo\b.{0,30}(?:allotment|guaranteed|quota)", r"trading (?:group|app|platform|account)",
        r"crypto", r"\busdt\b", r"forex", r"institutional account", r"sebi registered", r"vip group",
        r"(?:trading|stock|investment|free) (?:signals|expert|mentor)", r"members (?:made|earned)",
    ],
    "app": [
        r"\.apk\b", r"(?:download|install) (?:the |this |our )?(?:app|application|file)", r"(?:app|apk) (?:download|install) (?:kar|kare|karein)",
        r"ऐप डाउनलोड", r"ಆ್ಯಪ್",
    ],
    "sextortion": [
        r"(?:your|ur) (?:video|photos?).{0,40}(?:viral|upload|leak|send to (?:your )?(?:contacts|family))",
        r"\bnude\b", r"obscene", r"recorded (?:your )?video call",
    ],
    "new_number": [
        r"(?:this is|it'?s|save) (?:my|mera) new (?:number|no)", r"\bmy new number\b", r"lost my (?:phone|mobile)",
        r"(?:phone|mobile) (?:is )?(?:lost|broken|stolen|kho gaya|toot gaya)", r"naya number", r"नया नंबर",
        r"(?:my )?friend'?s (?:number|phone)", r"(?:in|at) (?:the )?hospital", r"changed my (?:number|phone|no)",
    ],
    "mistake": [
        r"(?:galti se|by mistake|mistakenly|wrongly|accidentally)\b.{0,40}?(?:sent|send|transferred|bhej|credited|aa gaye)", r"गलती से",
        r"sent (?:it )?(?:to you )?by mistake", r"(?:return|wapas|refund) kar(?:o| do| dijiye)", r"ತಪ್ಪಾಗಿ",
        r"(?:will|i'?ll) explain later", r"baad me(?:in)? bataunga",
    ],
    "callback": [
        r"संपर्क कर", r"(?:press|dabaye|dabayein) \d\b", r"ಕರೆ ಮಾಡಿ", r"कॉल कर",
        r"\b(?:call|contact|whatsapp|message|sms)\b.{0,40}?(?:\+?91[ -]?)?[6-9]\d{4}[ -]?\d{5}\b",
        r"customer (?:care|support) (?:no|number)",
    ],
}

COMPILED = {k: [re.compile(p, re.IGNORECASE) for p in v] for k, v in S.items()}
PHONE_RE = re.compile(r"(?<!\d)(?:\+?91[ -]?)?([6-9]\d{4}[ -]?\d{5})(?!\d)")


NEGATED = re.compile(r"(?i)\b(?:not|never|mat|na|nahi|nahin)\b|n't\b|मत|न करें|कभी न|ಬೇಡ")
NEGATABLE = {"creds", "app", "remote"}
DELIVERY = re.compile(r"(?i)delivery (?:partner|executive|agent|boy|person)|\b(?:driver|rider|captain)\b|at (?:your|the) door")
STUCK = re.compile(r"(?i)\b(?:held|seized|stuck|on hold|returned|undelivered|incomplete address|pending)\b|रुका|ರದ್ದು")
SECOND_PERSON = re.compile(r"(?i)\b(?:you|your|ur|u|aap|aapka|aapke|aapki|tum|tumhara)\b|आप|तुम|ನಿಮ್ಮ|ನೀವು")


def signals(text: str) -> dict[str, list[str]]:
    hits: dict[str, list[str]] = {}
    norm = unicodedata.normalize("NFC", text)
    for name, pats in COMPILED.items():
        for p in pats:
            for m in p.finditer(norm):
                # "Do not share your OTP with anyone" is advice, not a request.
                if name in NEGATABLE and NEGATED.search(norm[max(0, m.start() - 25) : m.end()]):
                    continue
                # Delivery and cab OTPs are meant to be told to the rider at your door.
                if name == "creds" and DELIVERY.search(norm[max(0, m.start() - 40) : m.end() + 60]):
                    continue
                hits.setdefault(name, []).append(m.group(0).strip())
                break
    if SECOND_PERSON.search(norm):
        hits["you"] = ["you"]
    return hits


def _ev(hits: dict[str, list[str]], *names: str) -> str:
    words = []
    for n in names:
        words += hits.get(n, [])[:2]
    return ", ".join(dict.fromkeys(w for w in words if w))


def check_text(text: str, report: Report | None = None) -> Report:
    rep = report or Report(text[:80] + ("..." if len(text) > 80 else ""), "text")
    h = signals(text)
    has = lambda *n: all(x in h for x in n)  # noqa: E731
    anyof = lambda *n: any(x in h for x in n)  # noqa: E731

    arrest = has("authority", "you") and anyof("threat", "id_misuse", "parcel")
    if arrest:
        sev = "critical" if anyof("secrecy", "pay", "creds", "urgency", "callback") else "high"
        rep.add("text", sev, "Digital arrest / fake police scam",
                "Police, CBI, customs or courts never arrest anyone over a phone or video call, never keep you on a call, "
                "and never ask you to transfer money to 'verify' it. This is the 'digital arrest' scam.",
                _ev(h, "authority", "threat", "id_misuse", "secrecy", "pay"))
    elif has("parcel") and (anyof("threat", "id_misuse", "creds") or has("pay") and STUCK.search(text)):
        rep.add("text", "high", "Fake courier / parcel scam",
                "Messages about a stuck or seized parcel that ask for a fee or details are a common trap.",
                _ev(h, "parcel", "pay", "threat"))

    urls = extract_urls(text)
    unofficial = [u for u in urls if not is_official(u)]
    if has("blocked") and (anyof("urgency", "app", "creds") or unofficial):
        sev = "critical" if unofficial or anyof("app", "creds", "authority", "callback") else "high"
        rep.add("text", sev, "Fake 'account blocked / KYC update' message",
                "Banks never ask you to update KYC through a WhatsApp or SMS link or app.", _ev(h, "blocked", "urgency", "app"))
    elif has("blocked", "you") and not arrest:
        rep.add("text", "medium", "Says your account or card will be blocked", "A pressure tactic used in KYC scams.", _ev(h, "blocked"))

    if has("delivery") and unofficial:
        shop = SHOPS.search(text)
        sneaky = [u for u in unofficial if registered_domain(_host(u)) in SHORTENERS or _host(u).rsplit(".", 1)[-1] in RISKY_TLDS]
        # No real shop/courier named + a link that is not theirs = fake tracking SMS.
        sev = "critical" if not shop or sneaky else "high"
        rep.add("text", sev, "Fake delivery / tracking message",
                ("It does not say which shop or courier the order is from, " if not shop else
                 f"It mentions {shop.group(0)}, but ") +
                "and the tracking link is not an official courier or shop website. If you did not order anything, "
                "it is bait: these links lead to fake 'pay Rs 25 redelivery fee' or 'update address' pages that steal card details.",
                _ev(h, "delivery") + ", " + ", ".join(unofficial[:2]))

    if has("power") and anyof("urgency", "callback", "app"):
        sev = "critical" if len(h["power"]) >= 2 and anyof("callback", "app") else "high"
        rep.add("text", sev, "Fake electricity disconnection message",
                "Electricity boards do not send disconnection threats with a personal number to call.", _ev(h, "power", "urgency", "callback"))

    if has("receive"):
        rep.add("text", "critical", "Asks you to scan or enter PIN to 'receive' money",
                "You never scan a QR code or enter your UPI PIN to receive money. Doing it SENDS money.", _ev(h, "receive"))

    if has("new_number") and anyof("pay") or len(h.get("new_number", [])) >= 2 and anyof("urgency"):
        rep.add("text", "critical", "Someone pretending to be family or a friend",
                "'I lost my phone, this is my new number, send money' is a common trick. Call the person on their OLD number first.",
                _ev(h, "new_number", "pay", "urgency"))

    if has("mistake") and anyof("pay", "receive") or len(h.get("mistake", [])) >= 2:
        rep.add("text", "critical", "'Sent you money by mistake' trick",
                "They send a fake credit SMS or a payment REQUEST and ask you to 'return' it. Check your bank app: "
                "if no money arrived, nothing needs returning. Never approve a request or scan their QR.",
                _ev(h, "mistake", "pay", "receive"))

    if has("prize") and anyof("pay", "creds", "app", "urgency"):
        fee = re.search(r"(?i)\b(?:fees?|charges?|deposit|tax|gst|tds)\b", text)
        sev = "critical" if fee or anyof("creds", "app") else "high"
        rep.add("text", sev, "Prize / lottery / reward scam", "Real prizes never ask for a fee, OTP or app install.", _ev(h, "prize", "pay", "app"))
    elif has("prize"):
        rep.add("text", "low", "Mentions a prize or reward", "", _ev(h, "prize"))

    if has("job") and anyof("pay", "invest", "prize") or len(h.get("job", [])) >= 2:
        sev = "critical" if len(h["job"]) >= 2 else "high"
        rep.add("text", sev, "Part-time job / task scam",
                "'Like videos and earn' jobs pay small amounts first, then ask you to deposit money for 'tasks' and never return it.",
                _ev(h, "job", "pay"))

    if has("invest"):
        n = len(h["invest"])
        sev = "critical" if n >= 3 or n >= 2 and has("pay") else "high" if n >= 2 or anyof("pay", "urgency", "job") else "medium"
        rep.add("text", sev, "Investment / trading tip scam",
                "Guaranteed or very high returns and private trading groups are hallmarks of investment fraud.", _ev(h, "invest"))

    if has("creds"):
        # Advice ("never share your OTP") and delivery OTPs are filtered out in
        # signals(), so what is left is someone actually asking for a code.
        rep.add("text", "critical", "Asks for an OTP, PIN or password",
                "No bank, company or officer will ever ask for your OTP, UPI PIN, CVV or password.", _ev(h, "creds"))
    if has("remote"):
        rep.add("text", "critical" if anyof("authority", "blocked", "pay", "creds") else "high",
                "Asks you to install a screen-sharing app",
                "AnyDesk, TeamViewer, QuickSupport and screen sharing let the caller see your OTPs and control your phone.", _ev(h, "remote"))

    if has("app"):
        apk_named = any(".apk" in w.lower() for w in h["app"])
        lure = anyof("blocked", "power", "prize", "pay", "authority", "parcel", "job")
        rep.add("text", "critical" if apk_named and lure else "high", "Asks you to download or install an app",
                "Apps sent on WhatsApp (.apk) steal OTPs and empty bank accounts. Install apps only from the Play Store.", _ev(h, "app"))

    if has("sextortion"):
        rep.add("text", "critical" if has("pay") else "high", "Blackmail / sextortion threat",
                "Do not pay. Paying never stops the threats. Report at cybercrime.gov.in or call 1930.", _ev(h, "sextortion"))

    if has("secrecy") and not anyof("authority"):
        rep.add("text", "medium", "Asks you to keep it secret", "Scammers isolate victims so nobody can warn them.", _ev(h, "secrecy"))
    if has("urgency") and anyof("pay", "creds", "app"):
        rep.add("text", "low", "Rushes you", "Pressure to act 'immediately' is a classic scam sign.", _ev(h, "urgency"))

    # Things inside the message: links, UPI IDs, phone numbers.
    for url in urls:
        check_url(url, rep)
    for uid in extract_upi_ids(text):
        check_upi_id(uid, rep)
    for m in PHONE_RE.finditer(text):
        rep.note("phones", re.sub(r"[ -]", "", m.group(1)))
    return rep
