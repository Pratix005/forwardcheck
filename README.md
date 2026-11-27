# forwardcheck

Checks the things people get forwarded on WhatsApp (APK files, photos, QR codes, UPI links, web links and plain messages) for the scam patterns common in India, and explains each finding in plain language.

It runs on your own computer. Nothing is uploaded unless you pass `--online`. Files are read as bytes and never opened, installed or executed.

```
$ forwardcheck "RTO Challan.apk"
 LIKELY SCAM   RTO Challan.apk  (risk 100/100)
  CRITICAL Known scam app name ('RTO')
  CRITICAL App can read your SMS, including bank OTPs
  CRITICAL App can catch incoming SMS, including bank OTPs
  CRITICAL Pretends to be a 'RTO' app
  HIGH     This is an Android app (APK)
  HIGH     App can draw fake screens on top of your bank or UPI app
  apk_package: com.rto.echallan.pay
  apk_permissions: INTERNET, READ_SMS, RECEIVE_SMS, SYSTEM_ALERT_WINDOW
  -> Do not open, install, pay or reply. Block the sender. ...
```

## Install

```
pip install forwardcheck            # core: no dependencies
pip install "forwardcheck[image]"   # + reading QR codes and pixel-level steganography checks (Pillow, zxing-cpp)
```

Python 3.10+.

## Use

```
forwardcheck suspicious.apk photo.jpg            # files
forwardcheck "http://sbi-kyc-update.top/login"   # a link
forwardcheck "upi://pay?pa=...&tn=refund"        # a UPI link (what a payment QR contains)
forwardcheck -t "This is Mumbai Police cyber cell..."   # a message
forwardcheck --serve                             # local web page: paste text, drop a file, or Ctrl+V a screenshot
forwardcheck --json ...                          # machine-readable output
```

Exit code: 0 no red flags, 1 suspicious, 2 likely scam.

From Python:

```python
import forwardcheck
rep = forwardcheck.check_file("IMG-20261127-WA0004.jpg")
rep.verdict, rep.score, [f.title for f in rep.findings]
```

## What it checks

| Input | Checks |
|---|---|
| Any file | Real type from magic bytes vs. the name (an APK called `.jpg`), double extensions (`bill.pdf.apk`), right-to-left override characters in names, known lure names (RTO challan, PM Kisan, wedding invitation, bank rewards) |
| APK | Parses the binary `AndroidManifest.xml` directly (no Android SDK) for permissions used by Indian banking trojans: SMS read/receive, accessibility service, notification listener, overlays, device admin, call forwarding; fake bank/government package names; nested APKs/dex (droppers) |
| JPEG / PNG | Data appended after the image end (a zip/APK/program glued onto a photo), payloads in metadata and text chunks, unknown large PNG chunks. Phone-camera trailers (motion photos, Samsung/Google data) are recognised and not flagged |
| PNG / BMP | Chi-square test for LSB steganography (needs Pillow) |
| Images | QR codes are decoded and the content is checked like any link or UPI request (needs zxing-cpp) |
| UPI | `upi://pay` decoded into "you will pay X to Y"; "receive/refund/cashback" wording on a payment request; payee names claiming to be banks or police; AutoPay mandates |
| Links | Lookalikes of ~35 Indian banks, payment apps and government sites (`sbi-kyc-update.top`, `paytrn`, Cyrillic `pаytm`); shorteners; free hosting and form builders; IP-address hosts; `user@host` tricks; `.apk` downloads; throwaway TLDs |
| Messages | English, Hinglish, Hindi and Kannada patterns for digital arrest, courier/customs, KYC/account blocking, electricity disconnection, scan-to-receive, OTP/PIN requests, screen-sharing apps, prize/lottery fees, task jobs, investment groups, "new number" family impersonation, "sent by mistake", sextortion. Also extracts links, UPI IDs and phone numbers and checks them |
| Zip / PDF / Office / HTML | Zip bombs, encrypted zips, programs inside archives; PDF `/Launch`, JavaScript and link targets; Office macros; saved phishing pages |

With `--online` it also follows redirects (HEAD requests only, no page is downloaded) and looks up the domain's registration date via RDAP. This sends the domain to `rdap.org` and contacts the link's server, so it is off by default.

## How the message checker decides

Single words are weak evidence: "police" appears in news, "OTP" in every bank SMS. Rules fire on **combinations**. For example, a digital-arrest finding needs an authority (police, CBI, customs...), a threat or an ID-misuse claim, and the message has to be addressed to *you*. Advice is filtered out: "do not share your OTP with anyone" is not a request for an OTP, and neither is "share the OTP with your delivery partner".

Each finding has a severity. The risk score is the strongest finding plus 40% of the rest, capped at 100. A score of 75 or more is "likely scam", and 25 or more is "suspicious".

## How well it works (honestly)

`data/messages.jsonl` holds 72 hand-written messages (36 scam, 36 normal), written to look like real ones. They were added in three batches of 24. Each batch was run **before** I adjusted any rules for it:

| Batch (unseen at the time) | Rated "scam" | Rated at least "suspicious" | False alarms on normal messages |
|---|---|---|---|
| 2 | 6/12 | 10/12 | 3/12 |
| 3 | 4/12 | 10/12 | 0/12 |

After tuning, all 72 pass, and they are now a regression test (`pytest`, `python scripts/evaluate.py`). Those 100% numbers are on data the rules were fitted to, so they don't show real-world accuracy. The fair summary: on new wording, the rules usually warn (about 80% at least "suspicious") but often don't reach "scam" confidence. That is the main weakness and the reason for the roadmap's ML item.

The messages are written by me, not collected from real victims, so they are cleaner than real scams (no typos, mixed scripts or images of text).

## Limits

- Rules, not understanding. New scripts and wording will get through until rules are added.
- Images of text (a screenshot of a fake notice) are not read. OCR is on the roadmap.
- Voice notes and calls are not covered.
- The APK check reads the manifest only. It does not decompile code or check signing certificates, so a malicious app that asks for few permissions can look mild.
- LSB steganography detection is a statistical test. It only works on lossless images, can be fooled, and can misfire on synthetic images (it skips images with few distinct colours).
- A clean result is not proof of safety.

## Safety notes for contributors

Test files are generated in memory by `tests/samples.py` (fake APKs with a hand-built binary manifest, doctored images). Do not add real malware samples to the repo.

## Roadmap

- Small multilingual text classifier trained on a larger labelled set, combined with the rules
- OCR for screenshots of messages and fake notices
- More languages (Tamil, Telugu, Marathi, Bengali)
- APK signing-certificate and code checks
- A WhatsApp bot front end

## Licence

Apache-2.0
