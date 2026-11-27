import pytest

from forwardcheck import check, check_text

SCAMS = [
    # digital arrest
    "This is Mumbai Police cyber cell. A parcel in your name with MDMA was seized by customs. Your Aadhaar is linked to "
    "money laundering. Stay on video call, do not tell anyone. Transfer Rs 2,50,000 for verification.",
    "Main CBI officer bol raha hoon. Aapke Aadhaar par money laundering case registered hai, arrest warrant nikla hai. "
    "Kisi ko mat batana, turant 50000 transfer karo.",
    "मैं पुलिस से बोल रहा हूँ। आपके आधार का इस्तेमाल मनी लॉन्ड्रिंग में हुआ है, आपका वारंट निकला है। किसी को मत बताना, तुरंत पैसे भेजें।",
    # KYC
    "Dear customer your SBI YONO account will be blocked today. Update PAN immediately: http://sbi-kyc-update.top/login",
    "HDFC: Your netbanking will be suspended. Complete KYC now bit.ly/3xKyc9",
    # electricity
    "Dear consumer, your electricity power will be disconnected tonight at 9:30 pm as previous month bill was not "
    "updated. Please immediately contact our electricity officer 9876543210",
    # refund QR / PIN
    "Sir I sent the refund. Please scan the QR code and enter your UPI PIN to receive Rs 3000.",
    # OTP request
    "Hello I am from Amazon customer care, your prize of Rs 25000 is ready. Please share the OTP you received to claim.",
    # job scam
    "Part time job! Like YouTube videos and earn Rs 3000 daily. Join our telegram, prepaid task gives 30% profit.",
    # APK lure
    "RTO traffic challan of Rs 500 is pending. Download the app to pay: RTO_Challan.apk",
    # remote access
    "Sir your account is blocked, install AnyDesk and share the code so our team can fix it.",
    # Kannada KYC block
    "ನಿಮ್ಮ ಬ್ಯಾಂಕ್ ಖಾತೆ ಬ್ಲಾಕ್ ಆಗುತ್ತದೆ. ತಕ್ಷಣ OTP ಹೇಳಿ.",
    # investment
    "Join our VIP group for stock tips. Guaranteed returns 40% monthly, institutional account IPO allotment.",
]

CLEAN = [
    "Hi beta, call me when you are free. Dinner at 8?",
    "482913 is your OTP for login to HDFC Bank NetBanking. Do not share it with anyone. -HDFC Bank",
    "Your Amazon order has been shipped. Track your parcel at https://www.amazon.in/gp/your-account/order-history",
    "Police arrested two men for chain snatching in Jayanagar on Sunday, the newspaper said.",
    "Your electricity bill of Rs 840 for November is due on 5 Dec. Pay at https://bescom.co.in",
    "Happy Diwali to you and your family! May this year bring joy.",
    "Rs 500 debited from a/c XX1234 on 25-11 to UPI ref 33221. Not you? Call 1930 or SMS BLOCK to 9223008333 -SBI",
    "Meeting moved to 4 pm. Please share the slides before that.",
    "Never share your UPI PIN or OTP with anyone. RBI says: Be aware, be safe.",
]


@pytest.mark.parametrize("msg", SCAMS)
def test_scams_are_caught(msg):
    rep = check_text(msg)
    assert rep.verdict == "scam", rep.to_dict()


@pytest.mark.parametrize("msg", CLEAN)
def test_normal_messages_are_not_flagged(msg):
    rep = check_text(msg)
    assert rep.verdict == "no_red_flags", rep.to_dict()


def test_digital_arrest_named():
    rep = check_text(SCAMS[0])
    assert any("Digital arrest" in f.title for f in rep.findings)


def test_extracts_contacts():
    rep = check_text("Pay the fine to cbi.officer@ybl or call +91 98765 43210, visit sbi-reward.xyz")
    assert "cbi.officer@ybl" in rep.extracted["upi_ids"]
    assert "9876543210" in rep.extracted["phones"]
    assert any("sbi-reward.xyz" in u for u in rep.extracted["links"])
    assert any("official body" in f.title for f in rep.findings)


def test_email_is_not_upi():
    rep = check_text("Mail me at someone@gmail.com")
    assert "upi_ids" not in rep.extracted


def test_check_dispatches_link_vs_text():
    assert check("https://www.onlinesbi.sbi/").kind == "url"
    assert check("hello there").kind == "text"
