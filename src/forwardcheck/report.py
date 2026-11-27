"""Findings, scoring and the final verdict."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field

# How much each severity adds to the risk score.
POINTS = {"info": 0, "low": 10, "medium": 25, "high": 50, "critical": 85}
ORDER = ["critical", "high", "medium", "low", "info"]

SCAM, SUSPICIOUS, OK = "scam", "suspicious", "no_red_flags"

ADVICE = {
    SCAM: "Do not open, install, pay or reply. Block the sender. If you already paid "
    "or shared an OTP, call 1930 (national cyber crime helpline) or report at "
    "cybercrime.gov.in right away.",
    SUSPICIOUS: "Be careful. Do not install anything, pay, or share OTPs or PINs. "
    "Confirm with the person or company through a number you already trust.",
    OK: "No known scam signs found. This does not prove it is safe: if someone is "
    "rushing you to pay or share a code, stop and check.",
}


@dataclass
class Finding:
    kind: str  # file, apk, image, qr, upi, link, text
    severity: str  # info, low, medium, high, critical
    title: str
    detail: str = ""
    evidence: str = ""

    @property
    def points(self) -> int:
        return POINTS[self.severity]


@dataclass
class Report:
    subject: str
    kind: str  # file, url, text
    findings: list[Finding] = field(default_factory=list)
    extracted: dict[str, list[str]] = field(default_factory=dict)

    def add(self, kind: str, severity: str, title: str, detail: str = "", evidence: str = "") -> None:
        if severity not in POINTS:
            raise ValueError(f"bad severity {severity!r}")
        for f in self.findings:
            if f.kind == kind and f.title == title:
                if POINTS[severity] > f.points:
                    f.severity, f.detail, f.evidence = severity, detail, evidence
                return
        self.findings.append(Finding(kind, severity, title, detail, evidence))

    def merge(self, other: "Report") -> None:
        for f in other.findings:
            self.add(f.kind, f.severity, f.title, f.detail, f.evidence)
        for key, values in other.extracted.items():
            self.note(key, *values)

    def note(self, key: str, *values: str) -> None:
        bucket = self.extracted.setdefault(key, [])
        for v in values:
            if v not in bucket:
                bucket.append(v)

    @property
    def score(self) -> int:
        pts = sorted((f.points for f in self.findings), reverse=True)
        if not pts:
            return 0
        return min(100, round(pts[0] + 0.4 * sum(pts[1:])))

    @property
    def verdict(self) -> str:
        s = self.score
        if s >= 75:
            return SCAM
        if s >= 25:  # any single medium finding is worth a warning
            return SUSPICIOUS
        return OK

    def sorted_findings(self) -> list[Finding]:
        return sorted(self.findings, key=lambda f: ORDER.index(f.severity))

    def to_dict(self) -> dict:
        return {
            "subject": self.subject,
            "kind": self.kind,
            "verdict": self.verdict,
            "score": self.score,
            "advice": ADVICE[self.verdict],
            "findings": [asdict(f) for f in self.sorted_findings()],
            "extracted": self.extracted,
        }
