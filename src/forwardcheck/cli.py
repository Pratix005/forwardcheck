"""Command line: forwardcheck <file | link | message> ..."""

from __future__ import annotations

import argparse
import json
import os
import sys

from . import __version__, check, check_text
from .report import ADVICE, Report

COLORS = {"critical": "\033[1;31m", "high": "\033[31m", "medium": "\033[33m", "low": "\033[36m", "info": "\033[2m"}
VERDICT = {"scam": ("\033[1;37;41m", " LIKELY SCAM "), "suspicious": ("\033[1;30;43m", " SUSPICIOUS "),
           "no_red_flags": ("\033[1;30;42m", " NO RED FLAGS ")}
RESET = "\033[0m"


def _color() -> bool:
    if os.environ.get("NO_COLOR") or not sys.stdout.isatty():
        return False
    if os.name == "nt":
        os.system("")  # enables ANSI escape handling in the Windows console  # noqa: S605,S607
    return True


def render(rep: Report, color: bool) -> str:
    c = (lambda code, s: f"{code}{s}{RESET}") if color else (lambda code, s: s)  # noqa: E731
    style, label = VERDICT[rep.verdict]
    lines = [f"{c(style, label)}  {rep.subject}  (risk {rep.score}/100)"]
    for f in rep.sorted_findings():
        lines.append(f"  {c(COLORS[f.severity], f.severity.upper().ljust(8))} {f.title}")
        if f.detail:
            lines.append(f"           {f.detail}")
        if f.evidence:
            lines.append(f"           {c(COLORS['info'], 'seen: ' + f.evidence)}")
    for key, values in rep.extracted.items():
        if key in ("links", "skipped") and len(values) <= 1 and rep.kind == "url":
            continue
        lines.append(f"  {c(COLORS['info'], key + ':')} {', '.join(values[:8])}")
    lines.append(f"  -> {ADVICE[rep.verdict]}")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(
        prog="forwardcheck",
        description="Check WhatsApp forwards (files, photos, QR codes, links, messages) for scam signs. Works offline.",
    )
    p.add_argument("items", nargs="*", help="files, links or message text ('-' reads a message from stdin)")
    p.add_argument("-t", "--text", action="append", default=[], help="treat this as message text")
    p.add_argument("--online", action="store_true", help="also follow redirects and look up domain age (sends the link's domain to rdap.org)")
    p.add_argument("--json", action="store_true", help="print JSON")
    p.add_argument("--serve", action="store_true", help="start the local web page")
    p.add_argument("--port", type=int, default=8787)
    p.add_argument("--version", action="version", version=f"forwardcheck {__version__}")
    a = p.parse_args(argv)

    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")

    if a.serve:
        from .web import serve

        serve(a.port)
        return 0
    if not a.items and not a.text:
        p.print_help()
        return 0

    reports = []
    for item in a.items:
        if item == "-":
            reports.append(check_text(sys.stdin.read()))
        else:
            reports.append(check(item, online=a.online))
    for t in a.text:
        rep = check_text(t)
        if a.online:
            from .online import check_online

            check_online(rep)
        reports.append(rep)

    if a.json:
        out = [r.to_dict() for r in reports]
        print(json.dumps(out[0] if len(out) == 1 else out, indent=2, ensure_ascii=False))
    else:
        color = _color()
        print("\n\n".join(render(r, color) for r in reports))
    worst = max((r.verdict for r in reports), key=["no_red_flags", "suspicious", "scam"].index)
    return {"no_red_flags": 0, "suspicious": 1, "scam": 2}[worst]


if __name__ == "__main__":
    raise SystemExit(main())
