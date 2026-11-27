"""Measure the message checker on the labelled corpus in data/messages.jsonl.

    python scripts/evaluate.py            # summary
    python scripts/evaluate.py -v         # also list every miss and false alarm

"Caught" = verdict 'scam'. "Flagged" = 'scam' or 'suspicious'.
A false alarm is any warning on a normal message.
"""

from __future__ import annotations

import json
import sys
from collections import Counter
from pathlib import Path

from forwardcheck import check_text

ROOT = Path(__file__).resolve().parent.parent


def main() -> int:
    verbose = "-v" in sys.argv
    rows = [json.loads(line) for line in (ROOT / "data" / "messages.jsonl").read_text(encoding="utf-8").splitlines() if line.strip()]
    c = Counter()
    for r in rows:
        v = check_text(r["text"]).verdict
        if r["label"] == "scam":
            c["scam"] += 1
            c["caught"] += v == "scam"
            c["flagged"] += v != "no_red_flags"
            if verbose and v != "scam":
                print(f"MISS  [{v}] {r['text'][:100]}")
        else:
            c["legit"] += 1
            c["false_alarm"] += v != "no_red_flags"
            if verbose and v != "no_red_flags":
                print(f"FALSE [{v}] {r['text'][:100]}")
    print(f"scam messages:   {c['scam']}  caught as scam {c['caught']} ({c['caught'] / c['scam']:.0%}), "
          f"flagged at least suspicious {c['flagged']} ({c['flagged'] / c['scam']:.0%})")
    print(f"normal messages: {c['legit']}  false alarms {c['false_alarm']} ({c['false_alarm'] / c['legit']:.0%})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
