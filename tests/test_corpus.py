"""Every labelled message in data/messages.jsonl must keep its verdict, so a
rule change that fixes one scam cannot quietly break another."""

import json
from pathlib import Path

import pytest

from forwardcheck import check_text

ROWS = [json.loads(line) for line in (Path(__file__).parent.parent / "data" / "messages.jsonl").read_text(encoding="utf-8").splitlines() if line.strip()]


@pytest.mark.parametrize("row", ROWS, ids=[r["text"][:40] for r in ROWS])
def test_corpus(row):
    rep = check_text(row["text"])
    if row["label"] == "scam":
        assert rep.verdict == "scam", [f.title for f in rep.findings]
    else:
        assert rep.verdict == "no_red_flags", [f.title for f in rep.findings]
