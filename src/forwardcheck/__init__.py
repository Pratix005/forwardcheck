"""forwardcheck: check WhatsApp forwards (files, photos, QR codes, links and
messages) for Indian scam patterns, fully offline.

    >>> import forwardcheck
    >>> forwardcheck.check_text("Your SBI account will be blocked today, update KYC at sbi-kyc.top").verdict
    'scam'
"""

from __future__ import annotations

import os
import re

from .files import check_bytes
from .links import check_url
from .report import Report
from .text import check_text

__version__ = "0.1.0"
__all__ = ["check", "check_bytes", "check_file", "check_text", "check_url", "Report", "__version__"]


def check_file(path: str | os.PathLike, online: bool = False) -> Report:
    with open(path, "rb") as f:
        data = f.read(64 * 1024 * 1024 + 1)
    rep = check_bytes(data, os.path.basename(os.fspath(path)))
    if online:
        from .online import check_online

        check_online(rep)
    return rep


_LINK_ONLY = re.compile(r"(?i)^(?:https?://|hxxps?://|upi://|www\.)\S+$|^[a-z0-9-]+(?:\.[a-z0-9-]+)+(?:/\S*)?$")


def check(thing: str, online: bool = False) -> Report:
    """Check a file path, a link or a message, whichever it looks like."""
    thing = thing.strip()
    if len(thing) < 1024 and os.path.isfile(thing):
        return check_file(thing, online)
    if _LINK_ONLY.match(thing):
        rep = check_url(thing)
    else:
        rep = check_text(thing)
    if online:
        from .online import check_online

        check_online(rep)
    return rep
