"""Opt-in network checks. Off by default: nothing leaves your computer unless
you pass --online.

- follow redirects with HEAD requests (no page body is downloaded or run)
- ask RDAP (the public WHOIS replacement) how old the domain is
"""

from __future__ import annotations

import json
import urllib.error
import urllib.request
from datetime import datetime, timezone
from urllib.parse import urljoin, urlsplit

from .links import check_url, registered_domain
from .report import Report

UA = "forwardcheck (scam link checker)"
TIMEOUT = 6


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):  # noqa: ANN002, ANN003
        return None


_opener = urllib.request.build_opener(_NoRedirect)


def follow(url: str, hops: int = 6) -> list[str]:
    chain = [url]
    for _ in range(hops):
        req = urllib.request.Request(chain[-1], method="HEAD", headers={"User-Agent": UA})
        try:
            with _opener.open(req, timeout=TIMEOUT):
                return chain
        except urllib.error.HTTPError as e:
            loc = e.headers.get("Location") if 300 <= e.code < 400 else None
            if not loc:
                return chain
            chain.append(urljoin(chain[-1], loc))
        except (urllib.error.URLError, TimeoutError, ValueError, OSError):
            return chain
    return chain


def domain_age_days(domain: str) -> int | None:
    req = urllib.request.Request(f"https://rdap.org/domain/{domain}", headers={"User-Agent": UA, "Accept": "application/rdap+json"})
    try:
        with urllib.request.urlopen(req, timeout=TIMEOUT) as r:  # noqa: S310 - fixed https URL
            data = json.load(r)
    except (urllib.error.URLError, TimeoutError, ValueError, OSError):
        return None
    for ev in data.get("events", []):
        if ev.get("eventAction") == "registration":
            try:
                when = datetime.fromisoformat(ev["eventDate"].replace("Z", "+00:00"))
            except (KeyError, ValueError):
                return None
            return (datetime.now(timezone.utc) - when).days
    return None


def check_online(rep: Report) -> None:
    for url in list(rep.extracted.get("links", [])):
        full = url if "://" in url else "http://" + url
        chain = follow(full)
        if len(chain) > 1:
            rep.note("redirects", " -> ".join(chain))
            final = chain[-1]
            if registered_domain(urlsplit(final).hostname or "") != registered_domain(urlsplit(full).hostname or ""):
                rep.add("link", "low", "Link jumps to a different website", f"It ends up at {final}.", final)
            check_url(final, rep)
        host = urlsplit(chain[-1]).hostname or ""
        reg = registered_domain(host)
        age = domain_age_days(reg) if reg and "." in reg else None
        if age is not None:
            rep.note("domain_age_days", f"{reg}: {age}")
            if age < 30:
                rep.add("link", "high", "Website was created in the last month",
                        f"{reg} is only {age} days old. Scam sites are thrown away and replaced every few weeks.", reg)
            elif age < 180:
                rep.add("link", "medium", "Website is less than 6 months old", f"{reg} is {age} days old.", reg)
