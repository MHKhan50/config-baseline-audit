"""A hardening baseline for OpenSSH servers (after the CIS Benchmarks' SSH section and Mozilla's OpenSSH guidelines).

Each rule is a check on one effective setting; the verdict is pass or fail.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Callable, Dict, List


def _num(v: str) -> float:
    v = v.lower()
    mult = {"s": 1, "m": 60, "h": 3600}.get(v[-1:], 1) if v[-1:].isalpha() else 1
    try:
        return float(v[:-1] if v[-1:].isalpha() else v) * mult
    except ValueError:
        return float("nan")


@dataclass(frozen=True)
class Rule:
    id: str
    keyword: str
    text: str
    check: Callable[[str], bool]
    severity: str


RULES: List[Rule] = [
    Rule("SSH-01", "permitrootlogin", "root cannot log in", lambda v: v == "no", "high"),
    Rule("SSH-02", "passwordauthentication", "password logins are off", lambda v: v == "no", "high"),
    Rule("SSH-03", "permitemptypasswords", "empty passwords are refused", lambda v: v == "no", "high"),
    Rule("SSH-04", "kbdinteractiveauthentication", "keyboard-interactive logins are off", lambda v: v == "no", "medium"),
    Rule("SSH-05", "hostbasedauthentication", "host-based logins are off", lambda v: v == "no", "medium"),
    Rule("SSH-06", "ignorerhosts", ".rhosts files are ignored", lambda v: v == "yes", "medium"),
    Rule("SSH-07", "x11forwarding", "X11 forwarding is off", lambda v: v == "no", "low"),
    Rule("SSH-08", "maxauthtries", "at most 4 attempts per connection", lambda v: _num(v) <= 4, "medium"),
    Rule("SSH-09", "logingracetime", "login must finish within 60 s", lambda v: 0 < _num(v) <= 60, "low"),
    Rule("SSH-10", "clientaliveinterval", "idle sessions are checked at least every 5 min", lambda v: 0 < _num(v) <= 300, "low"),
    Rule("SSH-11", "permituserenvironment", "users cannot set server environment", lambda v: v == "no", "medium"),
    Rule("SSH-12", "allowtcpforwarding", "TCP forwarding is off", lambda v: v == "no", "low"),
]


def audit(settings: Dict[str, str]) -> Dict[str, bool]:
    return {r.id: bool(r.check(settings.get(r.keyword, ""))) for r in RULES}
