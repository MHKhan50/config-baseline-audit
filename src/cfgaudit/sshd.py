"""Effective global settings of an sshd_config, following OpenSSH's rules (sshd_config(5)):

- keywords are case-insensitive; for most keywords the FIRST value obtained is used;
- lines after a `Match` line apply only when that Match is satisfied, so they are not global settings;
- `Include` reads files (glob patterns, sorted) in place; relative paths are relative to /etc/ssh;
- unset keywords take OpenSSH's built-in defaults.
"""
from __future__ import annotations

import glob
import os
import shlex
from typing import Dict, List, Optional, Tuple

# OpenSSH 9.x defaults for the keywords the baseline checks
DEFAULTS = {
    "permitrootlogin": "prohibit-password", "passwordauthentication": "yes", "permitemptypasswords": "no",
    "x11forwarding": "no", "maxauthtries": "6", "logingracetime": "120", "ignorerhosts": "yes",
    "hostbasedauthentication": "no", "kbdinteractiveauthentication": "yes", "pubkeyauthentication": "yes",
    "clientaliveinterval": "0", "allowtcpforwarding": "yes", "permituserenvironment": "no",
}
ALIASES = {"challengeresponseauthentication": "kbdinteractiveauthentication"}


def _lines(path: str, base: str, depth: int = 0) -> List[Tuple[str, str, bool]]:
    """(keyword, value, inside_match) in file order, with Include expanded."""
    if depth > 16:
        raise ValueError("Include nested too deeply")
    out, in_match = [], False
    with open(path, encoding="utf-8", errors="replace") as f:
        for raw in f:
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            parts = line.replace("=", " ", 1).split(None, 1) if "=" in line.split(None, 1)[0] else line.split(None, 1)
            key = parts[0].lower()
            val = parts[1].strip() if len(parts) > 1 else ""
            key = ALIASES.get(key, key)
            if key == "match":
                in_match = True
                continue
            if key == "include":
                for pat in shlex.split(val):
                    pat = pat if os.path.isabs(pat) else os.path.join(base, pat)
                    for p in sorted(glob.glob(pat)):
                        out += [(k, v, m or in_match) for k, v, m in _lines(p, base, depth + 1)]
                continue
            out.append((key, val, in_match))
    return out


def effective(path: str, base: Optional[str] = None) -> Dict[str, str]:
    """Global effective value per keyword: first occurrence outside any Match block, else the default."""
    eff: Dict[str, str] = {}
    for key, val, in_match in _lines(path, base or os.path.dirname(os.path.abspath(path))):
        if not in_match and key not in eff:
            eff[key] = val.split()[0].lower() if val else ""
    return {**DEFAULTS, **eff}


def naive(path: str) -> Dict[str, str]:
    """What a grep-style script sees: the LAST occurrence of each keyword in this file, Match and Include ignored."""
    eff: Dict[str, str] = {}
    with open(path, encoding="utf-8", errors="replace") as f:
        for raw in f:
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            parts = line.split(None, 1)
            key = ALIASES.get(parts[0].lower(), parts[0].lower())
            if len(parts) > 1 and key not in ("match", "include"):
                eff[key] = parts[1].split()[0].lower()
    return {**DEFAULTS, **eff}


def parse_sshd_T(text: str) -> Dict[str, str]:
    """Parse `sshd -T` output (lower-case keyword, value) into the same form."""
    out = {}
    for line in text.splitlines():
        parts = line.strip().split(None, 1)
        if parts:
            key = parts[0].lower()
            out[ALIASES.get(key, key)] = parts[1].split()[0].lower() if len(parts) > 1 else ""
    return out
