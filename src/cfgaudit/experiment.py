"""Does the auditor agree with sshd itself? Each generated config is read three ways: by this tool, by a
grep-style script, and by `sshd -T` (the server's own view of its effective settings, the ground truth)."""
from __future__ import annotations

import json
import shutil
import subprocess
import tempfile
from collections import Counter
from pathlib import Path
from typing import Dict

from .baseline import RULES, audit
from .corpus import make_corpus
from .sshd import effective, naive, parse_sshd_T


def sshd_truth(cfg: Path, sshd: str, hostkey: str) -> Dict[str, str]:
    r = subprocess.run([sshd, "-T", "-f", str(cfg), "-h", hostkey], capture_output=True, text=True)
    if r.returncode != 0:
        raise RuntimeError(f"sshd -T failed for {cfg}: {r.stderr.strip()[:300]}")
    return parse_sshd_T(r.stdout)


def run(out: str, n: int = 300, sshd: str = "/usr/sbin/sshd") -> Dict:
    o = Path(out); o.mkdir(parents=True, exist_ok=True)
    work = Path(tempfile.mkdtemp(prefix="cfgaudit-"))
    key = work / "hostkey"
    subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(key)], check=True)
    version = subprocess.run([sshd, "-V"], capture_output=True, text=True)
    version = (version.stderr or version.stdout).strip().splitlines()[0] if (version.stderr or version.stdout) else "unknown"
    stats = {m: Counter() for m in ("this tool", "grep-style")}
    per_rule = {m: Counter() for m in stats}
    configs_wrong = Counter()
    for cfg in make_corpus(str(work / "corpus"), n):
        truth = audit(sshd_truth(cfg, sshd, str(key)))
        for m, view in (("this tool", effective(str(cfg))), ("grep-style", naive(str(cfg)))):
            verdict = audit(view)
            wrong = [r for r in truth if verdict[r] != truth[r]]
            false_pass = [r for r in wrong if verdict[r] and not truth[r]]
            stats[m]["checks"] += len(truth)
            stats[m]["wrong"] += len(wrong)
            stats[m]["false_pass"] += len(false_pass)
            stats[m]["false_fail"] += len(wrong) - len(false_pass)
            configs_wrong[m] += bool(wrong)
            per_rule[m].update(wrong)
    res = {"sshd": version, "configs": n, "rules": len(RULES),
           "methods": {m: {**dict(s), "configs_with_any_error": configs_wrong[m],
                           "per_rule_errors": dict(per_rule[m])} for m, s in stats.items()}}
    shutil.rmtree(work, ignore_errors=True)
    (o / "agreement.json").write_text(json.dumps(res, indent=1))
    (o / "agreement.md").write_text(markdown(res))
    return res


def markdown(res: Dict) -> str:
    L = [f"Ground truth: `{res['sshd']}` (`sshd -T`), {res['configs']} configs x {res['rules']} rules.", "",
         "| Reader | wrong verdicts | of which false pass | configs with any wrong verdict |", "|---|---|---|---|"]
    for m, s in res["methods"].items():
        L.append(f"| {m} | {s['wrong']} of {s['checks']} ({s['wrong']/s['checks']*100:.1f}%) | {s['false_pass']} | "
                 f"{s['configs_with_any_error']} of {res['configs']} |")
    return "\n".join(L) + "\n"
