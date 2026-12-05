from __future__ import annotations

import argparse
import json

from .baseline import RULES, audit
from .experiment import run
from .sshd import effective


def main(argv=None):
    ap = argparse.ArgumentParser(description="OpenSSH server baseline audit")
    sub = ap.add_subparsers(dest="cmd", required=True)
    a = sub.add_parser("audit", help="audit one sshd_config"); a.add_argument("config")
    a.add_argument("--json", action="store_true")
    e = sub.add_parser("agreement", help="compare with sshd -T on generated configs (needs OpenSSH server)")
    e.add_argument("--n", type=int, default=300); e.add_argument("--sshd", default="/usr/sbin/sshd")
    e.add_argument("--out", default="results")
    g = sub.add_parser("debug", help="show one generated config next to what sshd -T and this tool read")
    g.add_argument("--sshd", default="/usr/sbin/sshd")
    x = ap.parse_args(argv)
    if x.cmd == "debug":
        import subprocess, tempfile
        from pathlib import Path
        from .corpus import make
        from .sshd import naive, parse_sshd_T
        d = Path(tempfile.mkdtemp()); c = make(d, 0)
        print(c.read_text())
        key = str(d / "k")
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", key], check=True)
        r = subprocess.run([x.sshd, "-T", "-f", str(c), "-h", key], capture_output=True, text=True)
        print("return code", r.returncode, "| stderr:", r.stderr.strip()[:400])
        print("stdout lines:", len(r.stdout.splitlines()), "| first lines:", r.stdout.splitlines()[:3])
        t, e, n = parse_sshd_T(r.stdout), effective(str(c)), naive(str(c))
        for rule in RULES:
            print(f"{rule.keyword:30s} sshd-T={t.get(rule.keyword, '<missing>'):18s} tool={e[rule.keyword]:18s} grep={n[rule.keyword]}")
        return
    if x.cmd == "audit":
        eff = effective(x.config)
        verdict = audit(eff)
        if x.json:
            print(json.dumps({r.id: {"keyword": r.keyword, "value": eff[r.keyword], "pass": verdict[r.id]} for r in RULES}, indent=1))
        else:
            for r in RULES:
                print(f"{'PASS' if verdict[r.id] else 'FAIL'}  {r.id} [{r.severity}] {r.text}: {r.keyword} {eff[r.keyword]}")
            print(f"{sum(verdict.values())}/{len(RULES)} rules pass")
    else:
        run(x.out, x.n, x.sshd)
        print(open(f"{x.out}/agreement.md").read())


if __name__ == "__main__":
    main()
