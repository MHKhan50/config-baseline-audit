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
    x = ap.parse_args(argv)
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
