# Config Baseline Audit

**Hardening scripts often check an OpenSSH server by grepping `sshd_config`. Does that give the same answer as the
server itself?**

Version `0.1.0` · Python 3.9+ · standard library only

`cfgaudit` audits an OpenSSH server configuration against a 12-rule hardening baseline. The rules follow the SSH
sections of the CIS Benchmarks and Mozilla's OpenSSH guidelines: no root login, no passwords, at most 4
authentication attempts, and so on. It reads the file **the way sshd reads it** (sshd_config(5)):
- keywords are case-insensitive, and **the first value wins**;
- settings after a `Match` line are not global;
- `Include` drop-ins are read in place, in sorted order, which is how Debian and Ubuntu ship `sshd_config.d/`;
- keywords that are not set take OpenSSH's defaults.

A grep-style script usually takes the last line of a keyword, sees `Match` blocks as global, and never opens
`Include`d files.

```bash
PYTHONPATH=src python3 -m cfgaudit.cli audit /etc/ssh/sshd_config
```

## Upstream default
OpenSSH's own `sshd_config` (openssh-portable, commit `ad8bbb1`), with only the defaults active, passes **5 of 12**
rules. It fails:
- root login (`prohibit-password`);
- password and keyboard-interactive logins (both on);
- 6 attempts per connection;
- a 120 s login grace time;
- no idle check;
- TCP forwarding on.

These are sensible defaults for compatibility, not for a hardened server.

## Experiment: this tool and a grep-style script against `sshd -T`
`sshd -T` prints the server's own effective settings and is used as the ground truth. The experiment writes 300
configs that contain the patterns real configs contain:
- duplicate keywords;
- `Match User …` blocks;
- `Include`d drop-ins;
- upper and lower case;
- comments.

Each config is read three ways and the 12 verdicts are compared.

```bash
PYTHONPATH=src python3 -m cfgaudit.cli agreement --n 300 --out results     # needs OpenSSH server (macOS has it)
```

## Results
To be filled after the run (`results/agreement.md`).

## Limitations
- The checks cover global settings only, not per-`Match` settings.
- One keyword per rule, and the defaults are those of OpenSSH 9.x.
- The configs are generated, with real-world patterns but not collected from real servers.

## Licence and citation
MIT. See `CITATION.cff`.
