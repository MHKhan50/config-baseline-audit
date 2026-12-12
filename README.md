# Config Baseline Audit

[![DOI](https://zenodo.org/badge/DOI/10.5281/zenodo.25128631.svg)](https://doi.org/10.5281/zenodo.25128631)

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
The ground truth is `sshd -T` from OpenSSH 10.5p1 (macOS): 300 generated configs × 12 rules = 3,600 verdicts.

| Reader | wrong verdicts | of which false pass | configs with any wrong verdict |
|---|---|---|---|
| **this tool** | **0 of 3,600 (0.0%)** | 0 | **0 of 300** |
| grep-style script | 632 of 3,600 (17.6%) | 316 | 261 of 300 (87%) |

![Wrong verdicts, this tool against a grep-style check](figures/wrong_verdicts.png)

What this shows:
1. **Reading the file the way sshd does gives exactly sshd's answer** on all 3,600 verdicts.
2. **A grep-style check is wrong for 87% of these configs,** and half of its errors are **false passes**: it reports
   a server as hardened when it is not. The causes are the ones sshd's manual documents:
   - the first value wins, not the last;
   - `Match` blocks are not global (for example, a `MaxAuthTries 3` that applies only to one user);
   - `Include`d drop-ins are read first and can switch password logins back on.
3. **Parsing `sshd -T` needs care too.** OpenSSH 10.5 prints keywords in mixed case (`PermitRootLogin`), where
   earlier versions printed lower case. The first run of this experiment read nothing for that reason. The parser now
   ignores case.

The 87% applies to this corpus, in which half the configs use drop-ins and half use `Match` blocks. It shows how often
the pitfalls bite when those patterns are present, not how common they are on real servers.

## Limitations
- The checks cover global settings only, not per-`Match` settings.
- One keyword per rule, and the defaults are those of OpenSSH 9.x.
- The configs are generated, with real-world patterns but not collected from real servers.

## Licence and citation
MIT. See `CITATION.cff`.
