"""Generate sshd_config variants that contain the patterns real configs contain and simple scripts misread:
duplicate keywords, Match blocks, Include drop-in files (as Debian and Ubuntu ship), mixed case and comments."""
from __future__ import annotations

import random
from pathlib import Path
from typing import Dict, List

VALUES = {
    "PermitRootLogin": ["no", "yes", "prohibit-password"], "PasswordAuthentication": ["no", "yes"],
    "PermitEmptyPasswords": ["no", "yes"], "KbdInteractiveAuthentication": ["no", "yes"],
    "HostbasedAuthentication": ["no", "yes"], "IgnoreRhosts": ["yes", "no"], "X11Forwarding": ["no", "yes"],
    "MaxAuthTries": ["3", "4", "6", "10"], "LoginGraceTime": ["30", "60", "2m", "120"],
    "ClientAliveInterval": ["0", "120", "300", "600"], "PermitUserEnvironment": ["no", "yes"],
    "AllowTcpForwarding": ["no", "yes"],
}


def _case(rng: random.Random, k: str) -> str:
    return rng.choice([k, k.lower(), k.upper()]) if rng.random() < 0.2 else k


def make(folder: Path, i: int, seed: int = 2026) -> Path:
    """Write config i (and its drop-in directory) under folder; return the main file."""
    rng = random.Random(f"{seed}-{i}")
    d = folder / f"cfg{i:04d}"
    (d / "sshd_config.d").mkdir(parents=True, exist_ok=True)
    keys = list(VALUES)
    main: List[str] = ["# generated sshd_config"]
    if rng.random() < 0.5:                                    # Debian/Ubuntu style drop-ins, read first
        main.append(f"Include {d}/sshd_config.d/*.conf")
        for j in range(rng.randint(1, 2)):
            drop = [f"{_case(rng, k)} {rng.choice(VALUES[k])}" for k in rng.sample(keys, rng.randint(1, 4))]
            (d / "sshd_config.d" / f"{10 * (j + 1):02d}-local.conf").write_text("\n".join(drop) + "\n")
    for k in rng.sample(keys, rng.randint(4, len(keys))):
        main.append(f"{_case(rng, k)} {rng.choice(VALUES[k])}")
        if rng.random() < 0.25:                               # duplicate later in the file
            main.append(f"#  changed later\n{_case(rng, k)} {rng.choice(VALUES[k])}")
    if rng.random() < 0.5:                                    # a Match block at the end
        main.append(f"Match User {rng.choice(['backup', 'deploy', 'admin'])}")
        for k in rng.sample(["PasswordAuthentication", "PermitRootLogin", "X11Forwarding", "AllowTcpForwarding",
                             "MaxAuthTries"], rng.randint(1, 3)):
            main.append(f"    {k} {rng.choice(VALUES[k])}")
    path = d / "sshd_config"
    path.write_text("\n".join(main) + "\n")
    return path


def make_corpus(folder: str, n: int) -> List[Path]:
    Path(folder).mkdir(parents=True, exist_ok=True)
    return [make(Path(folder), i) for i in range(n)]
