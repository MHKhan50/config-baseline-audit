from cfgaudit.baseline import audit
from cfgaudit.corpus import make_corpus
from cfgaudit.sshd import effective, naive, parse_sshd_T


def test_first_value_wins_and_match_is_not_global(tmp_path):
    c = tmp_path / "sshd_config"
    c.write_text("PasswordAuthentication no\npasswordauthentication yes\nMatch User backup\n  PermitRootLogin yes\n")
    eff, grep = effective(str(c)), naive(str(c))
    assert eff["passwordauthentication"] == "no" and eff["permitrootlogin"] == "prohibit-password"
    assert grep["passwordauthentication"] == "yes" and grep["permitrootlogin"] == "yes"


def test_include_read_in_place(tmp_path):
    (tmp_path / "d").mkdir()
    (tmp_path / "d" / "50-cloud.conf").write_text("PasswordAuthentication yes\n")
    c = tmp_path / "sshd_config"
    c.write_text(f"Include {tmp_path}/d/*.conf\nPasswordAuthentication no\n")
    assert effective(str(c))["passwordauthentication"] == "yes"        # drop-in comes first, so it wins
    assert naive(str(c))["passwordauthentication"] == "no"


def test_defaults_and_rules(tmp_path):
    c = tmp_path / "sshd_config"
    c.write_text("# empty\n")
    v = audit(effective(str(c)))
    assert v["SSH-02"] is False and v["SSH-03"] is True and v["SSH-08"] is False
    assert audit(parse_sshd_T("maxauthtries 3\nlogingracetime 60\n"))["SSH-08"] is True


def test_corpus(tmp_path):
    paths = make_corpus(str(tmp_path), 20)
    assert len(paths) == 20 and all(p.exists() for p in paths)
    assert any(effective(str(p)) != naive(str(p)) for p in paths)
