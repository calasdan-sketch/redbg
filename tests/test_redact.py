import json
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from redbg.redact import (  # noqa: E402
    REDACTED,
    redact_event,
    redact_file,
    scan_file,
)
from redbg.replay import load_events  # noqa: E402


def _ev(**fields):
    base = {
        "v": 1,
        "id": "x",
        "ts": "t",
        "mono": 0.0,
        "type": "tool_call",
        "step": 1,
        "tool": "t",
        "args": {},
    }
    base.update(fields)
    return base


def test_redact_event_key_patterns():
    event = _ev(args={"api_key": "abc", "password": "hunter2", "path": "/tmp/x"})
    redacted, n = redact_event(event)
    assert redacted["args"]["api_key"] == REDACTED
    assert redacted["args"]["password"] == REDACTED
    assert redacted["args"]["path"] == "/tmp/x"
    assert n == 2


def test_redact_event_nested_and_lists():
    event = _ev(
        args={
            "config": {"auth": {"token": "tok123"}},
            "items": [{"secret": "s1"}, "plain"],
        }
    )
    redacted, n = redact_event(event)
    assert redacted["args"]["config"] == {"auth": REDACTED}  # wholesale: the
    # whole "auth" object is sensitive, not just the token inside it
    assert redacted["args"]["items"][0]["secret"] == REDACTED
    assert redacted["args"]["items"][1] == "plain"
    assert n == 2


def test_redact_event_value_patterns():
    event = _ev(args={"note": "key is sk-abcdefghijklmnop1234 ok"})
    redacted, n = redact_event(event)
    assert "sk-abcdefghijklmnop1234" not in redacted["args"]["note"]
    assert REDACTED in redacted["args"]["note"]
    assert n == 1


def test_redact_event_project_keys_and_pem_body():
    pem = "-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEA\n-----END RSA PRIVATE KEY-----"
    event = _ev(args={"note": "k=sk-proj-abcdefghijklmnop1234 " + pem + " tail"})
    redacted, _ = redact_event(event)
    note = redacted["args"]["note"]
    assert "abcdefghijklmnop" not in note
    assert "MIIEpAIBAAKCAQEA" not in note
    assert note.endswith(" tail")


def test_redact_event_does_not_mutate_input():
    event = _ev(args={"api_key": "abc"})
    redact_event(event)
    assert event["args"]["api_key"] == "abc"


def test_redact_file(tmp_path):
    src = tmp_path / "in.jsonl"
    dst = tmp_path / "out.jsonl"
    src.write_text(
        '{"v":1,"id":"a","ts":"t","mono":0,"type":"tool_call","step":1,'
        '"tool":"t","args":{"password":"pw"}}\n'
        '{"v":1,"id":"b","ts":"t","mono":0,"type":"tool_call","step":2,'
        '"tool":"t","args":{"path":"/x"}}\n'
    )
    stats = redact_file(str(src), str(dst))
    assert stats == {"events": 2, "redactions": 1, "dst": str(dst)}
    events = load_events(str(dst))
    assert events[0]["args"]["password"] == REDACTED
    assert events[1]["args"]["path"] == "/x"


def test_scan_file_finds_planted_secrets(tmp_path):
    path = tmp_path / "s.jsonl"
    path.write_text(
        '{"v":1,"id":"a","ts":"t","mono":0,"type":"tool_call","step":1,'
        '"tool":"t","args":{"api_key":"supersecretvalue"}}\n'
        '{"v":1,"id":"b","ts":"t","mono":0,"type":"response",'
        '"text":"here is sk-abcdefghijklmnop1234 in prose"}\n'
    )
    findings = scan_file(str(path))
    assert len(findings) == 2
    assert any("api_key" in f.reason for f in findings)
    assert any("secret pattern" in f.reason for f in findings)
    # Previews must be masked, not raw secrets.
    for finding in findings:
        assert "supersecretvalue" not in finding.preview
        assert "sk-abcdefghijklmnop1234" not in finding.preview


def test_scan_file_clean_passes_and_ignores_redacted(tmp_path):
    path = tmp_path / "s.jsonl"
    path.write_text(
        '{"v":1,"id":"a","ts":"t","mono":0,"type":"tool_call","step":1,'
        '"tool":"read","args":{"path":"/tmp/x","api_key":"[REDACTED]"}}\n'
    )
    assert scan_file(str(path)) == []


def test_scan_flags_structured_value_under_sensitive_key(tmp_path):
    """A secret dict nested under e.g. 'credentials' must not slip past scan."""
    import json as _json

    from redbg.redact import scan_file

    path = str(tmp_path / "nested.jsonl")
    with open(path, "w") as fh:
        fh.write(
            _json.dumps(
                {
                    "v": 1,
                    "id": "a",
                    "ts": "t",
                    "mono": 0.0,
                    "type": "tool_result",
                    "credentials": {"api_key": "sk-secret-not-really"},
                }
            )
            + "\n"
        )
    findings = scan_file(path)
    assert len(findings) == 1
    assert "credentials" in findings[0].reason
    assert "sk-secret" not in findings[0].preview  # contents not printed


def test_redact_free_text_credentials():
    """Secrets typed into a command or pasted into output are not under a
    sensitive KEY, so they must be caught by shape inside the string."""
    cmd = (
        "export GITHUB_TOKEN=abc123def456; "
        "curl -H 'Authorization: Bearer abcdef123456' https://x -u admin:s3cretpw"
    )
    out = "DATABASE_URL=postgres://user:pa55w0rd@host/db\npassword: letmein"
    redacted, n = redact_event(_ev(args={"command": cmd}, output=out))
    blob = json.dumps(redacted)
    for leaked in ("abc123def456", "abcdef123456", "s3cretpw", "pa55w0rd", "letmein"):
        assert leaked not in blob, leaked
    assert "GITHUB_TOKEN=" in blob and "postgres://user:" in blob  # context kept
    assert n >= 5


def test_redact_free_text_is_idempotent_and_spares_prose():
    event = _ev(args={"command": "export API_TOKEN=abc123def456"})
    once, n1 = redact_event(event)
    twice, n2 = redact_event(once)
    assert once == twice and n1 == 1 and n2 == 0
    prose, n = redact_event(
        _ev(args={"note": "the bearer authentication scheme; see https://a.b/c"})
    )
    assert n == 0


def test_scan_flags_free_text_credentials(tmp_path):
    p = tmp_path / "t.jsonl"
    p.write_text(json.dumps(_ev(output="password: letmein")) + "\n")
    assert scan_file(str(p))


# --- 0.2.2: more credential shapes -----------------------------------------

import pytest  # noqa: E402

_JWT = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dBjftJeZ4CVPmB92K27uhbUJU1p1r"
_SECRET_TEXTS = [
    ("my password is hunter2", "hunter2"),
    ("My Password is: Tr0ub4dor", "Tr0ub4dor"),
    ("the pw is hunter2 ok", "hunter2"),
    ("password for the db is s3cretpw", "s3cretpw"),
    ("Authorization: Basic dXNlcjpwYXNzd29yZA==", "dXNlcjpwYXNzd29yZA=="),
    ("key ASIAIOSFODNN7EXAMPLE here", "ASIAIOSFODNN7EXAMPLE"),
    ("sk_" "live_4eC39HqLyjWDarjtT1zdp7dc", "4eC39HqLyjWDarjtT1zdp7dc"),
    ("rk_" "live_4eC39HqLyjWDarjtT1zdp7dc", "4eC39HqLyjWDarjtT1zdp7dc"),
    ("token " + _JWT, _JWT),
    ("ghp_" + "a" * 36, "a" * 36),
    ("github_pat_" + "A1" * 20, "A1" * 20),
    ("xoxb-1234567890-abcdefghij", "1234567890-abcdefghij"),
    ("AIza" + "B" * 35, "B" * 35),
    (
        "-----BEGIN RSA PRIVATE KEY-----\nMIIBOgIBAAJBAK\n-----END RSA PRIVATE KEY-----",
        "MIIBOgIBAAJBAK",
    ),
]


@pytest.mark.parametrize("text,secret", _SECRET_TEXTS)
def test_free_text_secrets_redacted_and_scanned(text, secret, tmp_path):
    redacted, n = redact_event(_ev(output=text))
    assert secret not in redacted["output"]
    assert n >= 1
    p = tmp_path / "t.jsonl"
    p.write_text(json.dumps(_ev(output=text)) + "\n")
    assert scan_file(str(p))
    again, n2 = redact_event(redacted)  # idempotent
    assert n2 == 0 and again == redacted


@pytest.mark.parametrize(
    "text",
    [
        "Reset your password is easy",
        "password is required",
        "the password is not stored",
        "set a password is optional",
        "Authorization: Basic",
        "Basic authentication scheme",
        "a pw is a thing",
        "my password is",
        "see eyJ in the docs",
        "use the sk_live_ prefix for live keys",
    ],
)
def test_prose_false_positives_stay_clean(text):
    redacted, n = redact_event(_ev(output=text))
    assert redacted["output"] == text and n == 0
