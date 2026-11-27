import json
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from redbg import Session, import_events  # noqa: E402
from redbg.importer import import_file  # noqa: E402


def _otel_spans():
    return [
        {
            "name": "llm.chat",
            "startTime": "2026-10-19T10:00:00Z",
            "endTime": "2026-10-19T10:00:01Z",
            "attributes": {"output": "let me read the file"},
        },
        {
            "name": "tool.read_file",
            "startTime": "2026-10-19T10:00:02Z",
            "endTime": "2026-10-19T10:00:03Z",
            "attributes": {
                "tool.name": "read_file",
                "tool.args": {"path": "x.py"},
                "tool.output": "print(1)",
            },
        },
    ]


def test_import_otel_spans():
    events = import_events(_otel_spans())
    types = [e["type"] for e in events]
    assert types == [
        "session_start",
        "response",
        "tool_call",
        "tool_result",
        "session_end",
    ]
    call = next(e for e in events if e["type"] == "tool_call")
    assert call["tool"] == "read_file"
    assert call["args"] == {"path": "x.py"}
    assert call["step"] == 1
    result = next(e for e in events if e["type"] == "tool_result")
    assert result["ok"] is True
    assert result["output"] == "print(1)"


def test_import_langfuse_observations():
    obj = {
        "observations": [
            {
                "type": "GENERATION",
                "name": "gpt-x",
                "input": "hi",
                "output": "hello",
                "startTime": "2026-10-19T10:00:00Z",
            },
            {
                "type": "SPAN",
                "name": "tool.exec",
                "input": {"cmd": "ls"},
                "output": "a b",
                "startTime": "2026-10-19T10:00:01Z",
            },
        ]
    }
    events = import_events(obj)
    gen = next(e for e in events if e["type"] == "response")
    assert gen["text"] == "hello"
    call = next(e for e in events if e["type"] == "tool_call")
    assert call["tool"] == "exec"
    assert call["args"] == {"cmd": "ls"}


def test_import_traces_wrapper_and_unknown_spans_become_notes():
    obj = {
        "traces": [
            {
                "spans": [
                    {"name": "mystery-span", "attributes": {"k": "v"}},
                ]
            }
        ]
    }
    events = import_events(obj)
    note = next(e for e in events if e["type"] == "note")
    assert "mystery-span" in note["text"]


def test_import_string_args_parsed_as_json():
    events = import_events(
        [
            {"name": "tool.echo", "attributes": {"tool.args": '{"a": 1}'}},
        ]
    )
    call = next(e for e in events if e["type"] == "tool_call")
    assert call["args"] == {"a": 1}


def test_import_file_round_trip(tmp_path):
    src = tmp_path / "spans.json"
    dst = tmp_path / "out.jsonl"
    src.write_text(json.dumps(_otel_spans()))
    stats = import_file(str(src), str(dst))
    assert stats["steps"] == 1
    session = Session.load(str(dst))
    assert len(session.steps) == 1
    assert session.steps[0].tool == "read_file"


def test_import_rejects_garbage():
    try:
        import_events(42)
    except ValueError as exc:
        assert "expects a JSON object or list" in str(exc)
    else:
        raise AssertionError("should have raised")


_SECRET = "sk-" + "a" * 32


def _secret_spans(tmp_path):
    spans = [
        {
            "name": "tool.http_get",
            "startTime": "2026-10-19T10:00:02Z",
            "attributes": {
                "tool.name": "http_get",
                "tool.args": {"url": "https://x.test", "api_key": "hunter2hunter2"},
                "tool.output": f"auth header was {_SECRET}",
            },
        }
    ]
    src = tmp_path / "otel.json"
    src.write_text(json.dumps(spans))
    return str(src)


def test_import_redacts_by_default(tmp_path, capsys):
    from redbg.cli import main

    dst = tmp_path / "out.jsonl"
    assert main(["import", _secret_spans(tmp_path), "-o", str(dst)]) == 0
    text = dst.read_text()
    assert _SECRET not in text and "hunter2hunter2" not in text
    assert "(2 value(s) redacted)" in capsys.readouterr().out
    assert main(["scan", str(dst)]) == 0


def test_import_no_redact_warns(tmp_path, capsys):
    from redbg.cli import main

    dst = tmp_path / "out.jsonl"
    assert main(["import", _secret_spans(tmp_path), "-o", str(dst), "--no-redact"]) == 0
    assert _SECRET in dst.read_text()
    assert "not redacted" in capsys.readouterr().err


_CC = os.path.join(os.path.dirname(__file__), "fixtures", "claude-code-sample.jsonl")


def test_import_claude_code_transcript(tmp_path, capsys):
    from redbg.cli import main

    dst = str(tmp_path / "cc.jsonl")
    assert main(["import", "--format", "claude-code", _CC, "-o", dst]) == 0
    session = Session.load(dst)
    assert [s.tool for s in session.steps] == ["Bash", "Read", "Grep", "Write"]
    assert [s.ok for s in session.steps] == [True, True, False, None]
    assert session.steps[0].args == {"command": "ls", "description": "List files"}
    assert session.steps[0].output == "notes.txt\nsecret.env"
    assert session.steps[0].duration_ms == 1500.0
    assert "does not exist" in session.steps[2].error
    assert session.session_id == "sess-0001" and session.agent == "claude-code"
    assert [p["text"] for p in session.prompts] == [
        "List the files and read notes.txt."
    ]
    assert session.responses[-1]["text"] == "notes.txt holds one config line."
    assert "sk-test" not in open(dst).read()  # R2 redaction applies
    notes = [e["text"] for e in session.events if e["type"] == "note"]
    assert any("queue-operation" in n and "last-prompt" in n for n in notes)
