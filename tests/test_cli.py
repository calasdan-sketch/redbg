import json
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from redbg.cli import main  # noqa: E402


def test_info_reports_session_summary(trace_ok, capsys):
    assert main(["info", trace_ok, "--no-color"]) == 0
    out = capsys.readouterr().out
    assert "steps:      2" in out
    assert "read_file" in out


def test_info_missing_file_returns_2(capsys):
    assert main(["info", "/nope.jsonl"]) == 2


def test_diff_reports_divergence(trace_ok, trace_fail, capsys):
    assert main(["diff", trace_ok, trace_fail, "--no-color"]) == 0
    out = capsys.readouterr().out
    assert "First divergence" in out
    assert "A: 2 steps · B: 3 steps" in out


def test_diff_identical(trace_ok, capsys):
    assert main(["diff", trace_ok, trace_ok, "--no-color"]) == 0
    assert "identical" in capsys.readouterr().out


def test_scan_clean_trace(trace_ok, capsys):
    assert main(["scan", trace_ok]) == 0
    assert "clean" in capsys.readouterr().out


def test_scan_finds_secret_and_exits_1(tmp_path, capsys):
    path = tmp_path / "s.jsonl"
    path.write_text(
        '{"v":1,"id":"a","ts":"t","mono":0,"type":"tool_call","step":1,'
        '"tool":"t","args":{"api_key":"supersecret123"}}\n'
    )
    assert main(["scan", str(path)]) == 1
    out = capsys.readouterr().out
    assert "supersecret123" not in out  # masked preview
    assert "api_key" in out


def test_redact_command(tmp_path, capsys):
    src = tmp_path / "in.jsonl"
    dst = tmp_path / "out.jsonl"
    src.write_text(
        '{"v":1,"id":"a","ts":"t","mono":0,"type":"tool_call","step":1,'
        '"tool":"t","args":{"password":"pw"}}\n'
    )
    assert main(["redact", str(src), "-o", str(dst)]) == 0
    assert "1 value(s)" in capsys.readouterr().out
    assert '"password": "[REDACTED]"' in dst.read_text()


def test_replay_list_and_show(trace_ok, capsys):
    assert main(["replay", trace_ok, "--list", "--no-color"]) == 0
    out = capsys.readouterr().out
    assert "read_file" in out and "write_file" in out

    assert main(["replay", trace_ok, "--show", "1", "--no-color"]) == 0
    out = capsys.readouterr().out
    assert "step 1/2" in out
    assert "a.txt" in out


def test_replay_scripted_commands(trace_ok, capsys):
    assert main(["replay", trace_ok, "--cmd", "n;n;p;l", "--no-color"]) == 0
    out = capsys.readouterr().out
    assert "step 1/2" in out and "step 2/2" in out


def test_replay_export_md(trace_ok, tmp_path):
    out = tmp_path / "report.md"
    assert main(["replay", trace_ok, "--export-md", str(out), "--no-color"]) == 0
    text = out.read_text()
    assert "## step 1: `read_file`" in text
    assert "## step 2: `write_file`" in text


def test_fork_command_saves_trace(trace_fail, tmp_path):
    out = tmp_path / "fork.jsonl"
    tools_py = tmp_path / "tools.py"
    tools_py.write_text(
        "TOOLS = {'read_file': lambda args: 'real:' + args['path'],\n"
        "         'write_file': lambda args: 'wrote'}\n"
    )
    rc = main(
        [
            "fork",
            trace_fail,
            "--at",
            "1",
            "--override-args",
            '{"path": "fixed.txt"}',
            "--tools",
            str(tools_py),
            "--save",
            str(out),
        ]
    )
    assert rc == 0
    data = out.read_text()
    assert "fixed.txt" in data
    assert '"fork": true' in data


def test_fork_bad_json_override(trace_fail, capsys):
    rc = main(["fork", trace_fail, "--at", "1", "--override-args", "{bad json"])
    assert rc == 2
    assert "bad --override-args JSON" in capsys.readouterr().err


def test_import_command(tmp_path, capsys):
    src = tmp_path / "spans.json"
    dst = tmp_path / "out.jsonl"
    src.write_text(
        json.dumps(
            [
                {
                    "name": "tool.echo",
                    "attributes": {"tool.args": {"a": 1}, "tool.output": "ok"},
                },
            ]
        )
    )
    assert main(["import", str(src), "-o", str(dst)]) == 0
    out = capsys.readouterr().out
    assert "1 tool steps" in out
    assert "heuristic" in out


def test_unknown_replay_command_handled(trace_ok, capsys):
    assert main(["replay", trace_ok, "--cmd", "frobnicate", "--no-color"]) == 0
    assert "unknown command" in capsys.readouterr().out


def test_diff_exit_code_flag(trace_ok, trace_fail, capsys):
    assert main(["diff", trace_ok, trace_ok, "--exit-code", "--no-color"]) == 0
    assert main(["diff", trace_ok, trace_fail, "--exit-code", "--no-color"]) == 1
    # back-compat: without the flag a divergence still exits 0
    assert main(["diff", trace_ok, trace_fail, "--no-color"]) == 0


def test_diff_json(trace_ok, trace_fail, capsys):
    assert main(["diff", trace_ok, trace_ok, "--json"]) == 0
    same = json.loads(capsys.readouterr().out)
    assert same["identical"] is True and same["first_divergence"] is None
    assert [r["kind"] for r in same["rows"]] == ["same", "same"]
    assert main(["diff", trace_ok, trace_fail, "--json", "--exit-code"]) == 1
    data = json.loads(capsys.readouterr().out)
    assert data["identical"] is False
    assert data["first_divergence"]["a_n"] == 1
    assert "First divergence" in data["first_divergence"]["headline"]


def test_fork_help_warns_tools_executes_code(capsys):
    import pytest

    with pytest.raises(SystemExit):
        main(["fork", "--help"])
    assert "executes FILE as Python" in " ".join(capsys.readouterr().out.split())


def test_scan_many_files_names_dirty_one(trace_ok, tmp_path, capsys):
    dirty = tmp_path / "dirty.jsonl"
    dirty.write_text(
        '{"v":1,"id":"a","ts":"t","mono":0,"type":"tool_call","step":1,'
        '"tool":"t","args":{"api_key":"supersecret123"}}\n'
    )
    assert main(["scan", trace_ok, str(dirty)]) == 1
    out = capsys.readouterr().out
    assert str(dirty) in out and "supersecret123" not in out
    assert main(["scan", trace_ok, trace_ok]) == 0


def test_pre_commit_hook_manifest():
    path = os.path.join(os.path.dirname(__file__), "..", ".pre-commit-hooks.yaml")
    text = open(path, encoding="utf-8").read()
    assert "id: redbg-scan" in text and "entry: redbg scan" in text


def test_info_reads_trace_saved_by_trajtest(capsys):
    # Written by trajtest's Trajectory.save_trace (keeps the two in step).
    path = os.path.join(os.path.dirname(__file__), "fixtures", "trajtest-saved.jsonl")
    assert main(["info", path, "--no-color"]) == 0
    out = capsys.readouterr().out
    assert "agent:      trajtest" in out
    assert "steps:      3" in out and "failed:     1" in out
    assert "fs_read×1, fs_write×1, http_get×1" in out


# --- round 2026-11-27 additions -------------------------------------------


def test_no_command_prints_help_not_a_traceback(capsys):
    assert main([]) == 0
    out = capsys.readouterr().out
    assert "redbg demo" in out and "usage" in out.lower()


def test_demo_writes_two_traces_and_shows_divergence(tmp_path, capsys):
    assert main(["demo", "--dir", str(tmp_path), "--no-color"]) == 0
    out = capsys.readouterr().out
    assert (tmp_path / "demo-a.jsonl").exists()
    assert (tmp_path / "demo-b.jsonl").exists()
    assert "First divergence" in out
    assert "redbg replay" in out  # tells the user what to try next


def test_missing_file_message_is_plain(capsys):
    assert main(["info", "/nope/x.jsonl"]) == 2
    err = capsys.readouterr().err
    assert "can't find" in err and "Errno" not in err


def test_directory_instead_of_file_message_is_plain(tmp_path, capsys):
    assert main(["info", str(tmp_path)]) == 2
    assert "folder" in capsys.readouterr().err


def test_malformed_json_suggests_skip_bad(tmp_path, capsys):
    p = tmp_path / "x.jsonl"
    p.write_text("{bad\n")
    assert main(["info", str(p)]) == 2
    assert "--skip-bad" in capsys.readouterr().err


def test_empty_trace_warns_not_a_redbg_trace(tmp_path, capsys):
    p = tmp_path / "e.jsonl"
    p.write_text("")
    assert main(["info", str(p), "--no-color"]) == 0
    assert "no events" in capsys.readouterr().err


def test_diff_ignore_arg_hides_volatile_field(tmp_path, capsys):
    from redbg import Recorder

    def rec(path, rid):
        with Recorder(path) as r:
            c = r.tool_call("fetch", {"url": "u", "request_id": rid})
            r.tool_result(c, ok=True, output="same")
        return path

    a, b = rec(str(tmp_path / "a.jsonl"), "r1"), rec(str(tmp_path / "b.jsonl"), "r2")
    assert main(["diff", a, b, "--exit-code", "--no-color"]) == 1
    capsys.readouterr()
    assert (
        main(["diff", a, b, "--exit-code", "--no-color", "--ignore-arg", "request_id"])
        == 0
    )
    assert "identical" in capsys.readouterr().out
