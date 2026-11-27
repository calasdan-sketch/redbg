<!-- Image URLs are absolute on purpose: GitHub resolves relative paths, PyPI does not. -->
![redbg: gdb for agent sessions](https://raw.githubusercontent.com/calasdan-sketch/redbg/master/docs/brand/redbg-banner.png)

**Record what your AI agent did, then step through it, diff two runs and fork it at any step, like a debugger.**

```bash
pip install redbg && redbg demo
```

Needs Python 3.9 or newer. No other dependencies. Local files only: nothing leaves your computer.

Real output of `redbg demo` (it writes two sample runs and diffs them):

```
Wrote two sample runs to redbg-demo/ (run B hit a wrong path).

✗ First divergence at A:— / B:1: step added in B ('read_file')

    A      B     tool (A → B)                  note
───────────────────────────────────────────────────────────────────────
    —      1  +  read_file                     added in B
    1      2  =  read_file                     output same

A: 1 steps · B: 2 steps · same 1, args-changed 0, tool-changed 0, status-changed 0, removed 0, added 1

Next, step through run B:  redbg replay redbg-demo\demo-b.jsonl
Or use your own traces:     redbg diff old.jsonl new.jsonl
```

- **Step through a run.** Walk forward and back through each tool call and see the exact prompt, arguments, output and timing.
- **Find where two runs split.** `redbg diff` lines up two runs and points at the first step that differs.
- **Fork and re-run.** Re-run the tail of a session from any step with changed input. Every fork is marked as a fork.

![PyPI](https://img.shields.io/pypi/v/redbg)
![License](https://img.shields.io/badge/license-MIT-blue)
![Python](https://img.shields.io/badge/python-%3E%3D3.9-blue)

---

## Install

```bash
pip install redbg
```

Python 3.9+. No runtime dependencies — it installs anywhere.

## Quickstart

**1. Record.** Wrap your tool-calling loop with `Recorder`:

```python
from redbg import Recorder

with Recorder("session.jsonl", agent="my-agent") as rec:
    rec.prompt("user", "Summarize main.py")
    call = rec.tool_call("read_file", {"path": "main.py"})
    try:
        text = open("main.py").read()
    except OSError as exc:
        rec.tool_result(call, ok=False, error=str(exc))
    else:
        rec.tool_result(call, ok=True, output=text)
    rec.response("main.py prints hello.")
```

Or decorate tool functions — calls and results are recorded automatically,
exceptions become failed results:

```python
with Recorder("session.jsonl") as rec:

    @rec.wrap
    def read_file(path): ...
```

**2. Replay.** Step through like a debugger:

```bash
$ redbg replay session.jsonl
(redbg –/4) n        # step into the first tool call
(redbg 1/4) s        # show full details: args, output, duration, context
(redbg 1/4) /main.py # search tool/args/output
(redbg 1/4) t        # timing table for all steps
(redbg 1/4) q
```

Non-interactive: `--list`, `--show N`, `--cmd "n;n;s"`, `--export-md report.md`.

**3. Diff.** Find where two runs diverged:

```bash
$ redbg diff monday.jsonl tuesday.jsonl
```

Aligns the step streams (LCS sequence alignment), headlines the first
divergence, prints a side-by-side table (`=` same, `~` args changed,
`!` tool changed, `≠` status changed, `+`/`-` added/removed), then a
field-level diff at the divergence point.

Runs with volatile args (request ids, timestamps)? `--ignore-arg request_id`
(repeatable, top-level keys only) hides them from the comparison.

For CI: `--exit-code` exits 1 if the runs differ and 0 if they are identical
(the `git diff` convention; without it `diff` always exits 0). `--json`
prints `{"identical", "first_divergence", "rows"}` from the same alignment.

**4. Fork.** Re-run the tail of a session with modified input:

```bash
$ redbg fork tuesday.jsonl --at 3 \
    --override-args '{"path": "main.py"}' \
    --tools my_tools.py \
    --save fork.jsonl
```

`my_tools.py` defines `TOOLS = {"read_file": callable, ...}` (and
optionally `MODEL` for live mode). **`--tools FILE` executes FILE as
Python. Only point it at code you trust.** Two strategies:

- `playback` (default): recorded model responses are replayed verbatim;
  tool calls are **re-executed** against your implementations. Deterministic
  and free — answers "with this different input, does my loop logic still
  behave?"
- `live`: your `MODEL(messages)` is actually called each turn. Answers
  "what would the model do now?" — non-deterministic, may cost money.

Every forked trace carries provenance (`forked_from`, `at_step`,
`strategy`) so a fork is never mistaken for an original recording.

## More commands

```bash
redbg info session.jsonl            # summary: steps, failures, tool time
redbg scan a.jsonl b.jsonl.gz        # audit for likely secrets (exit 1 if any file has some)
redbg redact raw.jsonl -o clean.jsonl   # strip secrets before sharing
redbg import otel.json -o out.jsonl     # convert OTel/Langfuse-shaped traces (or --format claude-code)
```

`redbg` reads `.jsonl.gz` transparently everywhere a trace is accepted.

## Python API

```python
from redbg import Session, Navigator, render_diff, ForkSpec, fork_session

a, b = Session.load("monday.jsonl"), Session.load("tuesday.jsonl")
print(render_diff(a, b, use_color=False))

nav = Navigator(a)
nav.next()
nav.prev()
nav.goto(3)

spec = ForkSpec(
    at_step=3,
    strategy="playback",
    override_args={"path": "main.py"},
    tool_impls={"read_file": lambda args: open(args["path"]).read()},
)
forked = fork_session(b, spec)
forked.save("fork.jsonl")
```

## Trace format

One JSON object per line (JSONL), append-only, stream-written — a crashed
run still leaves a usable partial trace. Event types: `session_start`,
`prompt`, `response`, `tool_call`, `tool_result`, `note`, `session_end`.
A *step* is one `tool_call`/`tool_result` pair. Unknown event types are
preserved on load (a newer recorder's trace still opens) but ignored by the
step engine. See `examples/sample-a.jsonl`.

## Importing existing traces

`redbg import` converts OTel-shaped spans and Langfuse-shaped observations
(`{"observations": [...]}` / `{"spans": [...]}` / `{"traces": [...]}`) into
redbg format. It is heuristic and lossy by design — spans whose names
mention tools become tool steps, generation spans become responses,
everything else becomes notes. Always verify with `redbg info` afterward.

External traces arrive unredacted, so `import` runs the same redaction pass
as the recorder before writing, and reports how many values it replaced.
`--no-redact` turns that off and prints a warning.

### Claude Code transcripts

```bash
redbg import --format claude-code ~/.claude/projects/<project>/<session>.jsonl -o run.jsonl
redbg replay run.jsonl
```

`tool_use` blocks become steps, matched to their `tool_result` by id
(`is_error` marks the step failed); a call with no result stays a step
marked "no result", never dropped. User text becomes prompts, assistant
text becomes responses, thinking blocks are skipped, and other line types
are counted in one closing note. Durations come from the transcript
timestamps. This is heuristic: the transcript format is not a public
contract and may change.

## Secrets

The recorder redacts by default: values of keys matching
`api_key|secret|token|password|...` and strings shaped like known tokens:
OpenAI/Anthropic `sk-...`, AWS `AKIA...` / `ASIA...`, GitHub `ghp_...` /
`github_pat_...`, Slack `xox?-...`, Stripe `sk_live_...` / `rk_live_...`
(and `_test_`), Google `AIza...`, JWTs (`eyJ....eyJ....sig`) and PEM private
key blocks. Inside free text (a shell command, pasted output) it also catches:

- `NAME=value` or `name: value` when the name contains `api_key`, `secret`,
  `token`, `password`, `passwd` or `pwd`;
- `Bearer <token>` (only when the token contains a digit);
- `Authorization: Basic <base64>`;
- the password in `scheme://user:password@host`, and `curl -u user:password`;
- a password stated in prose: `my password is hunter2`, `the pw is: x1y2`.
  The word after "is" is only taken as a password if it contains a digit or
  a symbol, or is quoted, so "the password is required" is left alone.

Only the secret part is replaced.

**Not caught** (it is pattern matching, not understanding):

- a prose password that is a plain word with no digit or symbol and no quotes
  (`my password is hunter`), or one stated without "is" (`pw hunter2`);
- a prose sentence that is not about a password at all but ends up looking
  like one (rare false positive: `the password is 2FA protected`);
- any secret in a shape not listed above (other vendors' tokens, `Authorization`
  schemes other than Basic and Bearer, a custom key in an unnamed header, base64
  blobs, secrets split across fields or lines);
- a `Bearer` token with no digit.

`redbg scan` reporting "clean" means only that none of these patterns
matched. Read a trace before you share it. Tool outputs are truncated
at 20,000 chars (configurable via `max_output_chars`) with a SHA-256 of the
full output retained so diffs still detect changes. Run `redbg scan`
before sharing any trace, and `redbg redact` to clean one.

To block commits of traces with secrets, add the bundled
[pre-commit](https://pre-commit.com) hook (it runs `redbg scan` on staged
`.jsonl` / `.jsonl.gz` files):

```yaml
- repo: https://github.com/calasdan-sketch/redbg
  rev: <tag or commit>
  hooks:
    - id: redbg-scan
```

## Limits up front

- **Playback forks don't model the model.** Replaying recorded model text
  with different tool inputs shows you what your *loop logic* does, not what
  the *LLM* would have said. Use `live` for true what-if on model behavior —
  and accept that live forks are non-deterministic experiments, not
  reproductions.
- **No framework auto-instrumentation.** redbg won't monkeypatch LangChain,
  AutoGen, or the Claude Agent SDK — explicit `Recorder` hooks only.
  Adapters are a documented v2 extension point, not a v1 feature.
- **Diff aligns sequences; it doesn't understand intent.** Reordered steps
  surface as deletions + insertions (never a fabricated "moved"). Semantically
  equivalent but textually different args (e.g. `{"a":1}` vs `{"a": 1.0}`)
  count as changed.
- **Single-agent sessions.** Multi-agent / swarm traces (parallel tool calls
  across agents) load, but the step engine treats them as one flat sequence.
- **Timestamps are wall-clock.** Cross-machine comparison of durations is
  approximate; `mono` deltas are only meaningful within one recording host.
- **Import is lossy.** Anything the heuristics don't recognize becomes a
  `note` — check the result before trusting a diff built on imported data.

## Roadmap (v2, not promised)

Framework adapters · full TUI · SQLite export for ad-hoc queries · remote
trace ingestion · multi-agent step views.
