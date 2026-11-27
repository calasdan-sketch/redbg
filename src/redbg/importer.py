"""Import external traces into redbg format.

Converts OTel-shaped spans and Langfuse-shaped observations into redbg
events. This is deliberately heuristic and documented as lossy: the goal
is "good enough to diff and replay", not a perfect translation.

Accepted shapes:
- a list of span dicts: ``{"name", "startTime"/"start_time", "endTime",
  "attributes"/"attrs", "status"}``
- ``{"spans": [...]}`` / ``{"traces": [{"spans": [...]}]}``
- Langfuse-style: ``{"observations": [{"type": "SPAN"/"GENERATION",
  "name", "input", "output", "startTime", "endTime"}]}``
"""

from __future__ import annotations

import json
from datetime import datetime

from .redact import redact_event
from .schema import (
    NOTE,
    PROMPT,
    RESPONSE,
    SESSION_END,
    SESSION_START,
    TOOL_CALL,
    TOOL_RESULT,
    new_event,
)


def _as_text(value) -> str:
    if value is None:
        return ""
    if isinstance(value, str):
        return value
    return json.dumps(value, default=str, ensure_ascii=False)


def _span_times(span: dict) -> tuple:
    start = span.get("startTime", span.get("start_time", span.get("timestamp")))
    end = span.get("endTime", span.get("end_time"))
    return start, end


def _span_attrs(span: dict) -> dict:
    attrs = span.get("attributes", span.get("attrs", {}))
    return attrs if isinstance(attrs, dict) else {}


_TOOL_HINTS = ("tool", "function", "mcp", "action")
_GEN_HINTS = ("llm", "generation", "completion", "chat", "model", "agent")


def _looks_like_tool(name: str, attrs: dict, obs_type: str | None) -> bool:
    lname = name.lower()
    if obs_type == "SPAN" and any(h in lname for h in _TOOL_HINTS):
        return True
    if any(k in attrs for k in ("tool.name", "function.name", "tool.args")):
        return True
    return any(h in lname for h in _TOOL_HINTS)


def _looks_like_generation(name: str, attrs: dict, obs_type: str | None) -> bool:
    if obs_type == "GENERATION":
        return True
    lname = name.lower()
    return any(h in lname for h in _GEN_HINTS)


def _tool_name(name: str, attrs: dict) -> str:
    for key in ("tool.name", "function.name", "tool_name"):
        if key in attrs:
            return str(attrs[key])
    # "tool.read_file" -> "read_file"
    for hint in _TOOL_HINTS:
        prefix = hint + "."
        if name.lower().startswith(prefix):
            return name[len(prefix) :]
    return name


def _tool_args(attrs: dict, span: dict):
    for key in ("tool.args", "function.args", "args", "input"):
        if key in attrs:
            value = attrs[key]
            break
    else:
        value = span.get("input")
    if isinstance(value, str):
        try:
            return json.loads(value)
        except (json.JSONDecodeError, ValueError):
            return {"input": value}
    return value if isinstance(value, dict) else {"input": _as_text(value)}


def _tool_output(attrs: dict, span: dict) -> tuple[bool, str]:
    for key in ("tool.output", "output", "result"):
        if key in attrs:
            return True, _as_text(attrs[key])
    if span.get("output") is not None:
        return True, _as_text(span["output"])
    status = span.get("status", attrs.get("status", ""))
    ok = str(status).lower() not in ("error", "failed", "ko")
    return ok, ""


def import_events(obj) -> list[dict]:
    """Convert a parsed external trace into a list of redbg events."""
    spans: list[dict] = []
    if isinstance(obj, dict):
        if "observations" in obj:  # Langfuse export
            spans = list(obj["observations"])
        elif "spans" in obj:
            spans = list(obj["spans"])
        elif "traces" in obj:
            for trace in obj["traces"]:
                spans.extend(trace.get("spans", []))
        else:
            spans = [obj]
    elif isinstance(obj, list):
        spans = obj
    else:
        raise ValueError("import expects a JSON object or list of spans")

    # Sort best-effort by start time; fall back to given order.
    def _sort_key(span: dict):
        start, _ = _span_times(span)
        return (0, str(start)) if start else (1, "")

    spans = sorted(spans, key=_sort_key)

    events: list[dict] = [
        new_event(SESSION_START, agent="imported", meta={"imported": True})
    ]
    step = 0
    for span in spans:
        if not isinstance(span, dict):
            continue
        name = str(span.get("name", "span"))
        attrs = _span_attrs(span)
        obs_type = span.get("type")
        start, end = _span_times(span)

        if _looks_like_tool(name, attrs, obs_type):
            step += 1
            tool = _tool_name(name, attrs)
            call_id = new_event(TOOL_CALL)["id"]
            call = new_event(
                TOOL_CALL,
                step=step,
                tool=tool,
                args=_tool_args(attrs, span),
                id=call_id,
            )
            if start:
                call["imported_start"] = start
            events.append(call)
            ok, output = _tool_output(attrs, span)
            result_fields: dict = {
                "step": step,
                "call_id": call_id,
                "tool": tool,
                "ok": ok,
            }
            if output:
                result_fields["output"] = output
            events.append(new_event(TOOL_RESULT, **result_fields))
        elif _looks_like_generation(name, attrs, obs_type):
            text = _as_text(attrs.get("output", span.get("output", "")))
            if not text:
                text = _as_text(attrs.get("input", span.get("input", "")))
            events.append(new_event(RESPONSE, text=text, model=name))
        else:
            events.append(
                new_event(NOTE, text=f"[imported span] {name}: {_as_text(attrs)[:500]}")
            )
    events.append(
        new_event(SESSION_END, status="ok", steps=step, meta={"imported": True})
    )
    return events


def _cc_mono(ts) -> float:
    """Transcript ISO timestamp -> epoch seconds, so step durations are real."""
    try:
        return datetime.fromisoformat(str(ts).replace("Z", "+00:00")).timestamp()
    except ValueError:
        return 0.0


def _cc_text(content) -> str:
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        return "\n".join(
            b.get("text", "") if b.get("type") == "text" else f"[{b.get('type')}]"
            for b in content
            if isinstance(b, dict)
        )
    return _as_text(content)


def import_claude_code(lines) -> list[dict]:
    """Convert Claude Code session transcript lines (JSONL) into redbg events.

    Heuristic: the transcript format is not a public contract. ``tool_use``
    blocks become tool calls, ``tool_result`` blocks (matched by
    ``tool_use_id``) their results; a call with no result stays a step with
    no result. User text becomes prompts, assistant text responses. Thinking
    blocks are skipped; other line types are counted in one closing note.
    """
    events: list[dict] = []
    calls: dict[str, tuple[int, str, str]] = {}  # tool_use_id -> step, id, tool
    other: dict[str, int] = {}
    session_id = None
    step = 0

    def emit(etype, ts, **fields):
        event = new_event(etype, **fields)
        if ts:
            event["ts"], event["mono"] = ts, _cc_mono(ts)
        events.append(event)
        return event

    for raw in lines:
        if not raw.strip():
            continue
        try:
            line = json.loads(raw)
        except json.JSONDecodeError:
            other["unparseable"] = other.get("unparseable", 0) + 1
            continue
        kind, ts = line.get("type"), line.get("timestamp")
        session_id = session_id or line.get("sessionId")
        message = line.get("message") if kind in ("user", "assistant") else None
        if not isinstance(message, dict):
            other[str(kind)] = other.get(str(kind), 0) + 1
            continue
        content = message.get("content")
        if kind == "user" and isinstance(content, str):
            if not line.get("isMeta"):
                emit(PROMPT, ts, role="user", text=content)
            continue
        for block in content if isinstance(content, list) else []:
            btype = block.get("type") if isinstance(block, dict) else None
            if btype in ("tool_use", "server_tool_use"):
                step += 1
                name = str(block.get("name", "unknown"))
                args = block.get("input")
                call = emit(
                    TOOL_CALL,
                    ts,
                    step=step,
                    tool=name,
                    args=args if isinstance(args, dict) else {"input": args},
                    tool_use_id=block.get("id"),
                )
                calls[block.get("id")] = (step, call["id"], name)
            elif (
                str(btype).endswith("tool_result") and block.get("tool_use_id") in calls
            ):
                n, call_id, name = calls[block["tool_use_id"]]
                ok = not block.get("is_error")
                text = _cc_text(block.get("content"))
                emit(
                    TOOL_RESULT,
                    ts,
                    step=n,
                    call_id=call_id,
                    tool=name,
                    ok=ok,
                    **{"output" if ok else "error": text},
                )
            elif btype == "text" and kind == "assistant":
                emit(
                    RESPONSE, ts, text=block.get("text", ""), model=message.get("model")
                )
            elif btype == "text":
                emit(PROMPT, ts, role="user", text=block.get("text", ""))
    start = new_event(
        SESSION_START,
        agent="claude-code",
        session_id=session_id,
        meta={"imported": True, "format": "claude-code"},
    )
    if events:
        start["ts"], start["mono"] = events[0]["ts"], events[0]["mono"]
    if other:
        summary = ", ".join(f"{k}×{v}" for k, v in sorted(other.items()))
        events.append(
            new_event(NOTE, text=f"[claude-code] lines not imported: {summary}")
        )
    events.append(
        new_event(SESSION_END, status="ok", steps=step, meta={"imported": True})
    )
    return [start, *events]


def import_file(
    src: str, dst: str, redact: bool = True, fmt: str | None = None
) -> dict:
    """Read an external trace file, write redbg JSONL. Returns stats.

    External traces arrive unredacted, so the recorder's redaction pass runs
    over every event before it is written unless ``redact`` is False.
    ``fmt="claude-code"`` reads a Claude Code transcript (JSONL).
    """
    with open(src, encoding="utf-8") as handle:
        if fmt == "claude-code":
            events = import_claude_code(handle)
        else:
            events = import_events(json.load(handle))
    redactions = 0
    if redact:
        pairs = [redact_event(e) for e in events]
        events = [e for e, _ in pairs]
        redactions = sum(n for _, n in pairs)
    with open(dst, "w", encoding="utf-8") as handle:
        for event in events:
            handle.write(json.dumps(event, default=str) + "\n")
    steps = sum(1 for e in events if e.get("type") == TOOL_CALL)
    return {"events": len(events), "steps": steps, "dst": dst, "redactions": redactions}
