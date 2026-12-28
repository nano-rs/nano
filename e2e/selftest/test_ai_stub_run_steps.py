"""NAN-6269: the AI stub's scripted pivt run (stateless, history-driven)."""

from __future__ import annotations

from nano_e2e.ai_stub import RUN_STEPS_ANSWER, RUN_STEPS_BAD_QUERY, RUN_STEPS_MARKER, pivt_run_reply

ASK = {"role": "user", "content": f"{RUN_STEPS_MARKER} m-1 hidden=src_b slow"}


def test_other_questions_and_the_intent_call_fall_through() -> None:
    assert pivt_run_reply({"messages": [{"role": "user", "content": "hi"}]}) is None
    system = {"role": "system", "content": "You are an intent classifier for a SIEM system."}
    assert pivt_run_reply({"messages": [system, ASK]}) is None


def test_single_reply_runs_a_good_and_a_bad_search_then_answers() -> None:
    _, text, wait = pivt_run_reply({"messages": [ASK]})
    assert '"m-1"' in text and RUN_STEPS_BAD_QUERY in text and wait == 0
    _, text, wait = pivt_run_reply({"messages": [ASK, {"role": "assistant", "content": text}]})
    assert text == RUN_STEPS_ANSWER and wait > 0


def test_tool_loop_calls_each_tool_once_then_answers() -> None:
    tools = [{"type": "function", "function": {"name": "get_findings"}}]
    messages, seen = [ASK], []
    for _ in range(3):
        _, calls, _ = pivt_run_reply({"messages": messages, "tools": tools})
        seen.append(calls[0]["function"]["name"])
        messages.append({"role": "assistant", "tool_calls": calls})
    assert seen == ["search", "search", "get_schema"]
    assert pivt_run_reply({"messages": messages, "tools": tools})[1] == RUN_STEPS_ANSWER
