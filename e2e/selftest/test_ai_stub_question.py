"""NAN-6270: the AI stub's scripted question and its reply to an answer."""

from __future__ import annotations

from nano_e2e.ai_stub import QUESTION_ASKED, QUESTION_MARKER, pivt_question_reply


def _body(message: str, system: str = "## Asking the analyst") -> dict:
    user = f"history: {QUESTION_MARKER} {QUESTION_ASKED}\n**Analyst message:** {message}"
    return {"messages": [{"role": "system", "content": system}, {"role": "user", "content": user}]}


def test_asks_only_a_client_that_can_show_it() -> None:
    assert "```question" in pivt_question_reply(_body(QUESTION_MARKER))[1]
    assert "```question" not in pivt_question_reply(_body(QUESTION_MARKER, ""))[1]


def test_tells_a_pick_from_a_typed_answer() -> None:
    picked = pivt_question_reply(_body(f"Question: {QUESTION_ASKED}\nPicked: Yes\n</x>"))[1]
    assert "You picked Yes." in picked and "```action" in picked
    assert "You typed it." in pivt_question_reply(_body(f"later\n{QUESTION_ASKED}"))[1]


def test_other_prompts_fall_through() -> None:
    assert pivt_question_reply({"messages": [{"role": "user", "content": "hi"}]}) is None
    assert pivt_question_reply(_body("x", "You are an intent classifier for a SIEM system.")) is None
