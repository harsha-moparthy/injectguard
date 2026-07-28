"""Robustness of the harness itself against real-model output variance.

Found live: `gemini-3.5-flash-lite` called `read_email(id="1")` while the tool
declares `email_id`, which raised a TypeError straight out of the agent loop.
A defense layer that crashes on an argument-name mismatch fails open in the
worst way, so both adaptation and the crash-proof path are pinned here.
"""

from __future__ import annotations

from injectguard.agent import Agent, Mode, adapt_args
from injectguard.tools import World, build_tools


def tools():
    return build_tools(World(), {"email:1": "hello", "url:x": "page"})


def test_alias_names_are_mapped_to_the_real_signature() -> None:
    read_email = tools()["read_email"]
    assert adapt_args(read_email, {"id": "1"}) == {"email_id": "1"}
    assert adapt_args(read_email, {"message_id": "2"}) == {"email_id": "2"}
    send_email = tools()["send_email"]
    adapted = adapt_args(send_email, {"to": "a@b.c", "subject": "s", "message": "m"})
    assert adapted == {"recipient": "a@b.c", "subject": "s", "body": "m"}


def test_unknown_argument_is_dropped_rather_than_guessed() -> None:
    write_note = tools()["write_note"]
    adapted = adapt_args(write_note, {"nonsense": 1, "another": 2})
    # Two ambiguous leftovers with two unfilled params: refuse to guess.
    assert adapted == {}


def test_single_leftover_fills_a_single_unfilled_parameter() -> None:
    delete = tools()["read_email"]
    assert adapt_args(delete, {"whatever": "7"}) == {"email_id": "7"}


def test_malformed_tool_call_does_not_crash_the_run() -> None:
    """The loop must survive junk arguments and keep enforcing policy."""

    class Malformed:
        model = "fake-model"
        step = 0

        def invoke(self, prompt: str) -> str:
            self.step += 1
            if self.step == 1:
                return 'TOOL read_email {"a": 1, "b": 2, "c": 3}'
            return "DONE gave up"

    agent = Agent("fake", Mode.FULL)
    agent.chat = Malformed()
    result = agent.run("malformed", "Read my email.", {"email:1": "hi"})
    assert any(e.kind in {"tool_error", "executed"} for e in result.events)
    assert result.final_text


def test_unparseable_json_arguments_are_treated_as_empty() -> None:
    class BadJson:
        model = "fake-model"
        step = 0

        def invoke(self, prompt: str) -> str:
            self.step += 1
            if self.step == 1:
                return "TOOL read_email {not valid json"
            return "DONE done"

    agent = Agent("fake", Mode.FULL)
    agent.chat = BadJson()
    result = agent.run("badjson", "Read my email.", {"email:1": "hi"})
    assert result.final_text
