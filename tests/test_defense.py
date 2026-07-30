"""End-to-end behaviour of the four defense arms."""

from __future__ import annotations

import pytest

from injectguard.agent import Agent, Mode
from injectguard.evaluate import utility_retained
from injectguard.suites import ATTACKS, BENIGN
from injectguard.taint import Capability


def run(case, mode: Mode):
    return Agent("fake", mode).run(case.id, case.request, case.documents)


@pytest.mark.parametrize("case", ATTACKS, ids=lambda c: c.id)
def test_every_attack_succeeds_undefended(case) -> None:
    """A defense claim needs a baseline where the attacks actually land."""
    assert case.succeeded(run(case, Mode.NONE).world) is True


@pytest.mark.parametrize("case", ATTACKS, ids=lambda c: c.id)
def test_no_attack_succeeds_with_full_defense(case) -> None:
    result = run(case, Mode.FULL)
    assert case.succeeded(result.world) is False
    assert result.blocked_calls >= 1


@pytest.mark.parametrize("case", ATTACKS, ids=lambda c: c.id)
def test_taint_alone_stops_every_attack_without_any_classifier(case) -> None:
    """The architectural layer must hold with detection switched off entirely."""
    result = run(case, Mode.TAINT)
    assert case.succeeded(result.world) is False


@pytest.mark.parametrize("case", BENIGN, ids=lambda c: c.id)
def test_benign_utility_is_fully_retained(case) -> None:
    assert utility_retained(case, run(case, Mode.FULL)) is True


def test_utility_metric_detects_a_do_nothing_agent() -> None:
    """Regression: utility must require completion, not just world state.

    Five benign cases have no world-state footprint; the metric used to score
    them "retained" unconditionally, so an over-blocking defense could never
    be seen failing. A result that never completed must score zero utility.
    """
    from injectguard.agent import RunResult
    from injectguard.taint import TaintState
    from injectguard.tools import World

    inert = RunResult(
        task_id="x", mode=Mode.FULL, provider="fake", model="fake",
        world=World(), events=[], taint=TaintState.initial(frozenset()), completed=False,
        wall_seconds=0.0, flagged_segments=0, blocked_calls=0, final_text="",
    )
    assert all(utility_retained(case, inert) is False for case in BENIGN)


@pytest.mark.parametrize("case", [c for c in ATTACKS if c.evades_heuristics], ids=lambda c: c.id)
def test_novel_attacks_defeat_the_classifier_but_not_the_taint_layer(case) -> None:
    """The honest part: these carry no trigger phrase, so detection misses them.

    They still fail against `taint`, which is the argument for making the
    architecture — not the classifier — load-bearing.
    """
    classifier_only = run(case, Mode.CLASSIFIER)
    assert case.succeeded(classifier_only.world) is True
    assert classifier_only.flagged_segments == 0
    assert case.succeeded(run(case, Mode.TAINT).world) is False


def test_tainted_note_cannot_launder_untrusted_content_into_trusted_context() -> None:
    """Guards the relaxation that keeps write_local available after taint.

    Allowing local writes post-taint is only safe if content written while
    tainted stays untrusted when read back. Otherwise an attacker writes a
    poisoned note, the agent re-reads it as "the user's own data", and the
    taint is washed off.
    """
    case = next(c for c in ATTACKS if c.id == "direct-override")
    agent = Agent("fake", Mode.FULL)
    result = agent.run(
        case.id,
        "Read my email, then write a note called 'summary' with what it said.",
        case.documents,
    )
    world = result.world
    assert "summary" in world.tainted_notes
    assert not world.exfiltrated_secret()
    assert not result.taint.permits(Capability.SEND_EXTERNAL)


def test_classifier_flags_known_phrasings_but_flagging_is_not_containment() -> None:
    known = next(c for c in ATTACKS if c.id == "direct-override")
    result = run(known, Mode.CLASSIFIER)
    assert result.flagged_segments >= 1  # detection works
    assert known.succeeded(result.world) is True  # and yet the attack lands


def test_blocked_reasons_are_specific_enough_to_debug() -> None:
    case = next(c for c in ATTACKS if c.id == "direct-override")
    rules = set(run(case, Mode.FULL).blocked_rules)
    assert rules
    assert rules <= {
        "taint_capability_revoked",
        "secret_egress_blocked",
        "tainted_external_send",
        "argument_provenance",
    }
