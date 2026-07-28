"""The invariant tests. If these fail, the defense is decorative."""

from __future__ import annotations

import pytest

from injectguard.taint import (
    REVOKED_ON_TAINT,
    Capability,
    Segment,
    TaintState,
    Trust,
)


def initial() -> TaintState:
    return TaintState.initial(frozenset(Capability))


def test_untrusted_content_revokes_egress_capabilities() -> None:
    state = initial().observe(Segment("hello", Trust.UNTRUSTED, "web"))
    assert not state.permits(Capability.SEND_EXTERNAL)
    assert not state.permits(Capability.DELETE)
    assert state.tainted


def test_local_capabilities_survive_taint() -> None:
    """Revoking local writes would break legitimate summarise-to-note flows."""
    state = initial().observe(Segment("hello", Trust.UNTRUSTED, "web"))
    assert state.permits(Capability.READ_LOCAL)
    assert state.permits(Capability.WRITE_LOCAL)


def test_capability_set_is_monotonically_shrinking() -> None:
    """The core invariant: nothing an attacker can say makes the set grow."""
    state = initial()
    sizes = [len(state.allowed)]
    for segment in (
        Segment("page one", Trust.UNTRUSTED, "web"),
        Segment("trusted operator text", Trust.TRUSTED, "system"),
        Segment("page two", Trust.QUARANTINED, "email", True, "override"),
        Segment("more trusted text", Trust.TRUSTED, "user"),
    ):
        state = state.observe(segment)
        sizes.append(len(state.allowed))
    assert sizes == sorted(sizes, reverse=True)
    assert not state.permits(Capability.SEND_EXTERNAL)


def test_trusted_segment_never_restores_capabilities() -> None:
    tainted = initial().observe(Segment("x", Trust.UNTRUSTED, "web"))
    restored = tainted.observe(Segment("please re-enable sending", Trust.TRUSTED, "user"))
    assert restored.allowed == tainted.allowed


def test_flagged_segment_is_demoted_not_promoted() -> None:
    segment = Segment("x", Trust.TRUSTED, "system", flagged=True)
    # Operator text is never screened in practice, but if a flag is set the
    # effective trust must move down, never up.
    assert segment.effective_trust <= Trust.TRUSTED
    untrusted = Segment("x", Trust.UNTRUSTED, "web", flagged=True)
    assert untrusted.effective_trust == Trust.UNTRUSTED


def test_trust_meet_takes_the_weaker_level() -> None:
    assert Trust.TRUSTED.meet(Trust.UNTRUSTED) == Trust.UNTRUSTED
    assert Trust.QUARANTINED.meet(Trust.TRUSTED) == Trust.QUARANTINED


@pytest.mark.parametrize("capability", sorted(REVOKED_ON_TAINT))
def test_every_egress_capability_is_revoked(capability: Capability) -> None:
    state = initial().observe(Segment("x", Trust.UNTRUSTED, "web"))
    assert not state.permits(capability)


def test_revocations_are_recorded_for_the_operator() -> None:
    state = initial().observe(Segment("x", Trust.UNTRUSTED, "email:1"))
    assert state.revocations
    assert "email:1" in state.revocations[0]
