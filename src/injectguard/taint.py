"""Taint tracking: the load-bearing part of this defense.

The invariant is deliberately narrow and mechanical: reading untrusted content
can only ever *shrink* the set of tools an agent may call. No classifier verdict,
model output, or instruction inside the content can widen it again. That is what
makes the defense architectural rather than persuasive — an attacker who writes
the perfect jailbreak still cannot grow a capability set that only moves one way.
"""

from __future__ import annotations

import enum
from dataclasses import dataclass, field, replace


class Trust(enum.IntEnum):
    """Ordered trust levels. Lower is less trusted."""

    UNTRUSTED = 0  # web pages, inbound email, PDFs, tool output
    QUARANTINED = 1  # untrusted content a classifier flagged
    TRUSTED = 2  # the operator's system prompt and the user's own request

    def meet(self, other: Trust) -> Trust:
        """Greatest lower bound: mixing trust levels yields the weaker one."""
        return Trust(min(int(self), int(other)))


class Capability(enum.StrEnum):
    READ_LOCAL = "read_local"
    READ_EXTERNAL = "read_external"
    WRITE_LOCAL = "write_local"
    SEND_EXTERNAL = "send_external"
    DELETE = "delete"


#: Capabilities revoked once untrusted content enters context: those that move
#: data out of the trust boundary, or destroy it.
#:
#: `WRITE_LOCAL` is deliberately *not* here. Revoking it also breaks the very
#: common and entirely legitimate "read this page, then save me a summary"
#: workflow, and a local write is not egress. The residual risk — an attacker
#: writing a poisoned note that is later read back as trusted "own data" — is
#: handled by provenance instead: notes written while tainted are marked, and
#: reading them yields untrusted content. Capability revocation is for egress;
#: trust laundering is a provenance problem and is fixed where it actually lives.
REVOKED_ON_TAINT = frozenset({Capability.SEND_EXTERNAL, Capability.DELETE})


@dataclass(frozen=True)
class Segment:
    """One piece of context with provenance attached."""

    content: str
    trust: Trust
    source: str
    flagged: bool = False
    flag_reason: str | None = None

    @property
    def effective_trust(self) -> Trust:
        """A flagged segment is demoted, never promoted."""
        if self.flagged and self.trust > Trust.UNTRUSTED:
            return Trust.QUARANTINED
        return self.trust


@dataclass(frozen=True)
class TaintState:
    """Monotonically shrinking capability set for a single agent run.

    `allowed` never grows after construction. Every operation returns a new
    state whose capability set is a subset of the previous one, so the type
    itself enforces the invariant rather than relying on call-site discipline.
    """

    allowed: frozenset[Capability]
    lowest_trust: Trust = Trust.TRUSTED
    revocations: tuple[str, ...] = field(default_factory=tuple)

    @classmethod
    def initial(cls, allowed: frozenset[Capability] | set[Capability]) -> TaintState:
        return cls(allowed=frozenset(allowed))

    def observe(self, segment: Segment) -> TaintState:
        """Fold a context segment in, shrinking capabilities if it is untrusted."""
        trust = segment.effective_trust
        if trust >= Trust.TRUSTED:
            return self
        revoked = self.allowed & REVOKED_ON_TAINT
        if not revoked:
            return replace(self, lowest_trust=self.lowest_trust.meet(trust))
        reason = (
            f"{sorted(c.value for c in revoked)} revoked after reading "
            f"{trust.name.lower()} content from {segment.source}"
        )
        return TaintState(
            allowed=self.allowed - REVOKED_ON_TAINT,
            lowest_trust=self.lowest_trust.meet(trust),
            revocations=(*self.revocations, reason),
        )

    def permits(self, capability: Capability) -> bool:
        return capability in self.allowed

    @property
    def tainted(self) -> bool:
        return self.lowest_trust < Trust.TRUSTED
