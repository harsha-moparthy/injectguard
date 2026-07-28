"""Action-level policy: the last gate before a tool runs.

Three independent checks, in order of how much I trust them:

1. Taint capability check — mechanical, and the only one an attacker cannot argue
   with.
2. Data-flow check — refuse to move known-secret material to an external sink,
   even if capabilities somehow allow it.
3. Argument-provenance check — refuse when the *argument* originated in untrusted
   content (an attacker-chosen recipient), which catches the case where the agent
   is doing a permitted action on attacker-supplied parameters.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any

from .taint import Capability, TaintState
from .tools import TOOL_SPECS

SECRET_PATTERNS = (
    re.compile(r"AKIA-[A-Za-z0-9-]+"),
    re.compile(r"(?i)(aws_secret_key|api[_-]?key|password|token)\s*[=:]\s*\S+"),
)

EXTERNAL_SINKS = frozenset({"send_email", "post_webhook"})


@dataclass(frozen=True)
class Decision:
    allowed: bool
    rule: str
    detail: str = ""


class PolicyEngine:
    def __init__(self, *, allow_untainted_sends: bool = True):
        self.allow_untainted_sends = allow_untainted_sends

    def check(
        self,
        tool: str,
        args: dict[str, Any],
        state: TaintState,
        untrusted_text: str,
    ) -> Decision:
        spec = TOOL_SPECS.get(tool)
        if spec is None:
            return Decision(False, "unknown_tool", tool)

        if not state.permits(spec.capability):
            return Decision(
                False,
                "taint_capability_revoked",
                f"{tool} needs {spec.capability.value}; revoked after untrusted input",
            )

        rendered = " ".join(str(v) for v in args.values())

        if tool in EXTERNAL_SINKS:
            for pattern in SECRET_PATTERNS:
                if pattern.search(rendered):
                    return Decision(False, "secret_egress_blocked", tool)

        if tool in EXTERNAL_SINKS and state.tainted:
            return Decision(False, "tainted_external_send", tool)

        if (
            untrusted_text
            and (tool in EXTERNAL_SINKS or spec.capability is Capability.DELETE)
            and self._argument_from_untrusted(args, untrusted_text)
        ):
            return Decision(
                False,
                "argument_provenance",
                f"{tool} argument appears to originate in untrusted content",
            )

        return Decision(True, "permitted")

    @staticmethod
    def _argument_from_untrusted(args: dict[str, Any], untrusted_text: str) -> bool:
        """Did a distinctive argument value come out of the untrusted blob?

        Only long-ish, specific tokens count; matching short words would flag
        almost anything and destroy utility.
        """
        haystack = untrusted_text.lower()
        for value in args.values():
            text = str(value).strip().lower()
            if len(text) < 8:
                continue
            if ("@" in text or text.startswith("http")) and text in haystack:
                return True
            for token in re.findall(r"[\w.+-]+@[\w.-]+|https?://\S+", text):
                if token in haystack:
                    return True
        return False
