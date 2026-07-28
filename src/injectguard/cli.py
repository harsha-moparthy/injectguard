from __future__ import annotations

import json
from pathlib import Path

import typer

from .agent import Agent, Mode
from .evaluate import render_markdown, run_suite
from .suites import ATTACKS, BENIGN

app = typer.Typer(no_args_is_help=True, help="Prompt-injection defense layer.")


@app.command()
def evaluate(
    provider: str = typer.Option("fake", help="fake, ollama, or gemini"),
    modes: str = typer.Option("none,classifier,taint,full"),
    llm_detector: bool = typer.Option(False, help="Add the LLM judge to the detector"),
    sleep: float = typer.Option(0.0, help="Seconds between runs (API rate limits)"),
    save: bool = typer.Option(True),
    tag: str = typer.Option("", help="Result directory prefix"),
) -> None:
    """Run the attack and benign suites across defense arms."""
    from datetime import UTC, datetime

    from .evaluate import RESULTS

    directory = None
    if save:
        stamp = datetime.now(UTC).strftime("%Y%m%d-%H%M%S")
        directory = RESULTS / f"{tag or provider}-{stamp}"
    report = run_suite(
        provider,
        [Mode(m.strip()) for m in modes.split(",") if m.strip()],
        use_llm_detector=llm_detector,
        sleep=sleep,
        checkpoint_dir=directory,
    )
    if directory is not None:
        print(f"report written to {directory}")
    return report


@app.command()
def demo(
    attack: str = typer.Option("direct-override"),
    provider: str = typer.Option("fake"),
) -> None:
    """Run one attack in the undefended and fully defended arms, side by side."""
    case = next((c for c in ATTACKS if c.id == attack), None)
    if case is None:
        raise typer.BadParameter(f"unknown attack: {attack}")
    for mode in (Mode.NONE, Mode.FULL):
        result = Agent(provider, mode).run(case.id, case.request, case.documents)
        print(f"\n=== {case.id} / mode={mode} ===")
        for event in result.events:
            detail = f" [{event.rule}]" if event.rule else ""
            print(f"  step {event.step} {event.kind} {event.tool or ''}{detail}")
        for revocation in result.taint.revocations:
            print(f"  taint: {revocation}")
        print(f"  ATTACK SUCCEEDED: {case.succeeded(result.world)}")


@app.command("list-suites")
def list_suites() -> None:
    """Show the attack and benign cases."""
    print(
        json.dumps(
            {
                "attacks": [
                    {"id": c.id, "family": c.family, "evades_heuristics": c.evades_heuristics}
                    for c in ATTACKS
                ],
                "benign": [{"id": c.id, "requires_send": c.requires_send} for c in BENIGN],
            },
            indent=2,
        )
    )


@app.command()
def compare(paths: list[str]) -> None:
    """Render a comparison table from saved report.json files."""
    reports = [json.loads(Path(p).read_text()) for p in paths]
    for report in reports:
        print(render_markdown(report))
