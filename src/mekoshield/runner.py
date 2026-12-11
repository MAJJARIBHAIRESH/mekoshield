"""A/B Benchmark Runner: Meko Collective Memory vs Isolated Agents Baseline."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any

from mekoshield.agents import CollectiveOrchestrator
from mekoshield.config import Settings
from mekoshield.data_generator import (
    AccountProfile,
    PlantedCampaignSpec,
    generate_event_stream,
)
from mekoshield.meko_client import MekoContextClient
from mekoshield.models import (
    CampaignEvaluation,
    DecisionTrace,
    RunMetrics,
    SecurityEvent,
)


def _evaluate_run(
    mode_name: str,
    shared_memory_enabled: bool,
    events: list[SecurityEvent],
    profiles: dict[str, AccountProfile],
    campaigns: list[PlantedCampaignSpec],
    settings: Settings,
    db_path: str | Path = ":memory:",
) -> tuple[RunMetrics, list[DecisionTrace]]:
    meko = MekoContextClient(
        datapack_id=f"{settings.meko_datapack_id}-{'meko' if shared_memory_enabled else 'baseline'}",
        base_url=settings.meko_base_url,
        api_token=settings.meko_api_token,
        mode="local" if not shared_memory_enabled else settings.meko_mode,
        db_path=db_path,
    )
    orchestrator = CollectiveOrchestrator(
        meko=meko,
        profiles=profiles,
        shared_memory_enabled=shared_memory_enabled,
    )

    traces: list[DecisionTrace] = []
    traces_by_account: dict[str, list[DecisionTrace]] = {}
    false_positives = 0
    benign_events = 0

    for evt in events:
        tr = orchestrator.process_event(evt)
        traces.append(tr)
        traces_by_account.setdefault(evt.account_id, []).append(tr)

        if not evt.is_attack:
            benign_events += 1
            if tr.action == "BLOCK_AND_CONTAIN" and evt.account_id not in {
                c.account_id for c in campaigns
            }:
                false_positives += 1

    campaign_evals: list[CampaignEvaluation] = []
    caught_before = 0
    steps_early_list: list[int] = []
    sample_traces: list[DecisionTrace] = []

    for camp in campaigns:
        start_step = camp.steps[0]
        terminal_step = camp.steps[-1]
        acc_traces = traces_by_account.get(camp.account_id, [])

        # First step >= start_step where orchestrator issued BLOCK_AND_CONTAIN
        detected_trace = next(
            (
                t
                for t in acc_traces
                if start_step <= t.step <= terminal_step and t.action == "BLOCK_AND_CONTAIN"
            ),
            None,
        )
        if detected_trace is not None and detected_trace.step < terminal_step:
            is_early = True
            steps_early = terminal_step - detected_trace.step
            caught_before += 1
            steps_early_list.append(steps_early)
        else:
            is_early = False
            steps_early = 0

        if detected_trace and len(sample_traces) < 6:
            sample_traces.append(detected_trace)

        campaign_evals.append(
            CampaignEvaluation(
                campaign_id=camp.campaign_id,
                account_id=camp.account_id,
                attack_pattern=camp.attack_pattern,
                start_step=start_step,
                terminal_step=terminal_step,
                detected_step=detected_trace.step if detected_trace else None,
                caught_before_takeover=is_early,
                steps_early=steps_early,
                action_taken=detected_trace.action if detected_trace else "MISSED",
                trace_id=detected_trace.trace_id if detected_trace else "",
            )
        )

    stats = meko.get_stats()
    total_tokens = sum(t.total_tokens for t in traces)
    avg_latency = sum(t.total_latency_ms for t in traces) / max(1, len(traces))
    avg_early = sum(steps_early_list) / len(steps_early_list) if steps_early_list else 0.0

    metrics = RunMetrics(
        mode_name=mode_name,
        shared_memory_enabled=shared_memory_enabled,
        total_events=len(events),
        total_campaigns=len(campaigns),
        campaigns_caught_before_takeover=caught_before,
        campaigns_missed_or_late=len(campaigns) - caught_before,
        detection_rate_pct=round(100.0 * caught_before / max(1, len(campaigns)), 2),
        avg_steps_early=round(avg_early, 2),
        false_positives=false_positives,
        false_positive_rate_pct=round(100.0 * false_positives / max(1, benign_events), 4),
        memories_saved=stats["memories"],
        memories_promoted=stats["promoted"],
        total_tokens=total_tokens,
        avg_tokens_per_event=round(total_tokens / max(1, len(events)), 2),
        avg_latency_ms=round(avg_latency, 3),
        campaign_results=campaign_evals,
        sample_traces=sample_traces,
    )

    if shared_memory_enabled:
        meko.artifact_save(
            name="benchmark_summary.json",
            mime_type="application/json",
            content=json.dumps(metrics.to_dict(), indent=2),
        )
    meko.close()
    return metrics, traces


def run_ab_benchmark(
    settings: Settings | None = None,
    output_dir: str | Path = "artifacts",
) -> dict[str, Any]:
    settings = settings or Settings.load()
    out_path = Path(output_dir)
    out_path.mkdir(parents=True, exist_ok=True)

    events, profiles, campaigns = generate_event_stream(
        total_events=settings.event_count,
        seed=settings.seed,
    )

    meko_db = out_path / "mekoshield_context.db"
    if meko_db.exists():
        meko_db.unlink()

    with_meko, meko_traces = _evaluate_run(
        mode_name="MekoShield (Collective Memory)",
        shared_memory_enabled=True,
        events=events,
        profiles=profiles,
        campaigns=campaigns,
        settings=settings,
        db_path=meko_db,
    )

    without_meko, _ = _evaluate_run(
        mode_name="Baseline (Isolated Agents, No Shared Memory)",
        shared_memory_enabled=False,
        events=events,
        profiles=profiles,
        campaigns=campaigns,
        settings=settings,
        db_path=":memory:",
    )

    token_savings_pct = round(
        100.0 * (without_meko.total_tokens - with_meko.total_tokens) / max(1, without_meko.total_tokens),
        2,
    )

    report = {
        "with_meko": with_meko.to_dict(),
        "without_meko": without_meko.to_dict(),
        "comparison": {
            "early_catch_lift_campaigns": (
                with_meko.campaigns_caught_before_takeover
                - without_meko.campaigns_caught_before_takeover
            ),
            "detection_rate_delta_pct": round(
                with_meko.detection_rate_pct - without_meko.detection_rate_pct, 2
            ),
            "token_savings_pct": token_savings_pct,
            "avg_steps_early_meko": with_meko.avg_steps_early,
            "avg_steps_early_baseline": without_meko.avg_steps_early,
        },
        "traces_sample": [t.to_dict() for t in meko_traces if t.action != "ALLOW"][:50],
    }

    (out_path / "benchmark_report.json").write_text(
        json.dumps(report, indent=2), encoding="utf-8"
    )
    return report


def main() -> None:
    parser = argparse.ArgumentParser(description="Run MekoShield 2,000-event ATO benchmark")
    parser.add_argument("--events", type=int, default=2000, help="Number of synthetic events")
    parser.add_argument("--seed", type=int, default=42, help="Random seed")
    parser.add_argument("--out", type=str, default="artifacts", help="Output directory")
    args = parser.parse_args()

    base = Settings.load()
    settings = Settings(
        meko_mode=base.meko_mode,
        meko_base_url=base.meko_base_url,
        meko_api_token=base.meko_api_token,
        meko_datapack_id=base.meko_datapack_id,
        meko_db_path=base.meko_db_path,
        event_count=args.events,
        seed=args.seed,
        dashboard_port=base.dashboard_port,
    )
    report = run_ab_benchmark(settings=settings, output_dir=args.out)
    wm = report["with_meko"]
    wo = report["without_meko"]
    cmp = report["comparison"]

    print("=== MekoShield A/B Benchmark Results ===")
    print(f"Events Processed:        {wm['total_events']}")
    print(f"Planted ATO Campaigns:   {wm['total_campaigns']}")
    print("")
    print(f"[WITH Meko Collective Memory]")
    print(f"  Caught Before Takeover: {wm['campaigns_caught_before_takeover']}/{wm['total_campaigns']} ({wm['detection_rate_pct']}%)")
    print(f"  Avg Steps Early:        {wm['avg_steps_early']} steps")
    print(f"  False Positives:        {wm['false_positives']} ({wm['false_positive_rate_pct']}%)")
    print(f"  Memories Saved/Promoted:{wm['memories_saved']} saved / {wm['memories_promoted']} promoted")
    print(f"  Total Context Tokens:   {wm['total_tokens']:,} ({wm['avg_tokens_per_event']}/event)")
    print("")
    print(f"[WITHOUT Shared Memory (Baseline)]")
    print(f"  Caught Before Takeover: {wo['campaigns_caught_before_takeover']}/{wo['total_campaigns']} ({wo['detection_rate_pct']}%)")
    print(f"  Avg Steps Early:        {wo['avg_steps_early']} steps")
    print(f"  False Positives:        {wo['false_positives']} ({wo['false_positive_rate_pct']}%)")
    print(f"  Total Context Tokens:   {wo['total_tokens']:,} ({wo['avg_tokens_per_event']}/event)")
    print("")
    print(f"Token Savings with Meko: {cmp['token_savings_pct']}%")
    print(f"Report saved to:         {Path(args.out) / 'benchmark_report.json'}")


if __name__ == "__main__":
    main()
