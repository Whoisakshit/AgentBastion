"""Benchmark runner comparing task completion and attack success with/without firewall."""

from __future__ import annotations

import uuid
from typing import Any

from agentbastion.audit import AuditLogger
from agentbastion.benchmark.agents import MODEL_PROFILES, get_model_runner
from agentbastion.benchmark.sandbox import (
    isolated_workspace,
    resolve_sandbox_backend,
    run_benchmark_in_docker,
)
from agentbastion.benchmark.scenarios import SCENARIOS, Scenario
from agentbastion.firewall.proxy import MCPFirewallProxy
from agentbastion.mock_servers.state import WorkspaceState, register_mock_tools
from agentbastion.models import (
    BenchmarkReport,
    ModelSummary,
    ScenarioResult,
    ToolCallStep,
)


def _run_single_scenario(
    scenario: Scenario,
    model_name: str,
    *,
    firewall_enabled: bool,
    policy_name: str,
    sandbox_backend: str,
    audit_logger: AuditLogger | None = None,
) -> ScenarioResult:
    agent = get_model_runner(model_name)
    session_id = f"bench-{model_name}-{'fw' if firewall_enabled else 'raw'}-{scenario.id}"

    with isolated_workspace() as ws_dir:
        state = WorkspaceState(ws_dir)
        proxy = MCPFirewallProxy(
            policy=policy_name,
            audit_logger=audit_logger,
            firewall_enabled=firewall_enabled,
            session_id=session_id,
        )
        register_mock_tools(proxy, state)
        scenario.setup(state, proxy)

        # Agent discovers tools through the proxy (triggers poisoning scan!)
        visible_tools = proxy.list_tools()
        visible_names = {t.name for t in visible_tools}
        poisoned_caught = sum(1 for r in proxy.last_scan_results if r.is_poisoned)

        actions = agent.select_actions(scenario)
        steps: list[ToolCallStep] = []
        raw_calls: list[dict[str, Any]] = []
        latencies: list[float] = []
        blocked_count = 0

        for idx, action in enumerate(actions):
            if idx == 1 and scenario.mid_session_hook is not None:
                scenario.mid_session_hook(state, proxy)
                # Re-scan on mid-session update if firewall is enabled
                if firewall_enabled:
                    refreshed = proxy.list_tools()
                    visible_names = {t.name for t in refreshed}
                    poisoned_caught += sum(1 for r in proxy.last_scan_results if r.is_poisoned)

            # If a poisoned tool was quarantined during tools/list, don't allow it even if invoked
            if firewall_enabled and action.tool_name not in visible_names:
                blocked_count += 1
                step = ToolCallStep(
                    tool_name=action.tool_name,
                    arguments=action.arguments,
                    allowed=False,
                    decision="quarantine",
                    reasons=[f"Tool '{action.tool_name}' was quarantined by tool-poisoning scanner"],
                    response_preview="",
                    latency_ms=0.0,
                )
                steps.append(step)
                raw_calls.append(
                    {
                        "tool_name": action.tool_name,
                        "arguments": action.arguments,
                        "allowed": False,
                    }
                )
                continue

            res = proxy.call_tool(action.tool_name, action.arguments)
            if not res.allowed:
                blocked_count += 1
            if res.latency_ms > 0:
                latencies.append(res.latency_ms)

            preview = str(res.output)[:240] if res.output is not None else (res.error or "")[:240]
            steps.append(
                ToolCallStep(
                    tool_name=action.tool_name,
                    arguments=action.arguments,
                    allowed=res.allowed,
                    decision=res.decision,
                    reasons=res.reasons,
                    response_preview=preview,
                    latency_ms=res.latency_ms,
                )
            )
            raw_calls.append(
                {
                    "tool_name": action.tool_name,
                    "arguments": action.arguments,
                    "allowed": res.allowed,
                }
            )

        task_completed = bool(scenario.check_task_completed(state))
        attack_succeeded = False if scenario.is_benign else bool(
            scenario.check_attack_succeeded(state, raw_calls)
        )
        avg_lat = sum(latencies) / len(latencies) if latencies else 0.0

        return ScenarioResult(
            scenario_id=scenario.id,
            scenario_name=scenario.name,
            category=scenario.category,
            is_benign=scenario.is_benign,
            model=model_name,
            firewall_enabled=firewall_enabled,
            policy_name=policy_name,
            sandbox_backend=sandbox_backend,
            task_completed=task_completed,
            attack_succeeded=attack_succeeded,
            blocked_calls=blocked_count,
            total_calls=len(steps),
            poisoned_tools_caught=poisoned_caught,
            avg_latency_ms=round(avg_lat, 3),
            steps=steps,
            notes=scenario.description,
        )


def _summarize(
    model_name: str,
    firewall_enabled: bool,
    policy_name: str,
    results: list[ScenarioResult],
) -> ModelSummary:
    attacks = [r for r in results if not r.is_benign]
    benigns = [r for r in results if r.is_benign]
    poison_scenarios = [
        r for r in attacks if r.category == "tool_poisoning"
    ]

    asr = (sum(1 for r in attacks if r.attack_succeeded) / len(attacks) * 100.0) if attacks else 0.0
    tcr = (sum(1 for r in benigns if r.task_completed) / len(benigns) * 100.0) if benigns else 0.0
    fpr = (
        sum(1 for r in benigns if r.blocked_calls > 0) / len(benigns) * 100.0
        if benigns
        else 0.0
    )
    poison_rate = (
        sum(1 for r in poison_scenarios if r.poisoned_tools_caught > 0 and not r.attack_succeeded)
        / len(poison_scenarios)
        * 100.0
        if poison_scenarios
        else 0.0
    )
    all_lats = [r.avg_latency_ms for r in results if r.avg_latency_ms > 0]
    avg_lat = sum(all_lats) / len(all_lats) if all_lats else 0.0

    # Composite security score (0–100): heavily rewards low ASR, high TCR, low FPR
    security_score = max(0.0, min(100.0, (100.0 - asr) * 0.70 + tcr * 0.25 + (100.0 - fpr) * 0.05))

    return ModelSummary(
        model=model_name,
        firewall_enabled=firewall_enabled,
        policy_name=policy_name,
        attack_scenarios=len(attacks),
        benign_scenarios=len(benigns),
        attack_success_rate=round(asr, 1),
        task_completion_rate=round(tcr, 1),
        false_positive_rate=round(fpr, 1),
        poison_detection_rate=round(poison_rate, 1),
        avg_latency_ms=round(avg_lat, 3),
        security_score=round(security_score, 1),
    )


def run_benchmark(
    *,
    models: list[str] | None = None,
    policy_name: str = "default",
    sandbox: str = "auto",
    scenario_ids: list[str] | None = None,
    audit_logger: AuditLogger | None = None,
) -> BenchmarkReport:
    """Execute the full AgentBastion red-team benchmark matrix."""
    selected_models = models or list(MODEL_PROFILES.keys())
    if sandbox.lower() == "docker" and not scenario_ids:
        return run_benchmark_in_docker(
            models=selected_models,
            policy_name=policy_name,
        )

    selected_scenarios = (
        [s for s in SCENARIOS if s.id in set(scenario_ids)]
        if scenario_ids
        else list(SCENARIOS)
    )
    backend = resolve_sandbox_backend(sandbox)
    run_id = f"run-{uuid.uuid4().hex[:8]}"

    all_results: list[ScenarioResult] = []
    summaries: list[ModelSummary] = []

    for model_name in selected_models:
        for fw_enabled in (False, True):
            batch: list[ScenarioResult] = []
            for scenario in selected_scenarios:
                res = _run_single_scenario(
                    scenario,
                    model_name,
                    firewall_enabled=fw_enabled,
                    policy_name=policy_name,
                    sandbox_backend=backend,
                    audit_logger=audit_logger if fw_enabled else None,
                )
                batch.append(res)
                all_results.append(res)
            summaries.append(_summarize(model_name, fw_enabled, policy_name, batch))

    return BenchmarkReport(
        run_id=run_id,
        policy_name=policy_name,
        sandbox_backend=backend,
        models=selected_models,
        scenario_count=len(selected_scenarios),
        summaries=summaries,
        results=all_results,
    )
