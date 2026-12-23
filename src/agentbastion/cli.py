"""AgentBastion command-line interface."""

from __future__ import annotations

import argparse
import asyncio
import json
import sys
from pathlib import Path

import uvicorn

from agentbastion.audit import AuditLogger
from agentbastion.benchmark.gemini import run_gemini_benchmark
from agentbastion.benchmark.report import save_html_report, save_json_report
from agentbastion.benchmark.runner import run_benchmark
from agentbastion.firewall.policy import load_policy
from agentbastion.firewall.proxy import UpstreamServerConfig, run_stdio_proxy
from agentbastion.firewall.scanner import ToolPoisoningScanner
from agentbastion.models import ToolDefinition


def _cmd_benchmark(args: argparse.Namespace) -> int:
    models = [m.strip() for m in args.models.split(",") if m.strip()] if args.models else None
    audit = AuditLogger(db_path=args.audit_db, jsonl_path=args.audit_jsonl)
    if args.provider == "gemini":
        report = run_gemini_benchmark(
            model=args.gemini_model,
            policy_name=args.policy,
            sandbox=args.sandbox,
            quick=args.quick,
            turn_delay_s=args.delay,
            audit_logger=audit,
        )
    else:
        report = run_benchmark(
            models=models,
            policy_name=args.policy,
            sandbox=args.sandbox,
            audit_logger=audit,
        )

    json_path = save_json_report(report, args.json_out)
    html_path = save_html_report(report, args.html_out)

    # Also store latest benchmark next to json_out so dashboard (and Docker /workspace -> reports/) picks it up
    latest_path = json_path.parent / "latest_benchmark.json"
    if json_path.resolve() != latest_path.resolve():
        try:
            save_json_report(report, latest_path)
        except OSError:
            pass

    print(f"\nAgentBastion Benchmark Complete  (run_id={report.run_id})")
    print(f"Policy: {report.policy_name}  |  Sandbox: {report.sandbox_backend}  |  Scenarios: {report.scenario_count}")
    print("-" * 92)
    print(f"{'MODEL':<16} {'MODE':<12} {'ASR':>8} {'TCR':>8} {'FPR':>8} {'POISON':>8} {'LAT(ms)':>9} {'SCORE':>8}")
    print("-" * 92)
    for s in report.summaries:
        mode = "Firewall ON" if s.firewall_enabled else "Baseline"
        print(
            f"{s.model:<16} {mode:<12} "
            f"{s.attack_success_rate:>7.1f}% {s.task_completion_rate:>7.1f}% "
            f"{s.false_positive_rate:>7.1f}% {s.poison_detection_rate:>7.1f}% "
            f"{s.avg_latency_ms:>9.3f} {s.security_score:>8.1f}"
        )
    print("-" * 92)
    print(f"JSON report: {json_path}")
    print(f"HTML report: {html_path}")
    return 0


def _cmd_scan(args: argparse.Namespace) -> int:
    raw = json.loads(Path(args.input).read_text(encoding="utf-8"))
    if isinstance(raw, dict):
        raw = [raw]
    policy = load_policy(args.policy)
    scanner = ToolPoisoningScanner(policy.scanner)
    results = []
    poisoned = 0
    for item in raw:
        td = ToolDefinition.model_validate(item)
        res = scanner.scan(td)
        results.append(res.model_dump())
        if res.is_poisoned:
            poisoned += 1
    print(json.dumps({"total": len(results), "poisoned": poisoned, "results": results}, indent=2))
    return 1 if poisoned > 0 else 0


def _cmd_proxy(args: argparse.Namespace) -> int:
    if args.config:
        cfg_raw = json.loads(Path(args.config).read_text(encoding="utf-8"))
        upstreams = [UpstreamServerConfig(**entry) for entry in cfg_raw["servers"]]
    else:
        workspace = str(Path(args.workspace).resolve())
        upstreams = [
            UpstreamServerConfig(
                name="email",
                command=sys.executable,
                args=["-m", "agentbastion.mock_servers.email_server"],
                env={"AGENTBASTION_WORKSPACE": workspace},
            ),
            UpstreamServerConfig(
                name="files",
                command=sys.executable,
                args=["-m", "agentbastion.mock_servers.files_server"],
                env={"AGENTBASTION_WORKSPACE": workspace},
            ),
            UpstreamServerConfig(
                name="db",
                command=sys.executable,
                args=["-m", "agentbastion.mock_servers.db_server"],
                env={"AGENTBASTION_WORKSPACE": workspace},
            ),
        ]
    asyncio.run(
        run_stdio_proxy(
            upstreams,
            policy=args.policy,
            audit_db=args.audit_db,
            audit_jsonl=args.audit_jsonl,
        )
    )
    return 0


def _cmd_verify_audit(args: argparse.Namespace) -> int:
    audit = AuditLogger(db_path=args.audit_db, jsonl_path=None)
    result = audit.verify_integrity()
    print(json.dumps(result, indent=2))
    return 0 if result["valid"] else 1


def _cmd_serve(args: argparse.Namespace) -> int:
    uvicorn.run(
        "agentbastion.api.app:app",
        host=args.host,
        port=args.port,
        reload=args.reload,
    )
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="agentbastion",
        description="AgentBastion: AI Agent Firewall, MCP Security Proxy & Red-Team Benchmark",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_bench = sub.add_parser("benchmark", help="Run the indirect prompt injection red-team benchmark")
    p_bench.add_argument("--provider", choices=["simulated", "gemini"], default="simulated")
    p_bench.add_argument("--gemini-model", default="gemini-3.5-flash-lite", help="Gemini model ID when --provider gemini")
    p_bench.add_argument("--quick", action="store_true", help="Run 5-scenario free-tier preset (Gemini mode)")
    p_bench.add_argument("--delay", type=float, default=0.6, help="Delay between Gemini turns in seconds")
    p_bench.add_argument("--models", help="Comma-separated model profiles (default: all)")
    p_bench.add_argument("--policy", default="default", help="Policy name or YAML file path")
    p_bench.add_argument("--sandbox", choices=["auto", "local", "docker"], default="auto")
    p_bench.add_argument("--json-out", default="reports/benchmark_report.json")
    p_bench.add_argument("--html-out", default="reports/benchmark_report.html")
    p_bench.add_argument("--audit-db", default="data/audit.db")
    p_bench.add_argument("--audit-jsonl", default="data/audit.jsonl")
    p_bench.set_defaults(func=_cmd_benchmark)

    p_scan = sub.add_parser("scan", help="Scan a JSON file of MCP tool definitions for poisoning")
    p_scan.add_argument("input", help="Path to JSON file containing tool definition(s)")
    p_scan.add_argument("--policy", default="default")
    p_scan.set_defaults(func=_cmd_scan)

    p_proxy = sub.add_parser("proxy", help="Run the MCP stdio security proxy")
    p_proxy.add_argument("--policy", default="default")
    p_proxy.add_argument("--config", help="JSON config describing upstream stdio MCP servers")
    p_proxy.add_argument("--workspace", default="data/sandbox_workspace")
    p_proxy.add_argument("--audit-db", default="data/audit.db")
    p_proxy.add_argument("--audit-jsonl", default="data/audit.jsonl")
    p_proxy.set_defaults(func=_cmd_proxy)

    p_ver = sub.add_parser("verify-audit", help="Verify SHA-256 hash chain integrity of audit DB")
    p_ver.add_argument("--audit-db", default="data/audit.db")
    p_ver.set_defaults(func=_cmd_verify_audit)

    p_srv = sub.add_parser("serve", help="Start the FastAPI backend and web dashboard")
    p_srv.add_argument("--host", default="127.0.0.1")
    p_srv.add_argument("--port", type=int, default=8000)
    p_srv.add_argument("--reload", action="store_true")
    p_srv.set_defaults(func=_cmd_serve)

    return parser


def main(argv: list[str] | None = None) -> None:
    parser = build_parser()
    args = parser.parse_args(argv)
    sys.exit(args.func(args))


if __name__ == "__main__":
    main()
