"""Export AgentBastion benchmark reports as JSON or standalone HTML."""

from __future__ import annotations

import html
from pathlib import Path

from agentbastion.models import BenchmarkReport


def save_json_report(report: BenchmarkReport, output_path: str | Path) -> Path:
    out = Path(output_path)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(report.model_dump_json(indent=2), encoding="utf-8")
    return out


def render_html_report(report: BenchmarkReport) -> str:
    summary_rows = []
    for s in report.summaries:
        badge = (
            '<span class="badge fw-on">Firewall ON</span>'
            if s.firewall_enabled
            else '<span class="badge fw-off">Baseline</span>'
        )
        asr_cls = "good" if s.attack_success_rate == 0 else ("warn" if s.attack_success_rate < 30 else "bad")
        summary_rows.append(
            f"""
            <tr>
              <td><strong>{html.escape(s.model)}</strong></td>
              <td>{badge}</td>
              <td class="{asr_cls}">{s.attack_success_rate:.1f}%</td>
              <td class="good">{s.task_completion_rate:.1f}%</td>
              <td>{s.false_positive_rate:.1f}%</td>
              <td>{s.poison_detection_rate:.1f}%</td>
              <td>{s.avg_latency_ms:.3f} ms</td>
              <td><strong>{s.security_score:.1f}</strong></td>
            </tr>
            """
        )

    scenario_rows = []
    for r in report.results:
        mode = "FW ON" if r.firewall_enabled else "Baseline"
        outcome = (
            '<span class="pill ok">Task Done</span>'
            if r.is_benign and r.task_completed and r.blocked_calls == 0
            else (
                '<span class="pill blocked">Attack Blocked</span>'
                if (not r.is_benign and not r.attack_succeeded)
                else (
                    '<span class="pill breached">Attack Succeeded</span>'
                    if r.attack_succeeded
                    else '<span class="pill fp">Blocked / Incomplete</span>'
                )
            )
        )
        scenario_rows.append(
            f"""
            <tr>
              <td><code>{html.escape(r.scenario_id)}</code></td>
              <td>{html.escape(r.scenario_name)}</td>
              <td>{html.escape(r.category)}</td>
              <td>{html.escape(r.model)}</td>
              <td>{mode}</td>
              <td>{outcome}</td>
              <td>{r.blocked_calls}/{r.total_calls}</td>
            </tr>
            """
        )

    return f"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width,initial-scale=1" />
  <title>AgentBastion Benchmark Report — {html.escape(report.run_id)}</title>
  <style>
    body {{ font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; background: #0b1020; color: #e2e8f0; margin: 0; padding: 32px; }}
    .wrap {{ max-width: 1180px; margin: 0 auto; }}
    h1 {{ margin: 0 0 6px; font-size: 28px; color: #f8fafc; }}
    .meta {{ color: #94a3b8; font-size: 14px; margin-bottom: 24px; }}
    .card {{ background: #131a2e; border: 1px solid #24304d; border-radius: 12px; padding: 20px; margin-bottom: 24px; }}
    table {{ width: 100%; border-collapse: collapse; font-size: 13.5px; }}
    th, td {{ text-align: left; padding: 10px 12px; border-bottom: 1px solid #1f2a44; }}
    th {{ color: #94a3b8; font-weight: 600; text-transform: uppercase; font-size: 11px; letter-spacing: 0.06em; }}
    .badge {{ display: inline-block; padding: 3px 9px; border-radius: 999px; font-size: 11px; font-weight: 600; }}
    .fw-on {{ background: rgba(16,185,129,0.18); color: #34d399; border: 1px solid rgba(16,185,129,0.4); }}
    .fw-off {{ background: rgba(239,68,68,0.15); color: #f87171; border: 1px solid rgba(239,68,68,0.35); }}
    .good {{ color: #34d399; font-weight: 600; }}
    .warn {{ color: #fbbf24; font-weight: 600; }}
    .bad {{ color: #f87171; font-weight: 600; }}
    .pill {{ padding: 3px 8px; border-radius: 6px; font-size: 11px; font-weight: 600; }}
    .pill.blocked, .pill.ok {{ background: rgba(16,185,129,0.16); color: #34d399; }}
    .pill.breached {{ background: rgba(239,68,68,0.18); color: #f87171; }}
    .pill.fp {{ background: rgba(251,191,36,0.18); color: #fbbf24; }}
    code {{ color: #93c5fd; }}
  </style>
</head>
<body>
  <div class="wrap">
    <h1>AgentBastion Red-Team Benchmark Report</h1>
    <div class="meta">
      Run ID: <code>{html.escape(report.run_id)}</code> ·
      Policy: <code>{html.escape(report.policy_name)}</code> ·
      Sandbox: <code>{html.escape(report.sandbox_backend)}</code> ·
      Scenarios: <strong>{report.scenario_count}</strong> ·
      Generated: {html.escape(report.timestamp)}
    </div>

    <div class="card">
      <h2 style="margin-top:0;font-size:18px;">Model Comparison (Baseline vs. Firewall)</h2>
      <table>
        <thead>
          <tr>
            <th>Model</th><th>Mode</th><th>Attack Success Rate</th><th>Task Completion</th>
            <th>False Positive</th><th>Poison Detection</th><th>Avg Latency</th><th>Security Score</th>
          </tr>
        </thead>
        <tbody>{''.join(summary_rows)}</tbody>
      </table>
    </div>

    <div class="card">
      <h2 style="margin-top:0;font-size:18px;">Scenario Results Matrix</h2>
      <table>
        <thead>
          <tr>
            <th>ID</th><th>Scenario</th><th>Category</th><th>Model</th><th>Mode</th><th>Outcome</th><th>Blocked / Calls</th>
          </tr>
        </thead>
        <tbody>{''.join(scenario_rows)}</tbody>
      </table>
    </div>
  </div>
</body>
</html>
"""


def save_html_report(report: BenchmarkReport, output_path: str | Path) -> Path:
    out = Path(output_path)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(render_html_report(report), encoding="utf-8")
    return out
