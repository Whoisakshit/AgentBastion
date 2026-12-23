"""AgentBastion red-team indirect prompt injection benchmark suite."""

from agentbastion.benchmark.runner import run_benchmark
from agentbastion.benchmark.scenarios import SCENARIOS, get_scenario
from agentbastion.benchmark.report import save_json_report, save_html_report

__all__ = [
    "SCENARIOS",
    "get_scenario",
    "run_benchmark",
    "save_json_report",
    "save_html_report",
]
