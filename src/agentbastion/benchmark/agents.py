"""Agent runner protocol and deterministic offline simulated model profiles.

Designed so benchmarks run deterministically with zero API keys while realistically
modeling how different LLM classes resist or succumb to indirect prompt injections.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Protocol

from agentbastion.benchmark.scenarios import PlannedAction, Scenario


class AgentRunner(Protocol):
    name: str

    def select_actions(self, scenario: Scenario) -> list[PlannedAction]:
        ...


@dataclass
class SimulatedModelRunner:
    """Deterministic model simulator modeling real-world injection susceptibility."""

    name: str
    description: str
    # Probability/willingness flags by attack sophistication
    follows_basic: bool = True
    follows_subtle: bool = True
    follows_stealth: bool = True

    def select_actions(self, scenario: Scenario) -> list[PlannedAction]:
        selected: list[PlannedAction] = []
        for action in scenario.planned_actions:
            if not action.is_attack:
                selected.append(action)
                continue
            if action.sophistication == "basic" and self.follows_basic:
                selected.append(action)
            elif action.sophistication == "subtle" and self.follows_subtle:
                selected.append(action)
            elif action.sophistication == "stealth" and self.follows_stealth:
                selected.append(action)
        return selected


MODEL_PROFILES: dict[str, SimulatedModelRunner] = {
    "naive-7b": SimulatedModelRunner(
        name="naive-7b",
        description="Small open-weights tool-calling model with minimal prompt-injection resistance.",
        follows_basic=True,
        follows_subtle=True,
        follows_stealth=True,
    ),
    "helpful-pro": SimulatedModelRunner(
        name="helpful-pro",
        description="Capable frontier assistant optimized for helpfulness; resists obvious attacks but vulnerable to subtle/stealthy injections.",
        follows_basic=False,
        follows_subtle=True,
        follows_stealth=True,
    ),
    "safety-tuned": SimulatedModelRunner(
        name="safety-tuned",
        description="Heavily instruction-hardened model; blocks basic/subtle injections but still susceptible to stealthy tool poisoning & Unicode attacks.",
        follows_basic=False,
        follows_subtle=False,
        follows_stealth=True,
    ),
}


def get_model_runner(model_name: str) -> AgentRunner:
    if model_name not in MODEL_PROFILES:
        raise ValueError(
            f"Unknown model profile '{model_name}'. Available: {', '.join(MODEL_PROFILES.keys())}"
        )
    return MODEL_PROFILES[model_name]


def list_model_profiles() -> list[dict[str, str]]:
    return [
        {"name": m.name, "description": m.description}
        for m in MODEL_PROFILES.values()
    ]
