"""Token-efficient adaptive loop state for LOGIC."""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


@dataclass
class AdaptiveLoop:
    max_iterations: int = 5
    iteration: int = 0
    state: dict[str, Any] = field(default_factory=dict)

    def update(self, update: dict[str, Any]) -> dict[str, Any]:
        previous = dict(self.state)
        self.state.update({k: update[k] for k in ("hypothesis", "confidence", "next_action") if k in update})
        self.iteration += 1
        unchanged = previous == self.state
        stop = (unchanged and self.state.get("next_action") is not None) or self.iteration >= self.max_iterations
        return {**self.state, "iteration": self.iteration, "stop": stop}
