"""Prometheus text exposition (format 0.0.4) for BruteForceGuard.

Hand written on purpose: the format is small and this avoids a new dependency.
Label values are escaped, and every metric has HELP and TYPE lines.
"""
from __future__ import annotations

from collections.abc import Iterable, Mapping

PREFIX = "bruteforceguard"


def _escape(value: str) -> str:
    return value.replace("\\", "\\\\").replace("\n", "\\n").replace('"', '\\"')


def _labels(labels: Mapping[str, str] | None) -> str:
    if not labels:
        return ""
    return "{" + ",".join(f'{k}="{_escape(str(v))}"' for k, v in labels.items()) + "}"


class Exposition:
    def __init__(self) -> None:
        self._lines: list[str] = []

    def metric(
        self,
        name: str,
        kind: str,
        help_text: str,
        samples: Iterable[tuple[Mapping[str, str] | None, float | int]],
    ) -> None:
        full = f"{PREFIX}_{name}"
        self._lines.append(f"# HELP {full} {help_text}")
        self._lines.append(f"# TYPE {full} {kind}")
        for labels, value in samples:
            self._lines.append(f"{full}{_labels(labels)} {value}")

    def render(self) -> str:
        return "\n".join(self._lines) + "\n"
