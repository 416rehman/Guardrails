# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: The Guardrails ADR Authors

"""Which asset kinds of the release component file are TUF `binaries` targets (docs/design/22 section 6.4)."""

from __future__ import annotations

import re
from typing import Any

COMPONENT_NAME_RE = re.compile(r"^[a-z][a-z0-9-]{0,62}\Z")


def asset_kind_specs(components_cfg: dict[str, Any]) -> list[dict[str, Any]]:
    """Every asset kind the component file declares: the archives and the other artefact kinds."""
    return [
        *components_cfg.get("archives", {}).values(),
        *components_cfg.get("artefact_kinds", {}).values(),
    ]


def binaries_target_component(components_cfg: dict[str, Any], kind: str) -> str | None:
    """The component name of a kind whose assets are `binaries` targets, or None for any other kind."""
    for spec in asset_kind_specs(components_cfg):
        if spec["kind"] == kind and spec.get("binaries_target") is True:
            return str(spec["component"])
    return None


def validate_binaries_targets(components_cfg: dict[str, Any]) -> list[str]:
    """Checks that every asset kind says whether it is a `binaries` target; returns the target kinds."""
    kinds: list[str] = []
    seen_components: set[str] = set()
    for spec in asset_kind_specs(components_cfg):
        kind = str(spec.get("kind", ""))
        flag = spec.get("binaries_target")
        if not isinstance(flag, bool):
            raise ValueError(f"asset kind {kind!r} must set binaries_target to true or false")
        component = spec.get("component")
        if not flag:
            if component is not None:
                raise ValueError(f"asset kind {kind!r} sets a component but is not a binaries target")
            continue
        if not isinstance(component, str) or not COMPONENT_NAME_RE.match(component):
            raise ValueError(f"binaries target kind {kind!r} needs a lowercase component name")
        if component in seen_components:
            raise ValueError(f"component {component!r} is named by two binaries target kinds")
        seen_components.add(component)
        kinds.append(kind)
    if not kinds:
        raise ValueError("no asset kind is a binaries target")
    return kinds
