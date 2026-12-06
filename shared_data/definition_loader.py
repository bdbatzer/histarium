"""Load and cross-check ``sandbox.yaml`` project definitions from the server's definitions root.

Used by the control plane and the host sandbox launcher. Kept apart from
``definitions.py`` because it needs PyYAML, which the sandbox image does not ship.

Parsing is deliberately narrow:

- the file is read with a size cap (``MAX_DEFINITION_BYTES``);
- YAML is parsed with a ``yaml.SafeLoader`` subclass (the same constructors as
  ``yaml.safe_load``) that additionally rejects duplicate mapping keys, which
  ``safe_load`` would silently resolve to the last value, and aliases/anchors,
  which allow exponential expansion ("billion laughs");
- the result is converted to JSON and validated with the strict JSON parser,
  so YAML-only types (dates, binary, sets) are rejected instead of coerced;
- the project name is checked as a slug *before* it is used to build a path,
  and the definition's ``name`` must equal its directory name;
- a missing ``security.freeze_timeout_minutes`` gets its own message (``MISSING_FREEZE_TIMEOUT``): it is
  required and has no default;
- the workspace folder is resolved on disk (``resolve_workspace``) so symlinks
  and escapes fail at load time;
- ``load_all_project_definitions`` refuses two projects sharing a workspace;
- ``definition_dirs`` lists the project directories: hidden entries (the definitions root is kept as a
  git repository, so it holds ``.git``) are not projects.
"""

from __future__ import annotations

import json
import os
from collections.abc import Iterable
from pathlib import Path
from typing import Any

import yaml  # type: ignore[import-untyped,unused-ignore]
from pydantic import ValidationError

from .common import is_slug
from .definitions import (
    FREEZE_TIMEOUT_MAX_MINUTES,
    ProjectDefinition,
    WorkspaceError,
    resolve_workspace,
    validate_workspace_folder,
)

DEFINITION_FILENAME = "sandbox.yaml"
DEFAULT_DEFINITIONS_ROOT = Path("/srv/histarium/sandboxes")
DEFAULT_WORKSPACE_ROOT = Path("/srv/histarium/workspaces")
MAX_DEFINITION_BYTES = 64 * 1024
MISSING_FREEZE_TIMEOUT = (
    "security.freeze_timeout_minutes is required (there is no default): the minutes a frozen sandbox waits for "
    f"Resume before the control plane shuts it down, 1 to {FREEZE_TIMEOUT_MAX_MINUTES}; add for example "
    "'security: {freeze_timeout_minutes: 60}' (launcher/examples/sandbox-template/sandbox.yaml)"
)


class ProjectDefinitionError(ValueError):
    """A project definition could not be read, parsed or validated."""


class _StrictSafeLoader(yaml.SafeLoader):
    """``SafeLoader`` that rejects aliases and duplicate mapping keys."""

    def compose_node(self, parent: Any, index: Any) -> Any:
        if self.check_event(yaml.AliasEvent):
            event = self.peek_event()
            raise yaml.composer.ComposerError(None, None, "YAML aliases are not allowed", event.start_mark)
        return super().compose_node(parent, index)


def _construct_unique_mapping(loader: _StrictSafeLoader, node: yaml.MappingNode, deep: bool = False) -> Any:
    loader.flatten_mapping(node)
    seen: set[Any] = set()
    for key_node, _value_node in node.value:
        key = loader.construct_object(key_node, deep=True)
        try:
            duplicate = key in seen
        except TypeError:
            raise yaml.constructor.ConstructorError(
                None, None, "mapping keys must be scalars", key_node.start_mark
            ) from None
        if duplicate:
            raise yaml.constructor.ConstructorError(None, None, "duplicate mapping key", key_node.start_mark)
        seen.add(key)
    return loader.construct_mapping(node, deep=deep)


_StrictSafeLoader.add_constructor(yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, _construct_unique_mapping)


def _describe_yaml_error(exc: yaml.YAMLError) -> str:
    # PyYAML's str() quotes the offending source line, which may hold a secret-rule literal.
    problem = getattr(exc, "problem", None) or "syntax error"
    mark = getattr(exc, "problem_mark", None)
    if mark is None:
        return str(problem)
    return f"{problem} (line {mark.line + 1}, column {mark.column + 1})"


def parse_project_definition(text: str | bytes) -> ProjectDefinition:
    """Parse and validate one ``sandbox.yaml`` document. No filesystem access."""
    if len(text) > MAX_DEFINITION_BYTES:
        raise ProjectDefinitionError(f"definition exceeds {MAX_DEFINITION_BYTES} bytes")
    try:
        data = yaml.load(text, Loader=_StrictSafeLoader)  # noqa: S506 - SafeLoader subclass
    except yaml.YAMLError as exc:
        raise ProjectDefinitionError(f"invalid YAML: {_describe_yaml_error(exc)}") from None
    if not isinstance(data, dict):
        raise ProjectDefinitionError("definition must be a YAML mapping")
    security = data.get("security")
    if security is None or (isinstance(security, dict) and "freeze_timeout_minutes" not in security):
        raise ProjectDefinitionError(MISSING_FREEZE_TIMEOUT)
    try:
        as_json = json.dumps(data, allow_nan=False)
    except (TypeError, ValueError):
        raise ProjectDefinitionError(
            "definition contains values that are not plain strings, numbers or lists"
        ) from None
    try:
        return ProjectDefinition.model_validate_json(as_json)
    except ValidationError as exc:
        raise ProjectDefinitionError(f"invalid project definition:\n{exc}") from None


def definition_dirs(definitions_root: Path) -> list[str]:
    """The names of the project directories under *definitions_root*, sorted; hidden entries are skipped.

    Raises ``OSError`` when the root cannot be listed.
    """
    return sorted(e.name for e in definitions_root.iterdir() if e.is_dir() and not e.name.startswith("."))


def _read_capped(path: Path) -> bytes:
    try:
        with open(path, "rb") as handle:
            data = handle.read(MAX_DEFINITION_BYTES + 1)
    except OSError as exc:
        raise ProjectDefinitionError(f"cannot read {path}: {exc.strerror}") from None
    if len(data) > MAX_DEFINITION_BYTES:
        raise ProjectDefinitionError(f"{path} exceeds {MAX_DEFINITION_BYTES} bytes")
    return data


def load_project_definition(
    project: str,
    *,
    definitions_root: Path = DEFAULT_DEFINITIONS_ROOT,
    workspace_root: Path = DEFAULT_WORKSPACE_ROOT,
) -> ProjectDefinition:
    """Load ``<definitions_root>/<project>/sandbox.yaml`` and verify its workspace on disk.

    *project* is validated as a slug before any path is built, so a caller may
    pass an untrusted name (for example from a launcher request).
    """
    if not is_slug(project):
        raise ProjectDefinitionError("project name is not a valid slug")
    definition = parse_project_definition(_read_capped(definitions_root / project / DEFINITION_FILENAME))
    if definition.name != project:
        raise ProjectDefinitionError(f"definition name {definition.name!r} does not match directory {project!r}")
    try:
        resolve_workspace(workspace_root, definition.workspace)
    except WorkspaceError as exc:
        raise ProjectDefinitionError(f"project {project!r}: {exc}") from None
    return definition


def check_unique_workspaces(
    definitions: Iterable[ProjectDefinition],
    *,
    workspace_root: Path | None = None,
) -> None:
    """Raise ``ProjectDefinitionError`` if two definitions share a workspace.

    Compares folder names; with *workspace_root*, also compares resolved paths
    so two names that reach the same directory are caught.
    """
    owners: dict[object, str] = {}
    for definition in definitions:
        keys: list[object] = [("folder", validate_workspace_folder(definition.workspace))]
        if workspace_root is not None:
            keys.append(("path", os.path.realpath(workspace_root / definition.workspace)))
        for key in keys:
            other = owners.get(key)
            if other is not None and other != definition.name:
                raise ProjectDefinitionError(
                    f"projects {other!r} and {definition.name!r} share workspace {definition.workspace!r}"
                )
            owners[key] = definition.name


def load_all_project_definitions(
    *,
    definitions_root: Path = DEFAULT_DEFINITIONS_ROOT,
    workspace_root: Path = DEFAULT_WORKSPACE_ROOT,
) -> dict[str, ProjectDefinition]:
    """Load every project under *definitions_root*; fail on any invalid entry or shared workspace."""
    try:
        entries = definition_dirs(definitions_root)
    except OSError as exc:
        raise ProjectDefinitionError(f"cannot list {definitions_root}: {exc.strerror}") from None
    definitions: dict[str, ProjectDefinition] = {}
    for name in entries:
        definitions[name] = load_project_definition(
            name, definitions_root=definitions_root, workspace_root=workspace_root
        )
    check_unique_workspaces(definitions.values(), workspace_root=workspace_root)
    return definitions
