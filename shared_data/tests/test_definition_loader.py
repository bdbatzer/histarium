from __future__ import annotations

from pathlib import Path

import pytest

pytest.importorskip("yaml")

from shared_data.definition_loader import (  # noqa: E402
    MAX_DEFINITION_BYTES,
    MISSING_FREEZE_TIMEOUT,
    ProjectDefinitionError,
    check_unique_workspaces,
    definition_dirs,
    load_all_project_definitions,
    load_project_definition,
    parse_project_definition,
)

_MINIMAL = """\
name: {name}
workspace: {workspace}
harnesses: [claude-code]
image: histarium-sandbox-{name}:v1
security: {{freeze_timeout_minutes: 60}}
"""


def _write_project(
    defs: Path, workspaces: Path, name: str, workspace: str | None = None, body: str | None = None
) -> None:
    workspace = workspace or name
    (defs / name).mkdir(parents=True, exist_ok=True)
    (defs / name / "sandbox.yaml").write_text(body or _MINIMAL.format(name=name, workspace=workspace))
    (workspaces / workspace).mkdir(parents=True, exist_ok=True)


@pytest.fixture
def roots(tmp_path: Path) -> tuple[Path, Path]:
    defs = tmp_path / "sandboxes"
    workspaces = tmp_path / "workspaces"
    defs.mkdir()
    workspaces.mkdir()
    return defs, workspaces


def test_parse_minimal_definition() -> None:
    definition = parse_project_definition(_MINIMAL.format(name="proj", workspace="proj"))
    assert definition.name == "proj"


@pytest.mark.parametrize("security", [None, "security: {}\n"])
def test_a_definition_without_its_freeze_timeout_fails_with_a_clear_message(security: str | None) -> None:
    text = _MINIMAL.format(name="proj", workspace="proj").replace("security: {freeze_timeout_minutes: 60}\n", "")
    with pytest.raises(ProjectDefinitionError) as raised:
        parse_project_definition(text + (security or ""))
    assert str(raised.value) == MISSING_FREEZE_TIMEOUT
    assert "security.freeze_timeout_minutes is required (there is no default)" in str(raised.value)


def test_parse_rejects_duplicate_keys() -> None:
    text = _MINIMAL.format(name="proj", workspace="proj") + "harnesses: [codex]\n"
    with pytest.raises(ProjectDefinitionError, match="duplicate mapping key"):
        parse_project_definition(text)


def test_parse_rejects_duplicate_nested_keys() -> None:
    text = _MINIMAL.format(name="proj", workspace="proj") + "limits: {pids: 100, pids: 200}\n"
    with pytest.raises(ProjectDefinitionError, match="duplicate mapping key"):
        parse_project_definition(text)


def test_parse_rejects_aliases() -> None:
    text = "a: &x [1, 2]\nb: *x\n"
    with pytest.raises(ProjectDefinitionError, match="aliases"):
        parse_project_definition(text)


def test_parse_rejects_billion_laughs() -> None:
    text = "a: &a [x, x]\nb: &b [*a, *a]\nc: &c [*b, *b]\n"
    with pytest.raises(ProjectDefinitionError):
        parse_project_definition(text)


def test_parse_rejects_python_tags() -> None:
    with pytest.raises(ProjectDefinitionError, match="invalid YAML"):
        parse_project_definition("name: !!python/object/apply:os.system ['true']\n")


def test_parse_rejects_yaml_only_types() -> None:
    text = _MINIMAL.format(name="proj", workspace="proj").replace("image: histarium-sandbox-proj:v1", "image: 2026-11-13")
    with pytest.raises(ProjectDefinitionError, match="not plain"):
        parse_project_definition(text)


def test_parse_rejects_non_mapping_and_oversized() -> None:
    with pytest.raises(ProjectDefinitionError, match="mapping"):
        parse_project_definition("- a\n- b\n")
    with pytest.raises(ProjectDefinitionError, match="exceeds"):
        parse_project_definition("#" * (MAX_DEFINITION_BYTES + 1))


def test_yaml_error_does_not_echo_source_line() -> None:
    text = 'secret_rules:\n  - {name: r, action: block, contains: "hunter2-prod"\n'
    with pytest.raises(ProjectDefinitionError) as excinfo:
        parse_project_definition(text)
    assert "hunter2" not in str(excinfo.value)


def test_validation_error_does_not_echo_secret_literal() -> None:
    text = _MINIMAL.format(name="proj", workspace="proj") + (
        "secret_rules:\n  - {name: r, action: explode, contains: hunter2-prod}\n"
    )
    with pytest.raises(ProjectDefinitionError) as excinfo:
        parse_project_definition(text)
    assert "hunter2" not in str(excinfo.value)


def test_load_project_definition(roots: tuple[Path, Path]) -> None:
    defs, workspaces = roots
    _write_project(defs, workspaces, "proj")
    definition = load_project_definition("proj", definitions_root=defs, workspace_root=workspaces)
    assert definition.workspace == "proj"


@pytest.mark.parametrize("name", ["../proj", "proj/..", "/etc", "PROJ", "", "a" * 33])
def test_load_rejects_unsafe_project_names_before_touching_disk(roots: tuple[Path, Path], name: str) -> None:
    defs, workspaces = roots
    with pytest.raises(ProjectDefinitionError, match="slug"):
        load_project_definition(name, definitions_root=defs, workspace_root=workspaces)


def test_load_rejects_name_mismatch(roots: tuple[Path, Path]) -> None:
    defs, workspaces = roots
    _write_project(defs, workspaces, "proj", body=_MINIMAL.format(name="other", workspace="proj"))
    (workspaces / "proj").mkdir(exist_ok=True)
    with pytest.raises(ProjectDefinitionError, match="does not match"):
        load_project_definition("proj", definitions_root=defs, workspace_root=workspaces)


def test_load_rejects_missing_definition(roots: tuple[Path, Path]) -> None:
    defs, workspaces = roots
    with pytest.raises(ProjectDefinitionError, match="cannot read"):
        load_project_definition("absent", definitions_root=defs, workspace_root=workspaces)


def test_load_rejects_symlinked_workspace(roots: tuple[Path, Path], tmp_path: Path) -> None:
    defs, workspaces = roots
    _write_project(defs, workspaces, "proj", workspace="other")
    (workspaces / "proj-ws").symlink_to(tmp_path)
    (defs / "proj" / "sandbox.yaml").write_text(_MINIMAL.format(name="proj", workspace="proj-ws"))
    with pytest.raises(ProjectDefinitionError, match="symlink"):
        load_project_definition("proj", definitions_root=defs, workspace_root=workspaces)


def test_load_rejects_missing_workspace(roots: tuple[Path, Path]) -> None:
    defs, workspaces = roots
    (defs / "proj").mkdir()
    (defs / "proj" / "sandbox.yaml").write_text(_MINIMAL.format(name="proj", workspace="nowhere"))
    with pytest.raises(ProjectDefinitionError, match="does not exist"):
        load_project_definition("proj", definitions_root=defs, workspace_root=workspaces)


def test_check_unique_workspaces_by_name() -> None:
    a = parse_project_definition(_MINIMAL.format(name="a", workspace="shared"))
    b = parse_project_definition(_MINIMAL.format(name="b", workspace="shared"))
    c = parse_project_definition(_MINIMAL.format(name="c", workspace="c"))
    check_unique_workspaces([a, c])
    with pytest.raises(ProjectDefinitionError, match="share workspace"):
        check_unique_workspaces([a, b, c])


def test_check_unique_workspaces_by_resolved_path(tmp_path: Path) -> None:
    (tmp_path / "real").mkdir()
    (tmp_path / "alias").symlink_to(tmp_path / "real")
    a = parse_project_definition(_MINIMAL.format(name="a", workspace="real"))
    b = parse_project_definition(_MINIMAL.format(name="b", workspace="alias"))
    check_unique_workspaces([a, b])  # names differ, so the lexical check alone passes
    with pytest.raises(ProjectDefinitionError, match="share workspace"):
        check_unique_workspaces([a, b], workspace_root=tmp_path)


def test_load_all_project_definitions(roots: tuple[Path, Path]) -> None:
    defs, workspaces = roots
    _write_project(defs, workspaces, "alpha")
    _write_project(defs, workspaces, "beta")
    (defs / "README").write_text("not a project")
    loaded = load_all_project_definitions(definitions_root=defs, workspace_root=workspaces)
    assert sorted(loaded) == ["alpha", "beta"]


def test_load_all_rejects_shared_workspace(roots: tuple[Path, Path]) -> None:
    defs, workspaces = roots
    _write_project(defs, workspaces, "alpha", workspace="shared")
    _write_project(defs, workspaces, "beta", workspace="shared")
    with pytest.raises(ProjectDefinitionError, match="share workspace"):
        load_all_project_definitions(definitions_root=defs, workspace_root=workspaces)


def test_load_all_rejects_invalid_directory_name(roots: tuple[Path, Path]) -> None:
    defs, workspaces = roots
    _write_project(defs, workspaces, "alpha")
    (defs / "Bad_Name").mkdir()
    with pytest.raises(ProjectDefinitionError, match="slug"):
        load_all_project_definitions(definitions_root=defs, workspace_root=workspaces)


def test_docstring_example_is_valid() -> None:
    import shared_data.definitions as definitions

    doc = definitions.__doc__ or ""
    example = doc.split("```yaml\n", 1)[1].split("```", 1)[0]
    definition = parse_project_definition(example)
    assert definition.name == "fish-finder"
    assert len(definition.secret_rules) == 3 and len(definition.mcp_tools) == 2


def test_hidden_entries_are_not_projects(roots: tuple[Path, Path]) -> None:
    from shared_data.definitions import definition_digest

    defs, workspaces = roots
    _write_project(defs, workspaces, "alpha")
    (defs / ".git" / "objects").mkdir(parents=True)  # the definitions root is kept as a git repository
    (defs / "notes.txt").write_text("not a project")
    assert definition_dirs(defs) == ["alpha"]
    loaded = load_all_project_definitions(definitions_root=defs, workspace_root=workspaces)
    assert list(loaded) == ["alpha"]
    # The digest names the policy, not the file's formatting.
    reformatted = parse_project_definition(b"name: alpha\nharnesses: [claude-code]\nworkspace: alpha\n"
                                           b"image: histarium-sandbox-alpha:v1   # same policy\n"
                                           b"security:\n  freeze_timeout_minutes: 60\n")
    assert definition_digest(reformatted) == definition_digest(loaded["alpha"])
