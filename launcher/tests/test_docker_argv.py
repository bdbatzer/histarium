"""The pure argv builder: every enforced flag is present and nothing in a definition can add to it."""

from __future__ import annotations

import pytest

from histarium_launcher import docker_argv as argvs
from histarium_launcher.docker_argv import ArgvError, ProtectedMount, SandboxMounts, build_run_argv
from shared_data.definition_loader import ProjectDefinitionError, parse_project_definition
from shared_data.definitions import ProjectDefinition

DOCKER = "/usr/bin/docker"
SECCOMP = "/etc/histarium/seccomp.json"
WS = "/srv/histarium/workspaces/demo"
ATT = "/srv/histarium/attachments/demo"
HS = "/srv/histarium/harness-state/demo"
SECRET_SENTINEL = "0123456789abcdef" * 4
IMAGE_ID = "sha256:" + "b" * 64
DIGEST = "c" * 64


def definition(**overrides: str) -> ProjectDefinition:
    fields = {
        "name": "demo",
        "workspace": "demo",
        "harnesses": "[claude-code]",
        "image": "histarium-sandbox-demo:2026-11-13",
        "limits": "{memory_mib: 4096, cpus: 2.5, pids: 512}",
        "security": "{freeze_timeout_minutes: 60}",
    }
    fields.update(overrides)
    return parse_project_definition("".join(f"{key}: {value}\n" for key, value in fields.items()))


def all_protected() -> tuple[ProtectedMount, ...]:
    return (ProtectedMount(source=f"{WS}/.git", target="/workspace/.git", readonly=False),) + tuple(
        ProtectedMount(source=f"{WS}/{rel}", target=f"/workspace/{rel}")
        for rel in (".git/hooks", ".git/config", ".envrc", ".vscode", ".agents", ".agent", "_agents", "_agent")
    )


def build(
    defn: ProjectDefinition | None = None,
    mounts: SandboxMounts | None = None,
    *,
    image_id: str = IMAGE_ID,
    digest: str = DIGEST,
) -> tuple[str, ...]:
    return build_run_argv(
        DOCKER,
        defn or definition(),
        mounts or SandboxMounts(WS, ATT, HS, all_protected()),
        seccomp_profile=SECCOMP,
        image_id=image_id,
        definition_sha256=digest,
    )


def values_of(argv: tuple[str, ...], flag: str) -> list[str]:
    return [value for current, value in zip(argv, argv[1:]) if current == flag]


# ---------------------------------------------------------------------------
# Enforced flags
# ---------------------------------------------------------------------------


def test_command_prefix_and_image_id_last() -> None:
    argv = build()
    assert argv[:4] == (DOCKER, "container", "run", "--detach")
    assert argv[-1] == IMAGE_ID
    assert "histarium-sandbox-demo:2026-11-13" not in argv  # the tag only appears inside a label


@pytest.mark.parametrize(
    ("flag", "value"),
    [
        ("--user", "1000:1000"),
        ("--cap-drop", "ALL"),
        ("--pull", "never"),
        ("--restart", "no"),
        ("--ipc", "private"),
        ("--cgroupns", "private"),
        ("--stop-signal", "SIGTERM"),
        ("--log-driver", "local"),
        ("--name", "histarium-sbx-demo"),
        ("--network", "histarium-sbx-demo"),
        ("--pids-limit", "512"),
        ("--memory", "4096m"),
        ("--memory-swap", "4096m"),
        ("--cpus", "2.5"),
        ("--workdir", "/"),  # never the workspace: the runner runs outside the cage
        ("--env", "HISTARIUM_RUNNER_SECRET"),
    ],
)
def test_enforced_flag_values(flag: str, value: str) -> None:
    assert values_of(build(), flag) == [value]


@pytest.mark.parametrize("flag", ["--read-only", "--init", "--detach", "--no-healthcheck"])
def test_enforced_boolean_flags(flag: str) -> None:
    assert build().count(flag) == 1


def test_security_opts() -> None:
    expected = ["no-new-privileges", f"seccomp={SECCOMP}", "apparmor=histarium-sandbox"]
    assert values_of(build(), "--security-opt") == expected


def test_labels_identify_histarium_sandbox() -> None:
    assert values_of(build(), "--label") == [
        "histarium.sandbox=demo",
        "histarium.role=sandbox",
        f"histarium.workspace={WS}",
        f"histarium.definition-sha256={DIGEST}",
        "histarium.image=histarium-sandbox-demo:2026-11-13",
    ]


def test_logs_are_bounded() -> None:
    assert values_of(build(), "--log-opt") == ["max-size=10m", "max-file=3"]


@pytest.mark.parametrize("bad", ["histarium-sandbox-demo:1", "sha256:abc", "sha256:" + "G" * 64, "", "--privileged"])
def test_image_id_must_be_a_sha256_id(bad: str) -> None:
    with pytest.raises(ArgvError):
        build(image_id=bad)


@pytest.mark.parametrize("bad", ["abc", "C" * 64, "", "x" * 64])
def test_definition_digest_must_be_hex(bad: str) -> None:
    with pytest.raises(ArgvError):
        build(digest=bad)


def test_tmpfs_for_tmp_and_session_home_are_sized() -> None:
    tmpfs = values_of(build(), "--tmpfs")
    assert len(tmpfs) == 2
    assert tmpfs[0].startswith("/tmp:") and "size=512m" in tmpfs[0] and "nosuid" in tmpfs[0]
    assert tmpfs[1].startswith(f"{argvs.SESSION_HOME_PARENT}:")
    assert "size=1g" in tmpfs[1] and "uid=1000" in tmpfs[1] and "gid=1000" in tmpfs[1] and "nodev" in tmpfs[1]


def test_mounts_are_exactly_workspace_attachments_harness_state_and_protected() -> None:
    mounts = values_of(build(), "--mount")
    assert mounts == [
        f"type=bind,source={WS},target=/workspace",
        f"type=bind,source={ATT},target=/attachments,readonly",
        f"type=bind,source={HS},target=/harness-state",
        f"type=bind,source={WS}/.git,target=/workspace/.git",
        f"type=bind,source={WS}/.git/hooks,target=/workspace/.git/hooks,readonly",
        f"type=bind,source={WS}/.git/config,target=/workspace/.git/config,readonly",
        f"type=bind,source={WS}/.envrc,target=/workspace/.envrc,readonly",
        f"type=bind,source={WS}/.vscode,target=/workspace/.vscode,readonly",
        f"type=bind,source={WS}/.agents,target=/workspace/.agents,readonly",
        f"type=bind,source={WS}/.agent,target=/workspace/.agent,readonly",
        f"type=bind,source={WS}/_agents,target=/workspace/_agents,readonly",
        f"type=bind,source={WS}/_agent,target=/workspace/_agent,readonly",
    ]


def test_no_protected_mounts_when_none_given() -> None:
    assert len(values_of(build(mounts=SandboxMounts(WS, ATT, HS)), "--mount")) == 3


def test_checked_mounts_match_argv() -> None:
    expected = argvs.checked_mounts(SandboxMounts(WS, ATT, HS, all_protected()))
    assert expected[0] == ("/workspace", WS, False)
    assert ("/workspace/.git", f"{WS}/.git", False) in expected
    assert ("/workspace/.envrc", f"{WS}/.envrc", True) in expected
    assert len(expected) == len(values_of(build(), "--mount"))


@pytest.mark.parametrize("target", ["/workspace/.git/hooks", "/workspace/.git/config", "/workspace/.envrc"])
def test_only_git_mountpoint_may_be_writable(target: str) -> None:
    mount = ProtectedMount(WS + target.removeprefix("/workspace"), target, readonly=False)
    with pytest.raises(ArgvError, match="only the .git mountpoint"):
        build(mounts=SandboxMounts(WS, ATT, HS, (mount,)))


def test_gitdir_file_mount() -> None:
    mounts = SandboxMounts(WS, ATT, HS, (ProtectedMount(f"{WS}/.git", "/workspace/.git"),))
    assert f"type=bind,source={WS}/.git,target=/workspace/.git,readonly" in values_of(build(mounts=mounts), "--mount")


FORBIDDEN_FLAGS = {
    "--privileged", "--device", "--volume", "-v", "--cap-add", "--pid", "--userns", "--uts", "--net",
    "--volumes-from", "--group-add", "--env-file", "-e", "--add-host", "--publish", "-p", "--publish-all",
    "--cgroup-parent", "--entrypoint", "--runtime", "--sysctl", "--security-opt=seccomp=unconfined",
}  # fmt: skip


def test_no_forbidden_flags_and_only_known_flags() -> None:
    argv = build()
    assert not FORBIDDEN_FLAGS & set(argv)
    assert not any("host" == value for value in values_of(argv, "--network"))
    known = {
        "--detach", "--name", "--label", "--pull", "--user", "--read-only", "--cap-drop", "--security-opt",
        "--init", "--restart", "--ipc", "--pids-limit", "--memory", "--memory-swap", "--cpus", "--network",
        "--tmpfs", "--workdir", "--env", "--mount", "--cgroupns", "--no-healthcheck", "--stop-signal",
        "--log-driver", "--log-opt",
    }  # fmt: skip
    assert {arg for arg in argv[3:] if arg.startswith("-")} == known


def test_secret_value_never_in_argv() -> None:
    argv = build()
    assert all("=" not in value for value in values_of(argv, "--env"))
    assert SECRET_SENTINEL not in " ".join(argv)


def test_git_identity_is_passed_by_name_only() -> None:
    assert argvs.runner_env(definition(), SECRET_SENTINEL) == {"HISTARIUM_RUNNER_SECRET": SECRET_SENTINEL}
    identity = definition(git_identity="{name: Demo Agents, email: agents@example.com}")
    argv = build(identity)
    assert values_of(argv, "--env") == ["HISTARIUM_RUNNER_SECRET", "HISTARIUM_RUNNER_GIT_IDENTITY"]
    assert "agents@example.com" not in " ".join(argv)
    env = argvs.runner_env(identity, SECRET_SENTINEL)
    assert env["HISTARIUM_RUNNER_GIT_IDENTITY"] == '{"name":"Demo Agents","email":"agents@example.com"}'


@pytest.mark.parametrize("value", ["{name: '', email: a@b}", "{name: 'x <y>', email: a@b}", "{name: x, email: nope}",
                                   "{name: x, email: a@b, extra: 1}", "{name: \"a\\nb\", email: a@b}"])
def test_git_identity_is_strict(value: str) -> None:
    with pytest.raises(ProjectDefinitionError):
        definition(git_identity=value)


def test_image_with_digest_reference_is_labelled() -> None:
    image = "histarium-sandbox-demo@sha256:" + "a" * 64
    argv = build(definition(image=image))
    assert f"histarium.image={image}" in values_of(argv, "--label") and argv[-1] == IMAGE_ID


def test_cpus_formatting() -> None:
    assert values_of(build(definition(limits="{cpus: 4}")), "--cpus") == ["4"]
    assert values_of(build(definition(limits="{cpus: 0.25}")), "--cpus") == ["0.25"]


def test_default_limits() -> None:
    argv = build(definition(limits="{}"))
    assert values_of(argv, "--memory") == ["16384m"]
    assert values_of(argv, "--cpus") == ["8"]
    assert values_of(argv, "--pids-limit") == ["1024"]


# ---------------------------------------------------------------------------
# No definition can inject a flag, mount or network
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "extra",
    [
        "privileged: true",
        "volumes: ['/:/host']",
        "mounts: ['/etc:/etc']",
        "network: host",
        "network_mode: host",
        "env: {A: b}",
        "environment: {A: b}",
        "user: root",
        "cap_add: [SYS_ADMIN]",
        "devices: ['/dev/kvm']",
        "security_opt: ['seccomp=unconfined']",
        "command: ['sh']",
        "entrypoint: sh",
        "docker_args: ['--privileged']",
    ],
)
def test_definition_rejects_container_settings(extra: str) -> None:
    text = "name: demo\nworkspace: demo\nharnesses: [claude-code]\nimage: demo:1\n"
    text += "security: {freeze_timeout_minutes: 9}\n"
    text += extra + "\n"
    with pytest.raises(ProjectDefinitionError):
        parse_project_definition(text)


@pytest.mark.parametrize(
    "image",
    [
        "--privileged",
        "'demo --privileged'",
        "'-v/:/host'",
        "registry.example.com/demo:1",
        "localhost/demo:1",
        "localhost:5000/demo",
        "../demo",
        "'demo;rm -rf /'",
        "Demo:1",
        "''",
    ],
)
def test_definition_rejects_unsafe_image(image: str) -> None:
    with pytest.raises(ProjectDefinitionError):
        definition(image=image)


@pytest.mark.parametrize("limits", ["{memory_mib: 0}", "{cpus: 1000}", "{pids: 1}", "{memory_mib: '4096'}"])
def test_definition_rejects_out_of_range_limits(limits: str) -> None:
    with pytest.raises(ProjectDefinitionError):
        definition(limits=limits)


def _unvalidated(**overrides: object) -> ProjectDefinition:
    base = definition()
    return ProjectDefinition.model_construct(**{**base.model_dump(), **overrides})


@pytest.mark.parametrize("image", ["--privileged", "registry.example.com/x:1", "x y", ""])
def test_builder_revalidates_image_even_if_model_bypassed(image: str) -> None:
    with pytest.raises(ArgvError):
        build(_unvalidated(image=image))


@pytest.mark.parametrize("name", ["demo --privileged", "../x", "Demo", "", "a" * 40])
def test_builder_revalidates_name(name: str) -> None:
    with pytest.raises(ArgvError):
        build(_unvalidated(name=name))


def test_builder_requires_project_definition() -> None:
    with pytest.raises(ArgvError):
        build_run_argv(
            DOCKER,
            object(),  # type: ignore[arg-type]
            SandboxMounts(WS, ATT, HS),
            seccomp_profile=SECCOMP,
            image_id=IMAGE_ID,
            definition_sha256=DIGEST,
        )


@pytest.mark.parametrize(
    "source",
    ["relative/ws", "/srv/a,b", '/srv/a"b', "/srv/a\nb", "/srv/../etc", "/srv/a/", "/srv//a", "/srv/a'b"],
)
def test_unsafe_workspace_source_rejected(source: str) -> None:
    with pytest.raises(ArgvError):
        build(mounts=SandboxMounts(source, ATT, HS))


def test_unsafe_harness_state_source_rejected() -> None:
    with pytest.raises(ArgvError, match="harness state source"):
        build(mounts=SandboxMounts(WS, ATT, "/srv/hs,readonly=false"))


def test_unsafe_attachments_source_rejected() -> None:
    with pytest.raises(ArgvError):
        build(mounts=SandboxMounts(WS, "/srv/att,readonly=false", HS))


def test_unsafe_seccomp_path_rejected() -> None:
    with pytest.raises(ArgvError):
        build_run_argv(
            DOCKER,
            definition(),
            SandboxMounts(WS, ATT, HS),
            seccomp_profile="seccomp.json",
            image_id=IMAGE_ID,
            definition_sha256=DIGEST,
        )


@pytest.mark.parametrize(
    "mount",
    [
        ProtectedMount(f"{WS}/.ssh", "/workspace/.ssh"),
        ProtectedMount("/etc", "/workspace/.git/hooks"),
        ProtectedMount(f"{WS}/.vscode", "/workspace/.git/hooks"),
        ProtectedMount("/root/.ssh", "/root/.ssh"),
        ProtectedMount(f"{WS}/.git/hooks", "/etc"),
    ],
)
def test_protected_mount_must_be_known_target_in_workspace(mount: ProtectedMount) -> None:
    with pytest.raises(ArgvError):
        build(mounts=SandboxMounts(WS, ATT, HS, (mount,)))


def test_duplicate_protected_mount_rejected() -> None:
    mount = ProtectedMount(f"{WS}/.envrc", "/workspace/.envrc")
    with pytest.raises(ArgvError):
        build(mounts=SandboxMounts(WS, ATT, HS, (mount, mount)))


# ---------------------------------------------------------------------------
# The other fixed commands
# ---------------------------------------------------------------------------


def test_fixed_commands() -> None:
    assert argvs.inspect_container_argv(DOCKER, "demo") == (DOCKER, "container", "inspect", "histarium-sbx-demo")
    assert argvs.stop_argv(DOCKER, "demo", 10) == (DOCKER, "container", "stop", "--time", "10", "histarium-sbx-demo")
    assert argvs.kill_argv(DOCKER, "demo") == (DOCKER, "container", "kill", "histarium-sbx-demo")
    assert argvs.remove_argv(DOCKER, "demo") == (
        DOCKER, "container", "rm", "--force", "--volumes", "histarium-sbx-demo",
    )  # fmt: skip
    assert argvs.image_inspect_argv(DOCKER, "demo:1") == (DOCKER, "image", "inspect", "demo:1")
    assert argvs.cgroup_version_argv(DOCKER) == (DOCKER, "info", "--format", "{{.CgroupVersion}}")
    assert argvs.list_sandbox_containers_argv(DOCKER)[-2:] == ("--filter", "label=histarium.role=sandbox")
    assert argvs.remove_network_argv(DOCKER, "demo") == (DOCKER, "network", "rm", "histarium-sbx-demo")
    assert argvs.disconnect_network_argv(DOCKER, "demo", "cp") == (
        DOCKER, "network", "disconnect", "histarium-sbx-demo", "cp",
    )  # fmt: skip
    assert argvs.pause_argv(DOCKER, "demo") == (DOCKER, "container", "pause", "histarium-sbx-demo")
    assert argvs.inspect_network_argv(DOCKER, "demo") == (DOCKER, "network", "inspect", "histarium-sbx-demo")
    assert argvs.connect_network_argv(DOCKER, "demo", "histarium-cp") == (
        DOCKER, "network", "connect", "--alias", "control-plane", "histarium-sbx-demo", "histarium-cp",
    )  # fmt: skip


def test_create_network_is_internal_and_labelled() -> None:
    plain = argvs.create_network_argv(DOCKER, "demo", isolated_gateway=False)
    assert plain[:3] == (DOCKER, "network", "create")
    assert "--internal" in plain and "--ipv6=false" in plain and plain[-1] == "histarium-sbx-demo"
    assert values_of(plain, "--label") == ["histarium.sandbox=demo", "histarium.role=sandbox-network"]
    assert "--opt" not in plain
    isolated = argvs.create_network_argv(DOCKER, "demo", isolated_gateway=True)
    assert values_of(isolated, "--opt") == ["com.docker.network.bridge.gateway_mode_ipv4=isolated"]


@pytest.mark.parametrize("bad", ["Demo", "-x", "a/b", "", "x" * 33, "demo --rm"])
def test_every_builder_rejects_bad_slug(bad: str) -> None:
    builders = [
        lambda: argvs.inspect_container_argv(DOCKER, bad),
        lambda: argvs.stop_argv(DOCKER, bad, 10),
        lambda: argvs.kill_argv(DOCKER, bad),
        lambda: argvs.remove_argv(DOCKER, bad),
        lambda: argvs.pause_argv(DOCKER, bad),
        lambda: argvs.inspect_network_argv(DOCKER, bad),
        lambda: argvs.create_network_argv(DOCKER, bad, isolated_gateway=False),
        lambda: argvs.connect_network_argv(DOCKER, bad, "cp"),
    ]
    for builder in builders:
        with pytest.raises(ArgvError):
            builder()


@pytest.mark.parametrize("timeout", [0, -1, 301])
def test_stop_timeout_bounds(timeout: int) -> None:
    with pytest.raises(ArgvError):
        argvs.stop_argv(DOCKER, "demo", timeout)


@pytest.mark.parametrize("cp", ["", "-cp", "cp name", "cp;x"])
def test_connect_rejects_bad_control_plane_name(cp: str) -> None:
    with pytest.raises(ArgvError):
        argvs.connect_network_argv(DOCKER, "demo", cp)


@pytest.mark.parametrize("ids", [[], ["xyz"], ["--all"], ["a" * 65]])
def test_inspect_containers_requires_hex_ids(ids: list[str]) -> None:
    with pytest.raises(ArgvError):
        argvs.inspect_containers_argv(DOCKER, ids)


@pytest.mark.parametrize("image", ["registry.example.com/x:1", "--format", ""])
def test_image_inspect_rejects_unsafe_refs(image: str) -> None:
    with pytest.raises(ArgvError):
        argvs.image_inspect_argv(DOCKER, image)


def test_apparmor_profile_is_forced() -> None:
    assert "apparmor=histarium-sandbox" in values_of(build(), "--security-opt")
