from __future__ import annotations

import importlib
import json
import os
import sys
from pathlib import Path
from unittest.mock import Mock

import pytest
import questionary

from hcli.commands.mcp.install import Agent, Scope, _find_agents, _install_agent, _install_ida_plugin


def make_fake_agent(
    tmp_path: Path,
    command: str,
    responses: dict[tuple[str, ...], str],
    *,
    command_shim: bool = False,
) -> tuple[Agent, Path]:
    log_path = tmp_path / f"{command}.log"
    script_path = tmp_path / f"{command}_fake.py"
    script_path.write_text(
        "\n".join(
            [
                "import json",
                "import sys",
                "from pathlib import Path",
                f"responses = {responses!r}",
                "args = tuple(sys.argv[1:])",
                f"with Path({str(log_path)!r}).open('a', encoding='utf-8') as f:",
                "    f.write(json.dumps(args) + '\\n')",
                "sys.stdout.write(responses.get(args, ''))",
            ]
        ),
        encoding="utf-8",
    )

    if os.name == "nt":
        executable = tmp_path / f"{command}.cmd"
        executable.write_text(f'@echo off\n"{sys.executable}" "{script_path}" %*\n', encoding="utf-8")
    else:
        suffix = ".cmd" if command_shim else ""
        executable = tmp_path / f"{command}{suffix}"
        executable.write_text(f"#!{sys.executable}\n{script_path.read_text(encoding='utf-8')}", encoding="utf-8")
        executable.chmod(0o755)

    names = {
        "claude": ("Claude Code", True),
        "codex": ("Codex CLI", False),
        "copilot": ("GitHub Copilot CLI", False),
        "agy": ("Antigravity", False),
        "pi": ("Pi", True),
        "omp": ("Oh My Pi", True),
        "opencode": ("OpenCode", False),
    }
    name, supports_local = names[command]
    return Agent(command, name, str(executable), supports_local), log_path


def read_commands(log_path: Path) -> list[list[str]]:
    return [json.loads(line) for line in log_path.read_text(encoding="utf-8").splitlines()]


def test_find_agents_detects_windows_command_shims(tmp_path: Path) -> None:
    claude, _ = make_fake_agent(tmp_path, "claude", {}, command_shim=True)
    pi, _ = make_fake_agent(tmp_path, "pi", {})
    previous_path = os.environ.get("PATH")
    os.environ["PATH"] = str(tmp_path)
    try:
        found = _find_agents()
    finally:
        if previous_path is None:
            del os.environ["PATH"]
        else:
            os.environ["PATH"] = previous_path

    assert [item.command for item in found] == ["claude", "pi"]
    assert Path(found[0].executable).samefile(claude.executable)
    assert Path(found[1].executable).samefile(pi.executable)


def test_claude_updates_existing_scoped_install(tmp_path: Path) -> None:
    agent, log_path = make_fake_agent(
        tmp_path,
        "claude",
        {("plugin", "list", "--json"): json.dumps([{"id": "ida-mcp@HexRaysSA", "scope": "project"}])},
        command_shim=True,
    )

    _install_agent(agent, "local")

    assert read_commands(log_path) == [
        ["plugin", "list", "--json"],
        ["plugin", "update", "ida-mcp@HexRaysSA", "--scope", "project", "--yes"],
    ]


def test_codex_adds_marketplace_then_installs(tmp_path: Path) -> None:
    agent, log_path = make_fake_agent(
        tmp_path,
        "codex",
        {
            ("plugin", "list", "--json"): "{}",
            ("plugin", "marketplace", "list", "--json"): "{}",
        },
    )

    _install_agent(agent, "global")

    assert read_commands(log_path) == [
        ["plugin", "list", "--json"],
        ["plugin", "marketplace", "list", "--json"],
        ["plugin", "marketplace", "add", "HexRaysSA/codex-marketplace"],
        ["plugin", "add", "ida-mcp@HexRaysSA"],
    ]


def test_copilot_adds_marketplace_then_installs(tmp_path: Path) -> None:
    agent, log_path = make_fake_agent(
        tmp_path,
        "copilot",
        {
            ("plugin", "list"): "No plugins installed.\n",
            ("plugin", "marketplace", "list"): (
                "Included with GitHub Copilot:\n  ◆ copilot-plugins (GitHub: github/copilot-plugins)\n"
            ),
        },
    )

    _install_agent(agent, "global")

    assert read_commands(log_path) == [
        ["plugin", "list"],
        ["plugin", "marketplace", "list"],
        ["plugin", "marketplace", "add", "HexRaysSA/copilot-marketplace"],
        ["plugin", "install", "ida-mcp@HexRaysSA"],
    ]


def test_copilot_updates_existing_marketplace_then_installs(tmp_path: Path) -> None:
    agent, log_path = make_fake_agent(
        tmp_path,
        "copilot",
        {
            ("plugin", "list"): "No plugins installed.\n",
            ("plugin", "marketplace", "list"): (
                "Included with GitHub Copilot:\n  ◆ HexRaysSA (GitHub: HexRaysSA/copilot-marketplace)\n"
            ),
        },
    )

    _install_agent(agent, "global")

    assert read_commands(log_path) == [
        ["plugin", "list"],
        ["plugin", "marketplace", "list"],
        ["plugin", "marketplace", "update", "HexRaysSA"],
        ["plugin", "install", "ida-mcp@HexRaysSA"],
    ]


def test_copilot_updates_existing_plugin_and_marketplace(tmp_path: Path) -> None:
    agent, log_path = make_fake_agent(
        tmp_path,
        "copilot",
        {
            ("plugin", "list"): "Installed plugins:\n  • ida-mcp (v0.8.1)\n",
        },
    )

    _install_agent(agent, "global")

    assert read_commands(log_path) == [
        ["plugin", "list"],
        ["plugin", "marketplace", "update", "HexRaysSA"],
        ["plugin", "update", "ida-mcp"],
    ]


def test_agy_installs_plugin_from_github(tmp_path: Path) -> None:
    agent, log_path = make_fake_agent(tmp_path, "agy", {})

    _install_agent(agent, "global")

    assert read_commands(log_path) == [
        ["plugin", "install", "https://github.com/HexRaysSA/ida-mcp"],
    ]


@pytest.mark.parametrize(
    ("scope", "listing", "expected"),
    [
        (
            "local",
            "Project packages:\n  git:github.com/HexRaysSA/ida-mcp@latest\n",
            ["update", "--extension", "git:github.com/HexRaysSA/ida-mcp@latest"],
        ),
        (
            "global",
            "User packages:\n",
            ["install", "git:github.com/HexRaysSA/ida-mcp@latest"],
        ),
        (
            "local",
            "User packages:\n",
            ["install", "git:github.com/HexRaysSA/ida-mcp@latest", "--local"],
        ),
    ],
)
def test_pi_installs_or_updates_selected_scope(
    tmp_path: Path,
    scope: Scope,
    listing: str,
    expected: list[str],
) -> None:
    agent, log_path = make_fake_agent(tmp_path, "pi", {("list", "--no-approve"): listing})

    _install_agent(agent, scope)

    assert read_commands(log_path) == [["list", "--no-approve"], expected]


def test_omp_updates_existing_local_plugin(tmp_path: Path) -> None:
    agent, log_path = make_fake_agent(
        tmp_path,
        "omp",
        {("plugin", "list", "--json", "--scope", "project"): json.dumps({"npm": [{"name": "ida-mcp"}]})},
    )

    _install_agent(agent, "local")

    assert read_commands(log_path) == [
        ["plugin", "list", "--json", "--scope", "project"],
        ["plugin", "upgrade", "ida-mcp", "--scope", "project"],
    ]


@pytest.mark.parametrize("installed", [False, True])
def test_opencode_install_uses_github_release_branch(
    tmp_path: Path, installed: bool, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("IDAPYTHON_VENV_EXECUTABLE", raising=False)
    source = "github:HexRaysSA/ida-mcp#latest"
    listing = f"ID       VERSION  SOURCE\nida-mcp  1.0.0    {source}\n" if installed else "No plugins found\n"
    agent, log_path = make_fake_agent(tmp_path, "opencode", {("plugin", "list"): listing})
    _install_agent(agent, "global")
    assert read_commands(log_path) == [["plugin", "list"], ["plugin", "update" if installed else "add", source]]


@pytest.mark.parametrize("configured", ["", "/old/ida/venv/bin/python"])
def test_opencode_configures_ida_python(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, configured: str) -> None:
    python_exe = str(tmp_path / "IDA Python" / "python")
    monkeypatch.setenv("IDAPYTHON_VENV_EXECUTABLE", python_exe)
    confirm = Mock(return_value=Mock(ask=Mock(return_value=True)))
    monkeypatch.setattr(questionary, "confirm", confirm)
    agent, log_path = make_fake_agent(
        tmp_path,
        "opencode",
        {("service", "get", "env", "IDAPYTHON_VENV_EXECUTABLE"): configured},
    )

    _install_agent(agent, "global")

    confirm.assert_called_once()
    assert read_commands(log_path) == [
        ["plugin", "list"],
        ["plugin", "add", "github:HexRaysSA/ida-mcp#latest"],
        ["service", "get", "env", "IDAPYTHON_VENV_EXECUTABLE"],
        ["service", "set", "env", "IDAPYTHON_VENV_EXECUTABLE", python_exe],
    ]


@pytest.mark.parametrize("already_configured", [False, True])
def test_opencode_preserves_running_service(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, already_configured: bool
) -> None:
    python_exe = str(tmp_path / "venv" / "python")
    monkeypatch.setenv("IDAPYTHON_VENV_EXECUTABLE", python_exe)
    confirm = Mock(return_value=Mock(ask=Mock(return_value=False)))
    monkeypatch.setattr(questionary, "confirm", confirm)
    agent, log_path = make_fake_agent(
        tmp_path,
        "opencode",
        {("service", "get", "env", "IDAPYTHON_VENV_EXECUTABLE"): python_exe if already_configured else ""},
    )

    _install_agent(agent, "global")

    assert confirm.call_count == (0 if already_configured else 1)
    assert read_commands(log_path) == [
        ["plugin", "list"],
        ["plugin", "add", "github:HexRaysSA/ida-mcp#latest"],
        ["service", "get", "env", "IDAPYTHON_VENV_EXECUTABLE"],
    ]


def test_ida_plugin_install_upgrades_when_already_installed(monkeypatch: pytest.MonkeyPatch) -> None:
    """Re-running `hcli mcp install` must upgrade the plugin, not abort on it.

    The qualified `ida-mcp@<url>` reference resolves through the state the
    `plugin` group builds, so that group must run first and share its `obj`.
    """
    import rich_click as click

    from hcli.commands.mcp.install import install_plugin
    from hcli.commands.plugin import plugin as plugin_group

    calls: list[dict[str, object]] = []
    group_obj_ids: list[int] = []

    def fake_group(ctx: click.Context, **kwargs: object) -> None:
        ctx.obj["plugin_repo"] = object()
        group_obj_ids.append(id(ctx.obj))

    def fake_install(ctx: click.Context, **kwargs: object) -> None:
        assert "plugin_repo" in ctx.obj
        assert id(ctx.obj) in group_obj_ids
        calls.append(kwargs)

    monkeypatch.setattr(importlib.import_module("hcli.commands.mcp.install"), "get_installed_plugin_records", list)
    monkeypatch.setattr(plugin_group, "callback", click.pass_context(fake_group))
    monkeypatch.setattr(install_plugin, "callback", click.pass_context(fake_install))

    with click.Context(click.Group("mcp"), obj=None) as ctx:
        _install_ida_plugin(ctx)

    assert len(calls) == 1
    assert calls[0]["upgrade"] is True
    assert calls[0]["plugin"] == "ida-mcp@https://github.com/HexRaysSA/ida-mcp"
