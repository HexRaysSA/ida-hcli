"""`hcli mcp install --repo`: register the server of a plugin bundle without network access."""

from __future__ import annotations

import importlib
import io
import json
import zipfile
from pathlib import Path
from types import SimpleNamespace

import httpx
import pytest
import rich_click as click
from click.testing import CliRunner
from test_mcp_install import make_fake_agent, read_commands
from test_plugin_bundle import _write_bundle

from hcli.lib.ida.python import CantInstallPackagesError

mcp_install = importlib.import_module("hcli.commands.mcp.install")

SERVER = Path("/venv/bin/ida-mcp")
CLAUDE_GET = """ida:
  Scope: {scope}
  Status: - Not checked (folder not trusted; run `claude` here)
  Type: stdio
  Command: {command}
  Args: {args}

To remove this server, run: claude mcp remove ida -s user
"""
USER_SCOPE = "User config (available in all your projects)"
LOCAL_SCOPE = "Local config (private to you in this project)"


@pytest.fixture(autouse=True)
def no_ida_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("IDAUSR", raising=False)
    monkeypatch.delenv("IDAPYTHON_VENV_EXECUTABLE", raising=False)


def json_server(agent: str, command: str, args: list[str]) -> str:
    server = {"command": command, "args": args}
    return json.dumps({"ida": {**server, "source": "user"}} if agent == "copilot" else {"transport": server})


@pytest.mark.parametrize(
    ("command", "scope", "get", "scope_args"),
    [
        ("claude", "global", ["mcp", "get", "ida"], ["--scope", "user"]),
        ("claude", "local", ["mcp", "get", "ida"], ["--scope", "local"]),
        ("codex", "global", ["mcp", "get", "ida", "--json"], []),
        ("copilot", "global", ["mcp", "get", "ida", "--json"], []),
    ],
)
def test_adds_server(tmp_path, command, scope, get, scope_args):
    agent, log_path = make_fake_agent(tmp_path, command, {})
    mcp_install._register_server(agent, scope, SERVER)
    assert read_commands(log_path) == [
        get,
        ["mcp", "add", *scope_args, "ida", "--", str(SERVER), "stdio", f"--agent={command}"],
    ]


def test_passes_ida_environment_to_server(tmp_path, monkeypatch):
    monkeypatch.setenv("IDAUSR", "/home/user/ida usr")
    monkeypatch.setenv("IDAPYTHON_VENV_EXECUTABLE", "/venv/bin/python")
    agent, log_path = make_fake_agent(tmp_path, "codex", {})
    mcp_install._register_server(agent, "global", SERVER)
    assert read_commands(log_path)[-1][:7] == [
        "mcp",
        "add",
        "ida",
        "--env",
        "IDAUSR=/home/user/ida usr",
        "--env",
        "IDAPYTHON_VENV_EXECUTABLE=/venv/bin/python",
    ]


@pytest.mark.parametrize("agent_name", ["claude", "codex", "copilot"])
@pytest.mark.parametrize(
    ("command", "args"),
    [
        (r"C:\old dir\Scripts\ida-mcp.exe", ["stdio"]),
        ("/old/bin/ida-mcp", ["stdio"]),
        ("uvx", ["--exclude-newer=1s", "ida-mcp", "stdio"]),
    ],
)
def test_replaces_own_server(tmp_path, agent_name, command, args):
    responses: dict[tuple[str, ...], str]
    if agent_name == "claude":
        response = CLAUDE_GET.format(scope=USER_SCOPE, command=command, args=" ".join(args))
        responses = {("mcp", "get", "ida"): response}
        remove = ["mcp", "remove", "--scope", "user", "ida"]
    else:
        responses = {("mcp", "get", "ida", "--json"): json_server(agent_name, command, args)}
        remove = ["mcp", "remove", "ida"]
    agent, log_path = make_fake_agent(tmp_path, agent_name, responses)
    mcp_install._register_server(agent, "global", SERVER)
    commands = read_commands(log_path)
    assert commands[1] == remove
    assert commands[2][:2] == ["mcp", "add"]


@pytest.mark.parametrize("agent_name", ["claude", "codex", "copilot"])
def test_keeps_server_of_another_product(tmp_path, agent_name):
    responses = {
        ("mcp", "get", "ida"): CLAUDE_GET.format(scope=USER_SCOPE, command="/bin/other", args="serve"),
        ("mcp", "get", "ida", "--json"): json_server(agent_name, "/bin/other", ["serve"]),
    }
    agent, log_path = make_fake_agent(tmp_path, agent_name, responses)
    with pytest.raises(click.ClickException, match="another MCP server"):
        mcp_install._register_server(agent, "global", SERVER)
    assert len(read_commands(log_path)) == 1


def test_ignores_claude_server_of_another_scope(tmp_path):
    response = CLAUDE_GET.format(scope=LOCAL_SCOPE, command="/bin/other", args="serve")
    agent, log_path = make_fake_agent(tmp_path, "claude", {("mcp", "get", "ida"): response})
    mcp_install._register_server(agent, "global", SERVER)
    assert read_commands(log_path)[1][:4] == ["mcp", "add", "--scope", "user"]


@pytest.mark.parametrize("answer", [True, False])
@pytest.mark.parametrize(
    ("command", "query", "listing", "expected"),
    [
        (
            "claude",
            ("plugin", "list", "--json"),
            json.dumps([{"id": "ida-mcp@HexRaysSA", "scope": "project", "enabled": True}]),
            ["plugin", "disable", "ida-mcp@HexRaysSA", "--scope", "project"],
        ),
        (
            "codex",
            ("plugin", "list", "--json"),
            json.dumps({"installed": [{"pluginId": "ida-mcp@HexRaysSA"}], "available": []}),
            ["plugin", "remove", "ida-mcp@HexRaysSA"],
        ),
        ("copilot", ("plugin", "list"), "Installed plugins:\n  * ida-mcp (v1)\n", ["plugin", "disable", "ida-mcp"]),
    ],
)
def test_offers_to_turn_off_online_plugin(tmp_path, monkeypatch, command, query, listing, expected, answer):
    agent, log_path = make_fake_agent(tmp_path, command, {query: listing})
    monkeypatch.setattr(mcp_install.questionary, "confirm", lambda *a, **k: SimpleNamespace(ask=lambda: answer))
    mcp_install._turn_off_online_plugin(agent)
    assert read_commands(log_path) == [list(query), *([expected] if answer else [])]


@pytest.mark.parametrize(
    ("command", "query", "listing"),
    [
        (
            "claude",
            ("plugin", "list", "--json"),
            json.dumps([{"id": "ida-mcp@HexRaysSA", "scope": "user", "enabled": False}]),
        ),
        (
            "codex",
            ("plugin", "list", "--json"),
            json.dumps({"installed": [], "available": [{"pluginId": "ida-mcp@HexRaysSA"}]}),
        ),
        ("copilot", ("plugin", "list"), "Installed plugins:\n  * ida-mcp (v1) [disabled]\n"),
    ],
)
def test_does_not_ask_about_inactive_online_plugin(tmp_path, command, query, listing):
    agent, log_path = make_fake_agent(tmp_path, command, {query: listing})
    mcp_install._turn_off_online_plugin(agent)
    assert read_commands(log_path) == [list(query)]


@pytest.fixture
def bundle(tmp_path: Path) -> Path:
    path = tmp_path / "bundle"
    path.mkdir()
    (path / "plugin-bundle.json").write_text("{}", encoding="utf-8")
    return path


@pytest.fixture
def offline_machine(monkeypatch: pytest.MonkeyPatch) -> list[object]:
    """Replace the IDA side, and fail when the command looks for uv or git."""

    def fail() -> None:
        raise AssertionError("must not be required")

    repos: list[object] = []
    monkeypatch.setattr(mcp_install, "_require_uv", fail)
    monkeypatch.setattr(mcp_install, "_require_git", fail)
    monkeypatch.setattr(mcp_install, "_install_ida_plugin", lambda ctx, repo: repos.append(repo))
    monkeypatch.setattr(
        mcp_install, "_install_bundle_python_dependencies", lambda repo: repos.append("python dependencies")
    )
    monkeypatch.setattr(mcp_install, "get_python_exe", lambda: Path("python"))
    info = SimpleNamespace(path=SERVER)
    monkeypatch.setattr(mcp_install, "get_script_info", lambda python_exe, name: info)
    return repos


def select(monkeypatch: pytest.MonkeyPatch, *answers: object) -> None:
    remaining = iter(answers)
    monkeypatch.setattr(mcp_install.questionary, "select", lambda *a, **k: SimpleNamespace(ask=lambda: next(remaining)))


def test_installs_from_bundle_without_uv_and_git(tmp_path, monkeypatch, bundle, offline_machine):
    agent, log_path = make_fake_agent(tmp_path, "claude", {})
    monkeypatch.setattr(mcp_install, "_find_agents", lambda: [agent])
    select(monkeypatch, agent, "global")

    result = CliRunner().invoke(mcp_install.install, ["--repo", str(bundle)])

    assert result.exit_code == 0, result.output
    assert offline_machine == [bundle, "python dependencies"]
    assert read_commands(log_path)[-1][:5] == ["mcp", "add", "--scope", "user", "ida"]


def test_prints_server_path_for_other_agents(tmp_path, monkeypatch, bundle, offline_machine):
    agent, log_path = make_fake_agent(tmp_path, "pi", {})
    monkeypatch.setattr(mcp_install, "_find_agents", lambda: [agent])
    select(monkeypatch, agent)
    configs: list[object] = []
    monkeypatch.setattr(mcp_install, "print_json", configs.append)

    result = CliRunner().invoke(mcp_install.install, ["--repo", str(bundle)])

    assert result.exit_code == 0, result.output
    assert configs == [{"mcpServers": {"ida": {"command": str(SERVER), "args": ["stdio"]}}}]
    assert not log_path.exists()


def test_explains_bundle_without_server(monkeypatch, bundle, offline_machine):
    info = SimpleNamespace(name="ida-mcp", path=None, scripts_dirs=(), entry_point=None)
    monkeypatch.setattr(mcp_install, "get_script_info", lambda python_exe, name: info)
    result = CliRunner().invoke(mcp_install.install, ["--repo", str(bundle)])
    assert result.exit_code == 1
    assert "does not contain the MCP server" in result.output


def test_rejects_directory_that_is_not_a_bundle(tmp_path, offline_machine):
    result = CliRunner().invoke(mcp_install.install, ["--repo", str(tmp_path)])
    assert result.exit_code == 2
    assert offline_machine == []


def test_passes_bundle_to_plugin_group(monkeypatch, bundle):
    from hcli.commands.plugin import plugin as plugin_group

    repos = []
    monkeypatch.setattr(mcp_install, "get_installed_plugin_records", list)
    monkeypatch.setattr(plugin_group, "callback", lambda **kwargs: repos.append(kwargs["repo"]))
    monkeypatch.setattr(mcp_install.install_plugin, "callback", lambda **kwargs: None)
    with click.Context(click.Group("mcp"), obj=None) as ctx:
        mcp_install._install_ida_plugin(ctx, bundle)
        mcp_install._install_ida_plugin(ctx)
    assert repos == [str(bundle), None]


@pytest.fixture
def server_bundle(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """A bundle whose plugin depends on the server, for the IDA that `IDAEnvironment` reports."""
    metadata = {
        "IDAMetadataDescriptorVersion": 1,
        "plugin": {
            "name": "ida-mcp",
            "version": "2.0.0",
            "entryPoint": "plugin.py",
            "description": "Test plugin",
            "authors": [{"name": "Test", "email": "test@example.com"}],
            "urls": {"repository": "https://github.com/HexRaysSA/ida-mcp"},
            "pythonDependencies": ["ida-nexus>=1.0", "ida-mcp>=2.0.0"],
        },
    }
    archive = io.BytesIO()
    with zipfile.ZipFile(archive, "w") as zf:
        zf.writestr("ida-plugin.json", json.dumps(metadata))
        zf.writestr("plugin.py", "# entry point\n")
    env = SimpleNamespace(platform="linux-x86_64", ida_version="9.5", python_version="3.12.1")
    monkeypatch.setattr(mcp_install, "IDAEnvironment", SimpleNamespace(from_current=lambda: env))
    return _write_bundle(tmp_path, plugin_zips={"ida-mcp.zip": archive.getvalue()}, form="dir")


def test_installs_python_dependencies_from_bundle(monkeypatch, server_bundle):
    calls = []

    def install(dependencies, ctx):
        (wheels,) = ctx.options.pip_options.find_links
        calls.append((dependencies, ctx.options.pip_options.offline, [p.name for p in Path(wheels).iterdir()]))

    monkeypatch.setattr(mcp_install, "install_python_dependencies", install)
    mcp_install._install_bundle_python_dependencies(server_bundle)
    assert calls == [(["ida-nexus>=1.0", "ida-mcp>=2.0.0"], True, ["placeholder.whl"])]


def test_reports_server_that_pip_cannot_install(monkeypatch, server_bundle):
    def install(dependencies, ctx):
        raise CantInstallPackagesError("conflicting dependencies")

    monkeypatch.setattr(mcp_install, "install_python_dependencies", install)
    with pytest.raises(click.ClickException, match="conflicting dependencies"):
        mcp_install._install_bundle_python_dependencies(server_bundle)


@pytest.mark.parametrize(
    ("error", "hint"),
    [(httpx.ConnectError("offline"), True), (httpx.ConnectTimeout("offline"), True), (ValueError("other"), False)],
)
def test_suggests_bundle_when_network_is_unavailable(monkeypatch, error, hint):
    def fail(ctx, repo):
        try:
            raise error
        except type(error):
            raise click.Abort()

    monkeypatch.setattr(mcp_install, "_install_ida_plugin", fail)
    result = CliRunner().invoke(mcp_install.install, [])
    assert result.exit_code == 1
    assert ("--repo" in result.output) is hint
