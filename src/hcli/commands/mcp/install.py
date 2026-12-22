"""Interactive IDA MCP installer."""

from __future__ import annotations

import json
import logging
import os
import shutil
import subprocess
import tempfile
from collections.abc import Generator
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path, PureWindowsPath
from typing import Any, Literal

import httpx
import questionary
import rich_click as click
from rich.markup import escape

from hcli.commands.ida.python._common import get_python_exe
from hcli.commands.plugin.install import install_plugin
from hcli.lib.console import console, print_json, stderr_console
from hcli.lib.constants import cli
from hcli.lib.ida.plugin import get_metadata_from_plugin_archive, get_python_dependencies_from_plugin_archive
from hcli.lib.ida.plugin.components import walk_component_tree_from_directory
from hcli.lib.ida.plugin.context import IDAEnvironment, InstallContext
from hcli.lib.ida.plugin.exceptions import PluginInstallationError, PluginInUseError
from hcli.lib.ida.plugin.install import (
    _remove_editable_pth_file,
    find_installed_plugin_in,
    get_installed_plugin_records,
    install_python_dependencies,
    is_file_in_use_error,
)
from hcli.lib.ida.plugin.repo.bundle import PluginBundleRepo, is_plugin_bundle
from hcli.lib.ida.plugin.resolve import get_requirements
from hcli.lib.ida.python import (
    CantInstallPackagesError,
    ProbeError,
    PythonNotFoundError,
    get_script_info,
    render_script_not_found,
)
from hcli.lib.ida.python.environment import get_system

logger = logging.getLogger(__name__)

PLUGIN_ID = "ida-mcp@HexRaysSA"
SERVER_NAME = "ida"
# Agents whose `mcp` command adds a server to their configuration.
REGISTRATION_AGENTS = ("claude", "codex", "copilot")


Scope = Literal["local", "global"]


@dataclass(frozen=True)
class Agent:
    command: str
    name: str
    executable: str
    supports_local: bool


@dataclass(frozen=True)
class AgentDefinition:
    name: str
    supports_local: bool
    aliases: tuple[str, ...] = ()


def _require_uv() -> None:
    """Every integration runs the server through uv, so a missing uv fails later and less clearly."""
    if shutil.which("uv") and shutil.which("uvx"):
        return
    install_command = {
        "windows": 'powershell -ExecutionPolicy ByPass -c "irm https://astral.sh/uv/install.ps1 | iex"',
        "mac": "curl -LsSf https://astral.sh/uv/install.sh | sh",
        "linux": "curl -LsSf https://astral.sh/uv/install.sh | sh",
    }[get_system()]
    raise click.ClickException(
        "uv is required to run the IDA MCP server, but it is not on PATH.\n\n"
        f"    {install_command}\n\n"
        f"Documentation: https://docs.astral.sh/uv/#installation"
    )


def _is_git_available() -> bool:
    """Probe with `git --version` rather than PATH alone.

    macOS ships a `/usr/bin/git` stub that exists whether or not the Command Line
    Tools are installed, so `shutil.which` alone reports a git that cannot run.
    Invoking the stub opens an installer dialog and waits on it, hence the timeout.
    """
    if shutil.which("git") is None:
        return False
    try:
        result = subprocess.run(["git", "--version"], capture_output=True, timeout=10, check=False)
    except (OSError, subprocess.TimeoutExpired):
        return False
    return result.returncode == 0


def _require_git() -> None:
    """The agent CLIs clone their marketplaces and extensions; the mcp.json path does not."""
    if _is_git_available():
        return
    install_instructions = {
        "mac": (
            "Option 1 - Xcode Command Line Tools (no extra software needed):\n"
            "    xcode-select --install\n"
            "  A dialog appears; click Install and wait for it to finish.\n"
            "\n"
            "Option 2 - Homebrew (newer git, easier to update):\n"
            "    brew install git"
        ),
        "linux": (
            "Install it with your package manager:\n"
            "    Debian / Ubuntu / Mint    sudo apt update && sudo apt install git\n"
            "    Fedora / RHEL / Rocky     sudo dnf install git\n"
            "    Arch / Manjaro            sudo pacman -S git\n"
            "    openSUSE                  sudo zypper install git\n"
            "    Alpine                    sudo apk add git"
        ),
        "windows": (
            "Option 1 - winget (built into Windows 10 1709+ and Windows 11):\n"
            "    winget install --id Git.Git -e --source winget\n"
            "\n"
            "Option 2 - the installer at https://git-scm.com/download/win\n"
            '  On the PATH screen, keep "Git from the command line and also from 3rd-party software".\n'
            "\n"
            "Other package managers:\n"
            "    choco install git\n"
            "    scoop install git\n"
            "\n"
            "Close and reopen your terminal afterwards - PATH changes do not reach shells that are already running."
        ),
    }[get_system()]
    raise click.ClickException(
        "git is required to install agent integrations, but it is not available.\n\n"
        f"{install_instructions}\n\n"
        f"Then verify with `git --version`. See https://git-scm.com for more."
    )


_AGENT_DEFINITIONS = {
    "claude": AgentDefinition(name="Claude Code", supports_local=True),
    "codex": AgentDefinition(name="Codex CLI", supports_local=False),
    "copilot": AgentDefinition(name="GitHub Copilot CLI", supports_local=False),
    "agy": AgentDefinition(name="Antigravity", supports_local=False),
    "pi": AgentDefinition(name="Pi", supports_local=True),
    "omp": AgentDefinition(name="Oh My Pi", supports_local=True),
    "opencode": AgentDefinition(name="OpenCode", supports_local=False, aliases=("opencode-cli",)),
}


def _find_command(command: str) -> str | None:
    """Resolve regular executables and Windows command shims."""
    return shutil.which(command) or shutil.which(f"{command}.cmd")


def _find_agents() -> list[Agent]:
    agents: list[Agent] = []
    for command, definition in _AGENT_DEFINITIONS.items():
        executable = next(
            (found for name in (command, *definition.aliases) if (found := _find_command(name))),
            None,
        )
        if executable is not None:
            agents.append(
                Agent(
                    command=command,
                    name=definition.name,
                    executable=executable,
                    supports_local=definition.supports_local,
                )
            )
    return agents


def _run(agent: Agent, args: list[str], *, capture: bool = False) -> subprocess.CompletedProcess[str]:
    try:
        return subprocess.run(
            [agent.executable, *args],
            check=False,
            capture_output=capture,
            text=True,
            encoding="utf-8" if capture else None,
            errors="replace" if capture else None,
        )
    except OSError as exc:
        raise click.ClickException(f"could not start {agent.command}: {exc}") from exc


def _run_checked(agent: Agent, args: list[str]) -> None:
    command = " ".join([Path(agent.executable).stem, *args])
    console.print(f"[dim]> {escape(command)}[/dim]")
    result = _run(agent, args)
    if result.returncode != 0:
        raise click.ClickException(f"{agent.command} exited with status {result.returncode}")


def _query_json(agent: Agent, args: list[str]) -> Any | None:
    result = _run(agent, args, capture=True)
    if result.returncode != 0:
        return None
    try:
        return json.loads(result.stdout)
    except (json.JSONDecodeError, TypeError):
        return None


def _query_text(agent: Agent, args: list[str]) -> str | None:
    result = _run(agent, args, capture=True)
    return result.stdout if result.returncode == 0 else None


def _has_named_line(value: str | None, name: str) -> bool:
    """Find an exact item name in a human-readable CLI listing."""
    if value is None:
        return False
    expected = name.casefold()
    for line in value.splitlines():
        normalized = line.strip().lstrip("•◆*-").strip()
        listed_name = normalized.split(maxsplit=1)[0] if normalized else ""
        if listed_name.casefold() == expected:
            return True
    return False


def _has_named_item(value: Any, name: str) -> bool:
    """Find an exact name/id in a JSON result without depending on CLI schema details."""
    if isinstance(value, dict):
        for key, item in value.items():
            if key in {"id", "name", "pluginId"} and isinstance(item, str) and item.casefold() == name.casefold():
                return True
            if _has_named_item(item, name):
                return True
    elif isinstance(value, list):
        return any(_has_named_item(item, name) for item in value)
    return False


def _is_claude_installed(agent: Agent, scope: Scope) -> bool:
    value = _query_json(agent, ["plugin", "list", "--json"])
    expected_scope = "project" if scope == "local" else "user"
    if not isinstance(value, list):
        return False
    return any(
        isinstance(item, dict)
        and str(item.get("id", "")).casefold() == PLUGIN_ID.casefold()
        and item.get("scope") == expected_scope
        for item in value
    )


def _has_claude_marketplace(agent: Agent) -> bool:
    value = _query_json(agent, ["plugin", "marketplace", "list", "--json"])
    return _has_named_item(value, "HexRaysSA")


def _install_claude(agent: Agent, scope: Scope) -> None:
    cli_scope = "project" if scope == "local" else "user"
    if _is_claude_installed(agent, scope):
        _run_checked(agent, ["plugin", "update", PLUGIN_ID, "--scope", cli_scope, "--yes"])
        return
    if not _has_claude_marketplace(agent):
        _run_checked(agent, ["plugin", "marketplace", "add", "HexRaysSA/claude-marketplace", "--scope", cli_scope])
    _run_checked(agent, ["plugin", "install", PLUGIN_ID, "--scope", cli_scope, "--yes"])


def _is_codex_installed(agent: Agent) -> bool:
    value = _query_json(agent, ["plugin", "list", "--json"])
    return _has_named_item(value, PLUGIN_ID)


def _has_codex_marketplace(agent: Agent) -> bool:
    value = _query_json(agent, ["plugin", "marketplace", "list", "--json"])
    return _has_named_item(value, "HexRaysSA")


def _install_codex(agent: Agent) -> None:
    if _is_codex_installed(agent):
        _run_checked(agent, ["plugin", "marketplace", "upgrade", "HexRaysSA"])
        return
    if _has_codex_marketplace(agent):
        _run_checked(agent, ["plugin", "marketplace", "upgrade", "HexRaysSA"])
    else:
        _run_checked(agent, ["plugin", "marketplace", "add", "HexRaysSA/codex-marketplace"])
    _run_checked(agent, ["plugin", "add", PLUGIN_ID])


def _is_copilot_installed(agent: Agent) -> bool:
    return _has_named_line(_query_text(agent, ["plugin", "list"]), "ida-mcp")


def _has_copilot_marketplace(agent: Agent) -> bool:
    return _has_named_line(
        _query_text(agent, ["plugin", "marketplace", "list"]),
        "HexRaysSA",
    )


def _install_copilot(agent: Agent) -> None:
    if _is_copilot_installed(agent):
        _run_checked(agent, ["plugin", "marketplace", "update", "HexRaysSA"])
        _run_checked(agent, ["plugin", "update", "ida-mcp"])
        return
    if _has_copilot_marketplace(agent):
        _run_checked(agent, ["plugin", "marketplace", "update", "HexRaysSA"])
    else:
        _run_checked(agent, ["plugin", "marketplace", "add", "HexRaysSA/copilot-marketplace"])
    _run_checked(agent, ["plugin", "install", PLUGIN_ID])


def _is_pi_installed(agent: Agent, scope: Scope) -> bool:
    result = _run(agent, ["list", "--no-approve"], capture=True)
    if result.returncode != 0:
        return False

    current_scope: Scope | None = None
    for line in result.stdout.splitlines():
        heading = line.strip().casefold()
        if heading == "user packages:":
            current_scope = "global"
        elif heading in {"project packages:", "local packages:"}:
            current_scope = "local"
        elif current_scope == scope and "hexrayssa/ida-mcp" in heading:
            return True
    return False


def _install_pi(agent: Agent, scope: Scope) -> None:
    pi_source = "git:github.com/HexRaysSA/ida-mcp@latest"
    if _is_pi_installed(agent, scope):
        _run_checked(agent, ["update", "--extension", pi_source])
        return
    args = ["install", pi_source]
    if scope == "local":
        args.append("--local")
    _run_checked(agent, args)


def _is_omp_installed(agent: Agent, scope: Scope) -> bool:
    cli_scope = "project" if scope == "local" else "user"
    value = _query_json(agent, ["plugin", "list", "--json", "--scope", cli_scope])
    return _has_named_item(value, "ida-mcp")


def _install_omp(agent: Agent, scope: Scope) -> None:
    cli_scope = "project" if scope == "local" else "user"
    if _is_omp_installed(agent, scope):
        _run_checked(agent, ["plugin", "upgrade", "ida-mcp", "--scope", cli_scope])
        return
    _run_checked(agent, ["plugin", "install", "github:HexRaysSA/ida-mcp#latest", "--scope", cli_scope])


def _install_agy(agent: Agent) -> None:
    _run_checked(agent, ["plugin", "install", "https://github.com/HexRaysSA/ida-mcp"])


def _install_opencode(agent: Agent) -> None:
    source = "github:HexRaysSA/ida-mcp#latest"
    listing = _query_text(agent, ["plugin", "list"]) or ""
    # Columns are ID, VERSION, SOURCE. Only update the configured release source.
    installed = any(line.split()[-1:] == [source] for line in listing.splitlines())
    _run_checked(agent, ["plugin", "update" if installed else "add", source])


def _install_agent(agent: Agent, scope: Scope) -> None:
    if agent.command == "claude":
        _install_claude(agent, scope)
    elif agent.command == "codex":
        _install_codex(agent)
    elif agent.command == "copilot":
        _install_copilot(agent)
    elif agent.command == "agy":
        _install_agy(agent)
    elif agent.command == "pi":
        _install_pi(agent, scope)
    elif agent.command == "omp":
        _install_omp(agent, scope)
    elif agent.command == "opencode":
        _install_opencode(agent)
    else:  # pragma: no cover - Agent instances are built from the fixed definitions above.
        raise click.ClickException(f"unsupported agent: {agent.name}")


def _install_bundle_python_dependencies(repo: Path) -> None:
    """Install the Python dependencies of the bundled plugin, including the MCP server.

    `plugin install` skips them when the plugin itself is up to date, but IDA's
    Python can still lack them, for example after a change of its environment.

    Raises:
        click.ClickException: when pip cannot install them, for example because the
            installed plugin needs a newer server than the bundle has.
    """
    from hcli.commands.plugin import resolve_bundle_install_context

    bundle = PluginBundleRepo(repo)
    try:
        env = IDAEnvironment.from_current()
        name, archive = bundle.fetch_compatible_plugin_from_spec("ida-mcp", env.platform, env.ida_version)
        _, metadata = get_metadata_from_plugin_archive(archive, name)
        dependencies = get_python_dependencies_from_plugin_archive(archive, metadata)
        with resolve_bundle_install_context(bundle, InstallContext(env=env), name) as install_ctx:
            install_python_dependencies(dependencies, install_ctx)
    except (CantInstallPackagesError, PluginInstallationError, PythonNotFoundError) as e:
        raise click.ClickException(f"Could not install the MCP server from the plugin bundle: {e}") from e
    finally:
        bundle.close()


def _find_installed_server() -> Path:
    """Find the `ida-mcp` script that the plugin bundle installed into IDA's Python.

    Raises:
        click.ClickException: when the script is not installed.
    """
    try:
        info = get_script_info(get_python_exe(), "ida-mcp")
    except ProbeError as e:
        raise click.ClickException(str(e)) from e
    if info.path is None:
        raise click.ClickException(
            f"{render_script_not_found(info)}\n\n"
            "The plugin bundle does not contain the MCP server. "
            "Use the ida-mcp-offline archive of an ida-mcp release."
        )
    return info.path


def _get_server_environment() -> dict[str, str]:
    """Variables that the server needs to find the IDA setup that the bundle was installed into.

    Agents do not pass their whole environment to MCP servers.
    """
    names = ("IDAUSR", "IDAPYTHON_VENV_EXECUTABLE")
    return {name: value for name in names if (value := os.environ.get(name))}


@dataclass(frozen=True)
class RegisteredServer:
    command: str
    args: tuple[str, ...]

    @property
    def is_ida_mcp(self) -> bool:
        # PureWindowsPath splits at both separators.
        return PureWindowsPath(self.command).stem.casefold() == "ida-mcp" or "ida-mcp" in self.args


def _find_registered_server(agent: Agent, scope: Scope) -> RegisteredServer | None:
    """Find the server that the agent's own configuration has under our name."""
    if agent.command == "claude":
        fields: dict[str, str] = {}
        for line in (_query_text(agent, ["mcp", "get", SERVER_NAME]) or "").splitlines():
            key, separator, value = line.strip().partition(": ")
            if separator:
                fields.setdefault(key, value)
        # Claude shows the server of the narrowest scope only.
        if not fields.get("Scope", "").startswith("Local" if scope == "local" else "User"):
            return None
        return RegisteredServer(fields.get("Command", ""), tuple(fields.get("Args", "").split()))

    document = _query_json(agent, ["mcp", "get", SERVER_NAME, "--json"])
    if not isinstance(document, dict):
        return None
    if agent.command == "copilot":
        server = document.get(SERVER_NAME)
        if not isinstance(server, dict) or server.get("source") != "user":
            return None
    else:
        server = document.get("transport")
        if not isinstance(server, dict):
            return None
    # A remote server has no command.
    return RegisteredServer(str(server.get("command", "")), tuple(map(str, server.get("args") or ())))


def _get_online_plugin_removal(agent: Agent) -> list[str] | None:
    """Get the command that turns off the agent plugin, which starts its own server."""
    if agent.command == "claude":
        value = _query_json(agent, ["plugin", "list", "--json"])
        for item in value if isinstance(value, list) else []:
            if isinstance(item, dict) and item.get("id") == PLUGIN_ID and item.get("enabled"):
                return ["plugin", "disable", PLUGIN_ID, "--scope", str(item.get("scope", "user"))]
    elif agent.command == "codex":
        value = _query_json(agent, ["plugin", "list", "--json"])
        if isinstance(value, dict) and _has_named_item(value.get("installed"), PLUGIN_ID):
            return ["plugin", "remove", PLUGIN_ID]
    elif agent.command == "copilot":
        listing = _query_text(agent, ["plugin", "list"]) or ""
        enabled = "\n".join(line for line in listing.splitlines() if "[disabled]" not in line)
        if _has_named_line(enabled, "ida-mcp"):
            return ["plugin", "disable", "ida-mcp"]
    return None


def _turn_off_online_plugin(agent: Agent) -> None:
    args = _get_online_plugin_removal(agent)
    if args is None:
        return
    action = args[1]
    confirmed = questionary.confirm(
        f"{agent.name} already has the IDA MCP plugin, which would run a second server. {action.capitalize()} it?",
        default=True,
        style=cli.SELECT_STYLE,
    ).ask()
    if confirmed is None:
        raise click.Abort()
    if confirmed:
        _run_checked(agent, args)
    else:
        stderr_console.print(f"[yellow]{agent.name} will have two IDA MCP servers.[/yellow]")


def _register_server(agent: Agent, scope: Scope, server: Path) -> None:
    """Add the installed server to the agent's MCP configuration, replacing an earlier ida-mcp entry.

    Raises:
        click.ClickException: when another server uses the name, or the agent reports an error.
    """
    scope_args = ["--scope", "local" if scope == "local" else "user"] if agent.command == "claude" else []

    registered = _find_registered_server(agent, scope)
    if registered is not None:
        if not registered.is_ida_mcp:
            raise click.ClickException(
                f"{agent.name} already has another MCP server with the name '{SERVER_NAME}'. "
                f"Remove it with `{agent.command} mcp remove {SERVER_NAME}`, then run this command again."
            )
        _run_checked(agent, ["mcp", "remove", *scope_args, SERVER_NAME])

    env_args = [arg for name, value in _get_server_environment().items() for arg in ("--env", f"{name}={value}")]
    command = [str(server), "stdio", f"--agent={agent.command}"]
    _run_checked(agent, ["mcp", "add", *scope_args, SERVER_NAME, *env_args, "--", *command])


def _print_mcp_json(server: Path | None = None) -> None:
    """Print the configuration to stdout, keeping the guidance around it on stderr."""
    config: dict[str, Any]
    if server is None:
        config = {"command": "uvx", "args": ["--exclude-newer=1s", "ida-mcp", "stdio"]}
    else:
        config = {"command": str(server), "args": ["stdio"]}
        if environment := _get_server_environment():
            config["env"] = environment
    stderr_console.print("Add the following to your agent's MCP configuration, then restart it:")
    print_json({"mcpServers": {SERVER_NAME: config}})


@contextmanager
def _migrate_nexus_plugin() -> Generator[None, None, None]:
    """Replace the redundant standalone entry point, not the shared Python package.

    Staging it outside the plugin scan also removes its old exact-version pip
    constraint. Keep the backup outside .plugins-trash: plugin install sweeps
    that directory before doing any work. Restore on failure or cancellation.
    Config/state outside the plugin directory is deliberately left alone.
    """
    records = get_installed_plugin_records()
    nexus = find_installed_plugin_in(records, "ida-nexus", "https://github.com/HexRaysSA/ida-nexus")
    if nexus is None:
        yield
        return

    for record in records:
        if record.name.lower() in {"ida-nexus", "ida-mcp"}:
            continue
        metadatas = [record.metadata, *(meta for _, meta in walk_component_tree_from_directory(record.path))]
        if any(req.name.lower() == "ida-nexus" for meta in metadatas for req in get_requirements(meta)):
            raise click.ClickException(
                f"Cannot replace the standalone ida-nexus plugin: {record.name} depends on it. "
                "Update ida-nexus with `hcli plugin upgrade ida-nexus`, then install ida-mcp "
                "with `hcli plugin install --upgrade ida-mcp@https://github.com/HexRaysSA/ida-mcp`."
            )

    stderr_console.print(
        "Replacing the standalone ida-nexus plugin with ida-mcp, which provides the same IDA integration. "
        "The shared Python package and Nexus settings will be kept."
    )
    backup_dir = Path(tempfile.mkdtemp(prefix=".mcp-nexus-migration-", dir=nexus.path.parent.resolve().parent))
    backup = backup_dir / nexus.path.name
    editable = nexus.path.is_symlink()
    try:
        nexus.path.rename(backup)
    except OSError as e:
        backup_dir.rmdir()
        if is_file_in_use_error(e):
            raise click.ClickException(str(PluginInUseError(nexus.name, nexus.path))) from e
        raise click.ClickException(f"Could not stage the standalone Nexus plugin: {e}") from e

    try:
        yield
    except BaseException:
        # Do not let cleanup delete the only copy if restoring it fails.
        try:
            backup.rename(nexus.path)
        except OSError as e:
            raise click.ClickException(
                f"MCP installation failed and Nexus could not be restored. "
                f"Restore {backup} to {nexus.path} manually: {e}"
            ) from e
        backup_dir.rmdir()
        raise
    else:
        if editable:
            _remove_editable_pth_file(nexus.name)
        try:
            # rmtree unlinks an editable install's symlink, never its source.
            shutil.rmtree(backup_dir)
        except OSError:
            logger.warning("Nexus was replaced, but its backup could not be removed: %s", backup_dir)


def _install_ida_plugin(ctx: click.Context, repo: Path | None = None) -> None:
    # `plugin@url` references resolve through the repository state that the
    # `plugin` group callback builds, and `mcp` bypasses that group. Run it
    # here, exactly as `hcli plugin install` would, so the two stay in sync.
    from hcli.commands.plugin import plugin as plugin_group

    with click.Context(plugin_group, info_name="plugin", parent=ctx, obj={}) as plugin_ctx:
        plugin_ctx.invoked_subcommand = "install"
        plugin_ctx.invoke(plugin_group, repo=str(repo) if repo else None)
        # `upgrade=True`: this command is the entry point users re-run to (re)wire
        # an agent, so an already-installed ida-mcp must upgrade in place rather
        # than abort before the agent integration below ever runs.
        with _migrate_nexus_plugin():
            plugin_ctx.invoke(
                install_plugin,
                plugin="ida-mcp@https://github.com/HexRaysSA/ida-mcp",
                editable=False,
                config=(),
                no_build_isolation=False,
                upgrade=True,
            )


def _validate_bundle(ctx: click.Context, param: click.Parameter, value: Path | None) -> Path | None:
    if value is not None and not is_plugin_bundle(value):
        raise click.BadParameter(f"{value} is not a plugin bundle", ctx, param)
    return value


@click.command()
@click.option(
    "--repo",
    type=click.Path(exists=True, path_type=Path),
    callback=_validate_bundle,
    help="Install from a plugin bundle (.zip or extracted directory), without network access, uv, or git.",
)
@click.pass_context
def install(ctx: click.Context, repo: Path | None) -> None:
    """Install IDA MCP for Claude, Codex, Copilot, Antigravity, Pi, Oh My Pi, or OpenCode."""
    try:
        _install_ida_plugin(ctx, repo)
    except click.Abort as e:
        if isinstance(e.__context__, (httpx.ConnectError, httpx.TimeoutException)):
            console.print(
                "To install without network access, use `hcli mcp install --repo PATH` "
                "with an ida-mcp-offline archive.",
                highlight=False,
            )
        raise
    server: Path | None = None
    if repo is None:
        _require_uv()
    else:
        _install_bundle_python_dependencies(repo)
        server = _find_installed_server()

    agents = _find_agents()
    if not agents:
        # The IDA-side plugin is installed either way, so an agent we cannot
        # drive is not a failure: hand over the configuration to apply by hand.
        stderr_console.print(
            "[yellow]No supported agent command found on PATH (claude, codex, copilot, agy, pi, omp, or opencode).[/yellow]"
        )
        _print_mcp_json(server)
        return

    choices = [questionary.Choice(f"{agent.name} ({Path(agent.executable).name})", value=agent) for agent in agents]
    choices.append(questionary.Choice("Other agent (mcp.json)", value="manual"))
    selected = questionary.select(
        "Select an agent:",
        choices=choices,
        style=cli.SELECT_STYLE,
    ).ask()
    if selected is None:
        raise click.Abort()

    if selected == "manual":
        _print_mcp_json(server)
        return

    if server is None:
        # Only the agent integrations need git, and only once an agent is chosen:
        # asking for a scope first would strand the user behind a fixable error.
        _require_git()
    elif selected.command not in REGISTRATION_AGENTS:
        stderr_console.print(f"[yellow]hcli cannot configure {selected.name} from a plugin bundle.[/yellow]")
        _print_mcp_json(server)
        return

    scope: Scope = "global"
    if selected.supports_local:
        chosen_scope = questionary.select(
            "Select installation scope:",
            choices=[
                questionary.Choice("Local (current repository)", value="local"),
                questionary.Choice("Global (current user)", value="global"),
            ],
            default="global",
            style=cli.SELECT_STYLE,
        ).ask()
        if chosen_scope is None:
            raise click.Abort()
        scope = chosen_scope

    if server is None:
        _install_agent(selected, scope)
    else:
        _turn_off_online_plugin(selected)
        _register_server(selected, scope, server)
    scope_text = " in this repository" if scope == "local" else " for the current user"
    console.print(f"[green]Installed[/green] IDA MCP for [blue]{selected.name}[/blue]{scope_text}.")
    if selected.command == "opencode":
        console.print("Open an OpenCode session and run /ida check to verify.")
