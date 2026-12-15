from __future__ import annotations

import platform
import shlex

import rich_click as click

from hcli.lib.commands import async_command
from hcli.lib.console import console
from hcli.lib.ida import MissingCurrentInstallationDirectory, resolve_current_ida_install_directory
from hcli.lib.ida.protocol import register_protocol_handler
from hcli.lib.util.io import get_hcli_command, get_hcli_display_command


@click.command(name="register")
@click.option("--force", is_flag=True, help="Force reinstall even if already configured")
@async_command
async def register(force: bool = False) -> None:
    """Set up hcli protocol handlers for ida:// URLs.

    This command registers hcli as the handler for ida:// URLs on your system,
    allowing web browsers and other applications to automatically open IDB links
    with hcli.

    \b
    The setup process varies by platform:
    - macOS: Creates an AppleScript application and registers with Launch Services
    - Windows: Adds registry entries for the ida:// protocol
    - Linux: Creates a desktop entry and registers with xdg-mime
    """
    current_platform = platform.system().lower()

    console.print(f"[blue]Setting up hcli protocol handlers for {current_platform}...[/blue]")

    try:
        hcli_cmd = shlex.join(get_hcli_command())
        console.print(f"[dim]Using hcli command: {hcli_cmd}[/dim]")

        register_protocol_handler()

        console.print("[green]✓ Protocol handler setup complete![/green]")
        console.print("[yellow]You can now click ida:// links and they will open with hcli.[/yellow]")

    except Exception as e:
        console.print(f"[red]Setup failed: {e}[/red]")
        raise

    try:
        resolved = resolve_current_ida_install_directory()
    except MissingCurrentInstallationDirectory:
        console.print("[yellow]! No IDA installation configured. ida:// links need one.[/yellow]")
        console.print(f"  Set one with: [cyan]{get_hcli_display_command()} ida set-default PATH[/cyan]")
    else:
        console.print(f"[green]✓ ida:// links start IDA from {resolved.path}[/green] [dim]({resolved.source})[/dim]")
