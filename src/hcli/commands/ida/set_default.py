from __future__ import annotations

from pathlib import Path

import rich_click as click
from rich.markup import escape

from hcli.lib.console import console
from hcli.lib.ida import (
    MissingCurrentInstallationDirectory,
    find_standard_installations,
    get_ida_config_path,
    is_ida_dir,
    resolve_current_ida_install_directory,
    set_ida_install_dir,
)
from hcli.lib.util.io import get_hcli_display_command


def write_ida_install_dir(install_dir: Path) -> None:
    previous = set_ida_install_dir(install_dir)
    console.print(f"[grey69]Updated {get_ida_config_path()}:[/grey69]")
    console.print(f"[grey69]  ida-install-dir: {previous or '(empty)'}[/grey69]")
    console.print(f"[grey69]               -> {install_dir.absolute()}[/grey69]")


def output_current_ida_install_dir() -> None:
    try:
        resolved = resolve_current_ida_install_directory()
    except MissingCurrentInstallationDirectory as e:
        console.print(f"[yellow]No default IDA installation: {escape(str(e))}[/yellow]", soft_wrap=True)
    else:
        console.print(f"[green]Current IDA installation: {resolved.path}[/green] [grey69]({resolved.source})[/grey69]")

    installations = find_standard_installations()
    if installations:
        console.print("\nAvailable installations:")
        for install_dir in installations:
            console.print(f"  - {install_dir}")
    else:
        console.print("\n[grey69]No standard installations found.[/grey69]")


def set_default_ida_install_dir(path: Path) -> None:
    """Raises:
    click.exceptions.Exit: if `path` is not an IDA installation directory.
    """
    install_dir = path.expanduser().resolve()

    if not install_dir.exists():
        console.print(f"[red]Path does not exist: {install_dir}[/red]")
    elif not is_ida_dir(install_dir):
        console.print(f"[red]Not a valid IDA installation directory: {install_dir}[/red]")
        console.print("[grey69]The directory must contain the IDA binary.[/grey69]")
    else:
        write_ida_install_dir(install_dir)
        return

    console.print(
        f"[grey69]Give the path of an IDA installation: {get_hcli_display_command()} ida set-default PATH[/grey69]"
    )
    raise click.exceptions.Exit(1)


@click.command(name="set-default")
@click.argument("path", type=click.Path(path_type=Path), required=False)
def set_default_ida(path: Path | None) -> None:
    """Set or show the default IDA installation directory.

    \b
    Writes PATH to Paths.ida-install-dir in $IDAUSR/ida-config.json,
    which hcli and idalib use. Without PATH, shows the current
    installation and the discovered installations.
    """
    if path is None:
        output_current_ida_install_dir()
    else:
        set_default_ida_install_dir(path)
