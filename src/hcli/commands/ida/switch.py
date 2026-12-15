from __future__ import annotations

from pathlib import Path

import rich_click as click

from hcli.commands.ida.set_default import output_current_ida_install_dir, set_default_ida_install_dir


@click.command(deprecated=True)
@click.argument("path", type=click.Path(path_type=Path), required=False)
def switch(path: Path | None) -> None:
    """Set or show the default IDA installation directory.

    Deprecated: use 'hcli ida set-default PATH' instead.
    """
    if path is None:
        output_current_ida_install_dir()
    else:
        set_default_ida_install_dir(path)
