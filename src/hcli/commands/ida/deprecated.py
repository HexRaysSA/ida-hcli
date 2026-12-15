from __future__ import annotations

import rich_click as click

from hcli.lib.console import stderr_console
from hcli.lib.util.io import get_hcli_display_command


def get_deprecated_instance_command(name: str) -> click.Command:
    @click.command(
        name=name,
        hidden=True,
        context_settings={"ignore_unknown_options": True, "allow_extra_args": True},
    )
    @click.argument("args", nargs=-1, type=click.UNPROCESSED)
    def command(args: tuple[str, ...]) -> None:
        hcli = get_hcli_display_command()
        stderr_console.print(
            f"warning: '{hcli} ida {name}' is deprecated and does nothing; "
            f"use '{hcli} ida set-default' to show or set the IDA installation.",
            markup=False,
            highlight=False,
            soft_wrap=True,
        )

    return command
