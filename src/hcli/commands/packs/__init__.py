from __future__ import annotations

import rich_click as click

from hcli.commands.packs.common import PUBLISHED_FORMATS
from hcli.lib.packs.models import PackFormat


# Every packs help page (they inherit it): a blank line after the summary and between
# paragraphs. Example commands go in lines indented 4 more spaces, which rich-click keeps
# verbatim; \b blocks would double the gaps.
@click.rich_config(help_config={"text_paragraph_linebreaks": "\n\n", "padding_helptext_first_line": (0, 0, 1, 0)})
@click.group()
def packs() -> None:
    """Lumina data packs: download them from the portal and push them to a private Lumina server.

    Listing and downloading packs needs hcli's login (hcli login, or HCLI_API_KEY
    with the assets:read scope). Pushing packs already on disk (push --from) does not:
    it works on an isolated network.

    doctor checks the whole chain: portal, login, Release, and your Lumina server.
    """


@packs.group()
def lumina() -> None:
    """Lumina packs: list, inspect, download, and push them to a private Lumina server.

    Connected machine (hcli login):
        hcli packs lumina list
        hcli packs lumina get 'msvc/*' -o packs
        hcli packs lumina push 'msvc/*'       download and push in one go
        hcli packs lumina sync                push what the server is missing

    Isolated network (no login, packs copied from a connected machine):
        hcli packs lumina push --from packs/

    The server comes from --server or HCLI_LUMINA_SERVER, its API key from
    LUMINA_API_KEY or --api-key-file.
    """


@packs.group(hidden=PackFormat.FLIRT not in PUBLISHED_FORMATS)
def flirt() -> None:
    """FLIRT signature packs: list, inspect, download, and install them for IDA.

    Packs come from the stable FLIRT Release on the portal.

    install and sync install packs into an IDA signature folder (IDA's user
    one, $IDAUSR/sig, unless --sig-dir names another).
    """


from .doctor import doctor
from .flirt_sync import sync as flirt_sync
from .get import get_command
from .install import install
from .list import list_command
from .push import push
from .show import show_command
from .sync import sync

for _group, _fmt in ((lumina, PackFormat.LUMINA), (flirt, PackFormat.FLIRT)):
    _group.add_command(list_command(_fmt))
    _group.add_command(show_command(_fmt))
    _group.add_command(get_command(_fmt))
lumina.add_command(push)
lumina.add_command(sync)
flirt.add_command(install)
flirt.add_command(flirt_sync)
packs.add_command(doctor)
