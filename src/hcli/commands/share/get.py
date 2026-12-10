from __future__ import annotations

from pathlib import Path

import rich_click as click
from rich.markup import escape

from hcli.lib.api.asset import asset
from hcli.lib.api.common import get_api_client
from hcli.lib.commands import async_command, auth_command
from hcli.lib.console import console, stderr_console
from hcli.lib.util.io import ensure_within_directory, safe_download_filename


def resolve_share_output(
    server_filename: str,
    output_dir: Path | None,
    output_file: Path | None,
) -> tuple[Path, str, bool]:
    """Choose where a shared file is written.

    ``--output-file`` is the user's path: its directory and final component are
    kept as given. Otherwise the portal file name is reduced to one component
    that cannot leave the download directory.

    Returns:
        The download directory, the file name to write, and whether that name
        is the user's (True) or derived from the portal (False).
    """
    if output_file is not None:
        resolved = output_file.expanduser().resolve()
        return resolved.parent, resolved.name, True
    directory = output_dir.expanduser().resolve() if output_dir else Path.cwd()
    return directory, safe_download_filename(server_filename), False


@auth_command()
@click.argument("shortcode", metavar="SHORTCODE")
@click.option(
    "-o",
    "--output-dir",
    "output_dir",
    type=click.Path(path_type=Path),
    help="Output directory (default: current directory)",
)
@click.option(
    "-O",
    "--output-file",
    "output_file",
    type=click.Path(path_type=Path),
    help="Output file path (conflicts with --output-dir)",
)
@click.option("-f", "--force", is_flag=True, help="Overwrite existing files")
@async_command
async def get(shortcode: str, output_dir: Path | None, output_file: Path | None, force: bool) -> None:
    """Download a shared file using its shortcode."""

    # Validate options
    if output_dir and output_file:
        console.print("[red]Error: --output-dir and --output-file cannot be used together[/red]")
        raise click.Abort()

    try:
        # Get file information
        with stderr_console.status("[bold blue]Getting file information..."):
            file_info = await asset.get_shared_file_by_code(shortcode)

        if not file_info:
            console.print(f"[red]Error: File with shortcode '{shortcode}' not found[/red]")
            return

        download_dir, filename, trust_filename = resolve_share_output(file_info.filename, output_dir, output_file)
        if not trust_filename and filename != file_info.filename:
            console.print(f"[yellow]Saving as {escape(filename)} (the shared name is not a usable file name).[/yellow]")

        # Check if file already exists. The resolved path is inside download_dir
        # even when the portal name was absolute or contained "..".
        target_path = ensure_within_directory(download_dir, download_dir / filename)
        if target_path.exists() and not force:
            console.print(f"[yellow]Warning: File already exists: {target_path}[/yellow]")
            if not click.confirm("Overwrite existing file?"):
                console.print("[yellow]Download cancelled[/yellow]")
                return

        # Download the file
        client = await get_api_client()
        if not file_info.url:
            console.print("[red]Error: No download URL available for file[/red]")
            return

        downloaded_path = await client.download_file(
            file_info.url,
            target_dir=download_dir,
            target_filename=filename,
            force=force,
            auth=True,
            trust_filename=trust_filename,
        )

        console.print("[green]✓ File downloaded successfully![/green]")
        console.print(f"[bold]File:[/bold] {file_info.filename}")
        console.print(f"[bold]Size:[/bold] {format_size(file_info.size)}")
        console.print(f"[bold]Saved to:[/bold] {downloaded_path}")

    except Exception as e:
        console.print(f"[red]Error downloading file: {e}[/red]")
        raise click.Abort()


def format_size(bytes_count: int) -> str:
    """Convert bytes to human-readable format."""
    sizes = ["B", "KB", "MB", "GB", "TB"]
    if bytes_count == 0:
        return "0 B"

    import math

    i = math.floor(math.log(bytes_count) / math.log(1024))
    return f"{bytes_count / math.pow(1024, i):.1f} {sizes[i]}"
