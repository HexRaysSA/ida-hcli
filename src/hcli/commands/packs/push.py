"""``hcli packs lumina push`` — push Lumina packs to a private Lumina server.

Also the push machinery ``sync`` shares. Each pack is pushed on its own by
ida-packs (the Lumina importer ``data-pack-cli`` is built on, which checks
the pack against its Release entry before pushing anything): a result line
per pack as it finishes, its state recorded as soon as it is fully pushed (a
failure on the third pack keeps the first two recorded), and temporary disk
use bounded to one pack.

Everything that can fail cheaply is checked before the first download: that
ida-packs can be loaded, the push state file, and the server URL, API key and
TLS trust (ida-packs' read-only ``check_server``, with the push's HTTP client).
"""

from __future__ import annotations

import contextlib
import importlib.metadata
import logging
import os
import platform
import signal
import sys
import threading
import time
from collections.abc import Callable, Generator, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Any, Final, TypeVar

import rich_click as click
from packaging.requirements import Requirement
from pydantic import BaseModel
from rich.progress import BarColumn, MofNCompleteColumn, Progress, TextColumn, TimeElapsedColumn
from rich.text import Text

from hcli.commands.packs.acquire import (
    SOURCE_TEXT,
    PackSource,
    obtain_pack,
    temp_dir,
)
from hcli.commands.packs.common import format_mib, json_option, packs_errors, with_repository
from hcli.env import ENV
from hcli.lib.commands import async_command, auth_command
from hcli.lib.console import console, print_json, stderr_console
from hcli.lib.packs.errors import (
    AccessDeniedError,
    IntegrityError,
    InvalidServerError,
    LocalIOError,
    MissingApiKeyError,
    PacksError,
    PushConfigError,
    PushInterruptedError,
    ServerRefusedError,
    TLSError,
    TransientError,
)
from hcli.lib.packs.models import PackFormat, Release, ReleasePack
from hcli.lib.packs.repository import PackRepository
from hcli.lib.packs.resolve import resolve_packs
from hcli.lib.packs.server import (
    CA_CERT_ENV,
    SERVER_ENV,
    ApiKey,
    LuminaServer,
    base_url_hint,
    ca_cert_hint,
    key_hint,
    missing_api_key,
    resolve_api_key,
    server_from_option,
    tls_handshake_hint,
    tls_hint,
)
from hcli.lib.packs.state import PushRecord, PushTotals, load_state, record_push, utc_now
from hcli.lib.packs.store import cache_dir, cached_pack_path, is_cached, write_atomic
from hcli.lib.update.version import is_binary

if sys.version_info >= (3, 11):
    from typing import assert_never
else:
    # pydantic brings typing_extensions.
    from typing_extensions import assert_never

if TYPE_CHECKING:
    import ida_packs
    from ida_packs import lumina

logger = logging.getLogger(__name__)

F = TypeVar("F", bound=Callable[..., Any])

LUMINA: Final = PackFormat.LUMINA
# The push ``hostname`` the Lumina server shows for functions pushed by hcli.
HOSTNAME: Final = "hcli"
RERUN_HINT: Final = "re-run to push it (pushes are idempotent)"
VERIFY_HINT: Final = "the pack or the Release failed verification; re-run, and if it fails again report it to Hex-Rays"
REPORT_HINT: Final = "re-run to push it (pushes are idempotent); if it fails again, report it to Hex-Rays"


def push_options(f: F) -> F:
    """The options ``push`` and ``sync`` share (``--json`` is added separately, as everywhere)."""
    options = [
        click.option(
            "--server",
            "server_url",
            default=lambda: ENV.HCLI_LUMINA_SERVER,
            metavar="URL",
            help=f"Lumina server REST base URL (default: ${SERVER_ENV}).",
        ),
        click.option(
            "--keep",
            is_flag=True,
            default=False,
            help="Keep downloaded packs in the local cache (default: download to a temp folder and delete).",
        ),
        click.option(
            "--dry-run", is_flag=True, default=False, help="Show what would be pushed; download and run nothing."
        ),
        click.option(
            "--api-key-file",
            type=click.Path(exists=True, dir_okay=False, path_type=Path),
            default=None,
            help="File holding the Lumina API key (default: $LUMINA_API_KEY).",
        ),
        click.option(
            "--ca-cert",
            type=click.Path(exists=True, dir_okay=False, path_type=Path),
            default=lambda: ENV.HCLI_LUMINA_CA_CERT,
            metavar="PEM",
            help=f"Extra trusted CA certificates (PEM) for a server with a private CA (default: ${CA_CERT_ENV}).",
        ),
    ]
    for option in reversed(options):
        f = option(f)
    return f


@dataclass(frozen=True)
class PushSettings:
    server: LuminaServer
    # None only in a dry run without a key.
    api_key: ApiKey | None
    ca_cert: Path | None
    keep: bool
    as_json: bool

    @property
    def show_progress(self) -> bool:
        return not self.as_json and stderr_console.is_terminal


def push_settings(
    server_url: str | None, api_key_file: Path | None, ca_cert: Path | None, keep: bool, dry_run: bool, as_json: bool
) -> PushSettings:
    """Validate the server and (unless a dry run) the API key before anything is downloaded."""
    server = server_from_option(server_url)
    try:
        api_key: ApiKey | None = resolve_api_key(api_key_file)
    except MissingApiKeyError:
        if not dry_run:
            raise
        api_key = None
    return PushSettings(server, api_key, ca_cert, keep, as_json)


def say(settings: PushSettings, *parts: str | tuple[str, str]) -> None:
    """One human output line (nothing with ``--json``)."""
    if not settings.as_json:
        console.print(Text.assemble(*parts), soft_wrap=True)


def _functions_text(pack: ReleasePack) -> str:
    return f"{pack.rows:,} functions" if pack.rows is not None else f"{pack.members:,} members"


def _pack_label(pack: ReleasePack) -> tuple[str | tuple[str, str], ...]:
    return f"{LUMINA.value} ", (pack.address, "magenta"), f" r{pack.revision}"


def check_lumina_server(server: LuminaServer, api_key: str, ca_cert: Path | None) -> None:
    """ida-packs' read-only server check (``push`` and ``doctor``), its failure as hcli's error.

    It uses the push's own HTTP client and TLS trust, so a check that passes means the push gets past them too.
    """
    import ida_packs
    from ida_packs import lumina

    url = server.url
    try:
        lumina.check_server(url, api_key=api_key, ca_cert=ca_cert)
    except ida_packs.PackError as e:
        error = pack_error(
            e, server, f"check that the Lumina server is running and {SERVER_ENV}={url} is its REST base URL", ca_cert
        )
        if error.hint is None and e.kind == "refused":
            error.hint = f"check that {SERVER_ENV}={url} is a next-gen Lumina server"
        raise error from e


def check_server_key(settings: PushSettings) -> list[str]:
    """The server check before any download: a wrong key, URL or CA fails here; returns the key file's warning."""
    if settings.api_key is None:
        raise missing_api_key()
    check_lumina_server(settings.server, settings.api_key.read(), settings.ca_cert)
    say(
        settings,
        ("• ", "blue"),
        (settings.server.url, "cyan"),
        f": {settings.api_key.source} accepted (read-only lookup)",
    )
    warning = _key_file_warning(settings.api_key)
    if warning is None:
        return []
    if not settings.as_json:
        stderr_console.print(Text(f"  warning: {warning}", style="dim"), soft_wrap=True)
    return [warning]


def _totals_text(totals: PushTotals, seconds: float) -> str:
    text = f"{totals.pushed:,} pushed · {totals.added:,} added · {totals.ok:,} already present"
    if totals.other:
        text += f" · {totals.other:,} other"
    if totals.invalid_names:
        text += f" · {totals.invalid_names:,} refused names"
    return f"{text} · {seconds:.1f} s"


def ida_packs_platform(environment: dict[str, str] | None = None) -> bool:
    """Whether ida-packs has a build for this platform: the marker on hcli's own dependency on it.

    Assumed true when hcli's metadata cannot say (then a missing ida-packs is reported as not installed).
    """
    try:
        requirements = importlib.metadata.requires("ida-hcli") or []
    except importlib.metadata.PackageNotFoundError:
        return True
    for line in requirements:
        requirement = Requirement(line)
        if requirement.name == "ida-packs":
            return requirement.marker is None or requirement.marker.evaluate(environment)
    return True


def require_ida_packs() -> None:
    """Fail before any download unless ida-packs, which does the pushing, loads (its native code included)."""
    try:
        import ida_packs.lumina  # noqa: F401
    except ImportError as e:
        if isinstance(e, ModuleNotFoundError) and e.name == "ida_packs":
            if not ida_packs_platform():
                raise PushConfigError(
                    f"Pushing Lumina packs is not available on this platform ({sys.platform} {platform.machine()}): "
                    "ida-packs, which pushes them, has no build for it.",
                    "push from Linux (x86_64 or aarch64), macOS, or Windows (x64 or Arm64)",
                ) from e
            raise PushConfigError(
                "Pushing Lumina packs needs the ida-packs package, which is not installed.",
                "this hcli binary was built without it: download hcli again, and report it to Hex-Rays"
                if is_binary()
                else "install it into hcli's environment (`pip install ida-packs`), or reinstall ida-hcli",
            ) from e
        raise PushConfigError(
            f"Pushing Lumina packs needs the ida-packs package, which could not be loaded: {e}.",
            "download hcli again, and if it persists report it to Hex-Rays"
            if is_binary()
            else "reinstall it (`pip install --force-reinstall ida-packs`); if it persists, report it to Hex-Rays",
        ) from e


def _key_file_warning(api_key: ApiKey) -> str | None:
    """A warning when the key file can be read by its group or by others (POSIX only)."""
    if api_key.path is None or os.name != "posix":
        return None
    try:
        mode = api_key.path.stat().st_mode & 0o777
    except OSError as e:
        raise LocalIOError("read", api_key.path, e) from e
    if mode & 0o077:
        return f"API key file {api_key.path} has mode {mode:o}; other users can read it (chmod 600 it)"
    return None


def pack_error(
    error: ida_packs.PackError, server: LuminaServer, retry_hint: str, ca_cert: Path | None = None
) -> PacksError:
    """An ida-packs failure (a push's or ``check_server``'s) as hcli's error, by its hint code, status and class.

    Where hcli recognises the cause it uses its own class and hint, which name
    its options (``--ca-cert``, ``--api-key-file``, ``--server``); otherwise
    ida-packs' hint, else ``retry_hint`` for a failure worth re-running. A
    usage failure without a hint that names ``ca_cert`` (unreadable, or no
    certificates in it) gets the ``--ca-cert`` hint.
    """
    message, hint = error.message, error.hint
    hint_code: ida_packs.HintCode | None = error.hint_code
    match hint_code:
        case "untrusted_certificate":
            return TLSError(message, tls_hint())
        case "tls_handshake":
            return TLSError(message, tls_handshake_hint(server.url))
        case "not_lumina":
            return InvalidServerError(message, base_url_hint(server.url))
        case None:
            pass
        case _:
            assert_never(hint_code)
    kind: ida_packs.ErrorKind = error.kind
    match kind:
        case "usage":
            if hint is None and ca_cert is not None and os.fspath(ca_cert) in message:
                hint = ca_cert_hint()
            return PushConfigError(message, hint)
        case "verification":
            return IntegrityError(message, hint or VERIFY_HINT)
        case "refused":
            status = error.status
            if status in (401, 403):
                return AccessDeniedError(message, key_hint(server.url))
            if status is not None and (300 <= status < 400 or status == 404):
                return InvalidServerError(message, base_url_hint(server.url))
            return ServerRefusedError(message, hint)
        case "transient":
            return TransientError(message, hint or retry_hint)
        case "cancelled":
            return PushInterruptedError(message, hint or RERUN_HINT)
        case _:
            assert_never(kind)


def _is_panic(error: BaseException) -> bool:
    """A Rust panic inside ida-packs: pyo3's ``PanicException``, a BaseException that no module exports."""
    return type(error).__name__ == "PanicException" and type(error).__module__ == "pyo3_runtime"


@contextlib.contextmanager
def interruptible() -> Generator[None, None, None]:
    """Let Ctrl-C raise KeyboardInterrupt in a push, which ida-packs then stops between members.

    ``asyncio.run`` handles the first Ctrl-C by cancelling the command's task,
    which a push (one blocking call) would only see after its last member.
    The previous handler is put back afterwards. ``signal.signal`` returns
    None for a handler not installed from Python, which Python cannot
    reinstall; then Python's own default handler stays, as it would without
    the C one (``SIG_DFL`` instead would make the next Ctrl-C kill hcli
    without any cleanup).
    """
    if threading.current_thread() is not threading.main_thread():
        yield
        return
    previous = signal.signal(signal.SIGINT, signal.default_int_handler)
    try:
        yield
    finally:
        signal.signal(signal.SIGINT, signal.default_int_handler if previous is None else previous)


@contextlib.contextmanager
def member_progress(show: bool, description: str, total: int) -> Generator[Callable[[], None] | None, None, None]:
    """A transient members-pushed bar on stderr, or no callback at all."""
    if not show:
        yield None
        return
    with Progress(
        TextColumn("[progress.description]{task.description}"),
        BarColumn(),
        MofNCompleteColumn(),
        TextColumn("members"),
        TimeElapsedColumn(),
        console=stderr_console,
        transient=True,
    ) as progress:
        task = progress.add_task(description, total=total)
        yield lambda: progress.update(task, advance=1)


def _push_staged(
    path: Path,
    release_file: Path,
    release: Release,
    pack: ReleasePack,
    settings: PushSettings,
    api_key: ApiKey,
    warnings: list[str],
) -> lumina.Report:
    """Push one staged pack with ida-packs, verified against its Release entry; its warnings go to ``warnings``.

    ``release_file`` is where its single-entry Release is written: not in the pack's folder, so no pack
    filename can collide with it.
    """
    import ida_packs
    from ida_packs import lumina

    # ida-packs matches a pack to its Release entry by file name, size and sha256.
    write_atomic(release_file, release.model_copy(update={"packs": [pack]}).model_dump_json().encode())
    label = f"{pack.address} r{pack.revision}"

    with (
        member_progress(settings.show_progress, f"{LUMINA.value} {pack.address}", pack.members) as advance,
        interruptible(),
    ):

        def on_event(event: lumina.Event) -> None:
            match event:
                case lumina.MemberPushed():
                    if advance is not None:
                        advance()
                case lumina.WarningEvent(message):
                    warnings.append(message)
                case _:
                    logger.debug("%s: %r", label, event)

        try:
            return lumina.push_packs(
                [path],
                server=settings.server.url,
                api_key=api_key.read(),
                release=release_file,
                ca_cert=settings.ca_cert,
                hostname=HOSTNAME,
                on_event=on_event,
            )
        except ida_packs.PackError as e:
            logger.debug("%s: %s failed; partial report: %r", label, e.kind, e.report)
            raise pack_error(e, settings.server, RERUN_HINT, settings.ca_cert) from e
        except Exception as e:
            # Raised inside on_event (ida-packs re-raises it with the partial report attached).
            logger.debug("%s: partial report: %r", label, getattr(e, "ida_packs_report", None), exc_info=True)
            raise PacksError(f"{type(e).__name__}: {e}", REPORT_HINT) from e
        except BaseException as e:
            if not _is_panic(e):
                raise  # KeyboardInterrupt (Ctrl-C) included: the caller reports it
            logger.debug("%s: ida-packs panicked", label, exc_info=True)
            raise PacksError(f"ida-packs failed internally: {e}", REPORT_HINT) from e


class PushResult(BaseModel):
    """One pack pushed in full (its ``--json`` entry)."""

    address: str
    revision: int
    sha256: str
    source: PackSource
    totals: PushTotals
    seconds: float
    # The import's warnings and hcli's own (cache, state).
    warnings: list[str] = []
    # False when the push succeeded but the state file could not be written.
    recorded: bool = True


async def _push_one(repo: PackRepository, release: Release, pack: ReleasePack, settings: PushSettings) -> PushResult:
    api_key = settings.api_key
    if api_key is None:
        raise missing_api_key()
    label = f"{pack.address} r{pack.revision}"
    push_warnings: list[str] = []
    with temp_dir("hcli-push-") as staging:
        # The pack in a folder of its own, under its published filename; its Release entry beside the folder.
        pack_dir = staging / "pack"
        try:
            pack_dir.mkdir()
        except OSError as e:
            raise LocalIOError("create", pack_dir, e) from e
        staged = await obtain_pack(repo, LUMINA, pack, pack_dir, keep=settings.keep, as_json=settings.as_json)
        say(settings, ("• ", "blue"), *_pack_label(pack), f": {SOURCE_TEXT[staged.source]}, sha256 ✓")
        say(settings, ("↑ ", "cyan"), f"pushing {_functions_text(pack)} to ", (settings.server.url, "cyan"), " …")
        started = time.monotonic()
        try:
            report = _push_staged(
                staged.path, staging / "Release.json", release, pack, settings, api_key, push_warnings
            )
        except PacksError as e:
            raise e.add_context(f"Could not push {label}: ")
        except KeyboardInterrupt as e:
            raise PushInterruptedError(f"Interrupted while pushing {label}.", RERUN_HINT) from e
        finally:
            if not settings.as_json:
                for warning in push_warnings:
                    stderr_console.print(Text(f"  warning: {warning}", style="dim"), soft_wrap=True)
        seconds = time.monotonic() - started

    warnings = ([staged.warning] if staged.warning else []) + push_warnings
    pushed = report.totals
    totals = PushTotals(
        packs=pushed.packs,
        members=pushed.members,
        rows=pushed.rows,
        pushed=pushed.pushed,
        added=pushed.added,
        ok=pushed.ok,
        other=pushed.other,
        invalid_names=pushed.invalid_names,
    )
    say(settings, ("✓ ", "green"), (pack.address, "magenta"), f" r{pack.revision}: {_totals_text(totals, seconds)}")
    record = PushRecord(
        address=pack.address,
        revision=pack.revision,
        sha256=pack.sha256,
        snapshot=release.snapshot,
        pushed_at=utc_now(),
        totals=totals,
    )
    recorded = True
    try:
        record_push(settings.server, record)
    except PacksError as e:
        # The push itself succeeded: say so and go on (sync only re-pushes it).
        logger.debug("could not record the push of %s", pack.address, exc_info=True)
        recorded = False
        warning = f"pushed, but not recorded for sync (it will push it again): {e.message}"
        warnings.append(warning)
        say(settings, ("! ", "yellow"), (pack.address, "magenta"), f" r{pack.revision}: {warning}")
        if e.hint:
            say(settings, "  ", ("Probably fixed by: ", "dim"), e.hint)
    return PushResult(
        address=pack.address,
        revision=pack.revision,
        sha256=pack.sha256,
        source=staged.source,
        totals=totals,
        seconds=round(seconds, 3),
        warnings=warnings,
        recorded=recorded,
    )


@dataclass
class PushOutcome:
    packs: list[PushResult]
    total: PushTotals
    # Warnings about the run as a whole (the API key file's permissions), not about one pack.
    warnings: list[str]

    def to_json(self) -> dict[str, Any]:
        return {
            "packs": [result.model_dump(mode="json") for result in self.packs],
            "total": self.total.model_dump(),
            "warnings": self.warnings,
        }


async def push_packs(
    repo: PackRepository, release: Release, packs: Sequence[ReleasePack], settings: PushSettings
) -> PushOutcome:
    """Push each pack in turn, recording each success; stops at the first failure.

    Before anything is downloaded: ida-packs must load, the state file must
    be readable (a corrupt one would otherwise fail only after the first
    push) and the server must pass ida-packs' check (URL, key, TLS). A
    failure after the first pack carries the packs already pushed in
    ``completed`` (printed with ``--json``).
    """
    require_ida_packs()
    load_state(settings.server)
    warnings = check_server_key(settings)
    outcome = PushOutcome([], PushTotals(), warnings)
    try:
        for pack in packs:
            result = await _push_one(repo, release, pack, settings)
            outcome.packs.append(result)
            outcome.total += result.totals
    except PacksError as e:
        e.completed = outcome.to_json()
        raise
    return outcome


def dry_run_packs(packs: Sequence[ReleasePack], settings: PushSettings) -> dict[str, Any]:
    """Describe what a push would do: each pack's source and size.

    Nothing is downloaded, pushed or created; ``cached`` is the size check ``list`` uses.
    """
    if settings.api_key is None:
        say(settings, ("! ", "yellow"), "no API key: set LUMINA_API_KEY or pass --api-key-file before pushing")

    root = cache_dir(create=False)
    entries: list[dict[str, Any]] = []
    for pack in packs:
        cached = is_cached(cached_pack_path(pack, root), pack.size)
        where = "to the cache" if settings.keep else "to temp"
        state = "cached" if cached else f"would download {format_mib(pack.size)} {where}"
        say(
            settings,
            ("↑ ", "cyan"),
            "would push ",
            (pack.address, "magenta"),
            f" r{pack.revision} ({_functions_text(pack)}; {state}) to ",
            (settings.server.url, "cyan"),
        )
        entries.append(
            {
                "address": pack.address,
                "revision": pack.revision,
                "sha256": pack.sha256,
                "rows": pack.rows,
                "size": pack.size,
                "source": (PackSource.CACHED if cached else PackSource.WOULD_DOWNLOAD).value,
            }
        )
    say(settings, ("dry run: nothing downloaded or pushed", "dim"))
    return {
        "api_key": settings.api_key.source if settings.api_key else None,
        "packs": entries,
    }


@auth_command()
@click.argument("packs", nargs=-1, required=True)
@push_options
@json_option
@packs_errors
@async_command
@with_repository
async def push(
    repo: PackRepository,
    packs: tuple[str, ...],
    server_url: str | None,
    keep: bool,
    dry_run: bool,
    api_key_file: Path | None,
    ca_cert: Path | None,
    as_json: bool,
) -> None:
    """Push Lumina packs to a private Lumina server.

    PACKS are ``component/platform-group-arch`` addresses or globs (e.g.
    ``msvc/windows-all-x86_64``, ``'msvc/*'``) from the stable Lumina
    Release. Each pack is taken from the local cache when a verified copy is
    there, else downloaded to a temp folder (``--keep``: into the cache),
    then verified against the Release and pushed, one member at a time.

    The API key comes from LUMINA_API_KEY or --api-key-file and is never put
    on a command line; it is checked with a read-only lookup before anything
    is downloaded. Each successful push is recorded for ``sync``.
    """
    settings = push_settings(server_url, api_key_file, ca_cert, keep, dry_run, as_json)
    release = await repo.read_release(LUMINA)
    selected = resolve_packs(release.packs, packs, LUMINA)
    base = {"server": settings.server.url, "snapshot": release.snapshot, "dry_run": dry_run}

    if dry_run:
        described = dry_run_packs(selected, settings)
        if as_json:
            print_json({**base, **described})
        return

    outcome = await push_packs(repo, release, selected, settings)
    if as_json:
        print_json({**base, **outcome.to_json()})
