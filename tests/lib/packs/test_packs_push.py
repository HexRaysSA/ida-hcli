from __future__ import annotations

import _thread
import asyncio
import builtins
import contextlib
import importlib
import io
import json
import os
import re
import shutil
import signal
import socket
import ssl
import struct
import subprocess
import sys
import threading
import typing
from collections.abc import Callable, Generator
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import httpx
import ida_packs
import pytest
from click.testing import CliRunner, Result
from conftest import (
    KV_PREFIX,
    LUMINA_KV,
    FakeBackend,
    log_out,
    lumina_arrow,
    lumina_pack,
    lumina_rows,
    make_meta,
    make_pack,
    make_release,
    pack_key,
    use_backend,
)
from ida_packs import lumina as ida_lumina
from rich.console import Console

from hcli.commands.packs import packs
from hcli.commands.packs.acquire import link_or_copy, obtain_pack
from hcli.commands.packs.doctor import Status
from hcli.commands.packs.doctor import _check_server as _doctor_check_server
from hcli.commands.packs.push import (
    RERUN_HINT,
    PushSettings,
    ida_packs_platform,
    interruptible,
    pack_error,
    require_ida_packs,
)
from hcli.lib.packs.errors import (
    InvalidServerError,
    InvalidStateError,
    LocalIOError,
    MissingApiKeyError,
    PacksError,
    PushConfigError,
)
from hcli.lib.packs.models import PackFormat, ReleasePack
from hcli.lib.packs.repository import PackRepository
from hcli.lib.packs.server import (
    API_KEY_ENV,
    CA_CERT_ENV,
    ApiKey,
    _request_error,
    _verify,
    parse_server,
    resolve_api_key,
)
from hcli.lib.packs.state import (
    PushRecord,
    ServerState,
    SyncAction,
    load_state,
    plan_sync,
    record_push,
    state_path,
)
from hcli.lib.packs.store import cached_pack_path

KEY = "lumina-test-key-0123456789abcdef"
SERVER = "http://127.0.0.1:18080"

# the API key


@pytest.mark.parametrize(
    ("value", "words"),
    [
        ("   ", "API key is empty"),
        ("hrlu key", "API key has characters outside printable ASCII"),
        ("hrlué", "API key has characters outside printable ASCII"),
    ],
)
def test_the_api_key_is_trimmed_and_header_safe(value: str, words: str) -> None:
    with pytest.raises(PushConfigError, match=f"{API_KEY_ENV}: {words}"):
        ApiKey(value=value).read()
    assert ApiKey(value=f"\n  {KEY}\n").read() == KEY


def test_api_key_resolution_and_redaction(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv(API_KEY_ENV, "  ")
    with pytest.raises(MissingApiKeyError) as info:
        resolve_api_key(None)
    assert info.value.kind == "missing_api_key"
    assert info.value.hint is not None and info.value.hint.startswith(f"export {API_KEY_ENV}=")
    monkeypatch.setenv(API_KEY_ENV, KEY)
    key = resolve_api_key(None)
    assert key.value == KEY
    assert KEY not in repr(key)
    # The file wins.
    assert resolve_api_key(tmp_path / "k").path == tmp_path / "k"


# server URL and state


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("http://127.0.0.1:18080", "http://127.0.0.1:18080"),
        ("HTTP://LOCALHOST:18080/", "http://localhost:18080"),
        ("https://lumina.example.com:443/base/", "https://lumina.example.com/base"),
        ("http://example.com:80", "http://example.com"),
        ("https://[::1]:8443", "https://[::1]:8443"),
    ],
)
def test_server_url_normalization(value: str, expected: str) -> None:
    assert parse_server(value).url == expected


@pytest.mark.parametrize(
    "value", ["ftp://x", "http://", "https://user:pw@host", "https://host/?q=1", "https://host:notaport"]
)
def test_server_url_rejects_unusable_values(value: str) -> None:
    with pytest.raises(InvalidServerError):
        parse_server(value)


def test_state_path_is_keyed_by_the_normalized_url(isolated_push_env: Path) -> None:
    path = state_path(parse_server("HTTP://127.0.0.1:18080/"))
    assert path == state_path(parse_server("http://127.0.0.1:18080"))
    assert path.parent == isolated_push_env / "lumina-servers"
    assert path.name.startswith("127-0-0-1-18080-")
    assert path != state_path(parse_server("http://127.0.0.1:18081"))


def _record(address: str = "msvc/windows-all-x86", sha256: str = "a" * 64, revision: int = 2) -> PushRecord:
    return PushRecord(address=address, revision=revision, sha256=sha256, snapshot="s", pushed_at="2026-11-02T10:00:00Z")


def test_state_round_trip_and_replace(isolated_push_env: Path) -> None:
    server = parse_server(SERVER)
    assert load_state(server).packs == {}
    record_push(server, _record())
    record_push(server, _record("msvc/windows-all-arm64"))
    path = record_push(server, _record(revision=3, sha256="b" * 64))
    state = load_state(server)
    assert state.server == SERVER
    assert state.packs["msvc/windows-all-x86"].revision == 3
    assert set(state.packs) == {"msvc/windows-all-x86", "msvc/windows-all-arm64"}
    assert [entry.name for entry in path.parent.iterdir()] == [path.name]  # no temp files left


def test_state_write_is_atomic(isolated_push_env: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    server = parse_server(SERVER)
    path = record_push(server, _record())
    before = path.read_bytes()

    def fail(*_args: object) -> None:
        raise OSError(28, "No space left on device")

    monkeypatch.setattr("hcli.lib.packs.store.os.replace", fail)
    with pytest.raises(PacksError) as info:
        record_push(server, _record(revision=9))
    assert info.value.kind == "local_io"
    assert path.read_bytes() == before
    assert [entry.name for entry in path.parent.iterdir()] == [path.name]


def test_corrupt_state_is_reported(isolated_push_env: Path) -> None:
    server = parse_server(SERVER)
    path = state_path(server)
    path.parent.mkdir(parents=True)
    path.write_text("{not json", encoding="utf-8")
    with pytest.raises(InvalidStateError) as info:
        load_state(server)
    assert info.value.hint is not None and str(path) in info.value.hint


def test_plan_sync() -> None:
    fresh, same, rebuilt = (
        ReleasePack.model_validate(make_pack(arch, arch.encode(), b"m")) for arch in ("arm64", "x86", "x86_64")
    )
    state = ServerState(
        server=SERVER,
        packs={
            same.address: _record(same.address, same.sha256),
            rebuilt.address: _record(rebuilt.address, "c" * 64, revision=1),
        },
    )
    plan = plan_sync([fresh, same, rebuilt], state)
    assert [(item.pack.address, item.action) for item in plan] == [
        (fresh.address, SyncAction.PUSH),
        (same.address, SyncAction.UP_TO_DATE),
        (rebuilt.address, SyncAction.UPGRADE),
    ]
    assert plan[2].recorded is not None and plan[2].recorded.revision == 1


# staging a pack under its published filename

ARCHES = ("arm64", "x86", "x86_64")
ROWS_PER_PACK = 5


def _member(index: int, arch: str) -> bytes:
    """One Lumina member per pack, its rows distinct across packs, named after its pack."""
    metadata = {**LUMINA_KV, f"{KV_PREFIX}input_name": f"lib-{arch}"}
    return lumina_arrow([lumina_rows(ROWS_PER_PACK, start=100 * index)], metadata=metadata)


PAYLOADS = {arch: lumina_pack([(f"{index + 1:064x}", _member(index, arch))]) for index, arch in enumerate(ARCHES)}
META = make_meta([])


def _release_objects() -> dict[str, bytes]:
    entries = [
        make_pack(arch, payload, META, rows=1000 + index) for index, (arch, payload) in enumerate(PAYLOADS.items())
    ]
    objects = {pack_key(entry): PAYLOADS[entry["arch"]] for entry in entries}
    objects["lumina/release"] = json.dumps(make_release(entries)).encode()
    return objects


def _settings(keep: bool = False) -> PushSettings:
    return PushSettings(parse_server(SERVER), ApiKey(value=KEY), None, keep, as_json=True)


def _pack(arch: str) -> ReleasePack:
    return ReleasePack.model_validate(make_pack(arch, PAYLOADS[arch], META))


@pytest.mark.parametrize(("keep", "source"), [(False, "temp"), (True, "downloaded")])
def test_obtain_pack_downloads_under_the_published_name(
    cache_root: Path, tmp_path: Path, keep: bool, source: str
) -> None:
    repo = PackRepository(FakeBackend(_release_objects()))
    staging = tmp_path / "staging"
    staging.mkdir()
    pack = _pack("x86")
    staged = asyncio.run(obtain_pack(repo, PackFormat.LUMINA, pack, staging, keep=keep, as_json=True))
    assert (staged.source, staged.warning) == (source, None)
    assert staged.path == staging / "windows-all-x86-r2.tar.zst"
    assert staged.path.read_bytes() == PAYLOADS["x86"]
    assert cached_pack_path(pack).is_file() is keep


def test_obtain_pack_stages_a_cached_pack(cache_root: Path, tmp_path: Path) -> None:
    backend = FakeBackend(_release_objects())
    repo = PackRepository(backend)
    pack = _pack("arm64")
    asyncio.run(repo.fetch_pack(PackFormat.LUMINA, pack))
    backend.reads.clear()
    staged = asyncio.run(obtain_pack(repo, PackFormat.LUMINA, pack, tmp_path, keep=False, as_json=True))
    assert (staged.source, staged.path.name, staged.path.read_bytes()) == ("cached", pack.filename, PAYLOADS["arm64"])
    assert backend.reads == []


def test_obtain_pack_replaces_a_damaged_cache_entry(cache_root: Path, tmp_path: Path) -> None:
    repo = PackRepository(FakeBackend(_release_objects()))
    pack = _pack("arm64")
    cached = cached_pack_path(pack)
    cached.write_bytes(b"X" * pack.size)
    staged = asyncio.run(obtain_pack(repo, PackFormat.LUMINA, pack, tmp_path, keep=False, as_json=True))
    # Never staged; replaced in the cache, so later runs and `list` see a good entry.
    assert staged.source == "downloaded"
    assert staged.warning == "cached copy failed verification; downloading it again"
    assert staged.path.read_bytes() == PAYLOADS["arm64"]
    assert cached.read_bytes() == PAYLOADS["arm64"]


def test_obtain_pack_bypasses_an_unreadable_cache_entry(
    cache_root: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo = PackRepository(FakeBackend(_release_objects()))
    pack = _pack("arm64")
    cached = cached_pack_path(pack)
    cached.write_bytes(PAYLOADS["arm64"])

    def unreadable(path: Path, **_kwargs: object) -> None:
        raise LocalIOError("read", path, PermissionError(13, "Permission denied"))

    monkeypatch.setattr("hcli.lib.packs.repository.verify_file", unreadable)
    staged = asyncio.run(obtain_pack(repo, PackFormat.LUMINA, pack, tmp_path, keep=False, as_json=True))
    assert staged.source == "temp"
    assert staged.warning is not None and "could not be read" in staged.warning
    assert staged.path.read_bytes() == PAYLOADS["arm64"]


def test_link_or_copy_falls_back_to_a_copy(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    # Windows across volumes (or FAT): no hardlinks.
    def no_link(*_args: object) -> None:
        raise OSError(1, "Operation not permitted")

    monkeypatch.setattr(os, "link", no_link)
    source = tmp_path / "source"
    source.write_bytes(b"pack")
    link_or_copy(source, tmp_path / "dest")
    assert (tmp_path / "dest").read_bytes() == b"pack"
    assert (tmp_path / "dest").stat().st_ino != source.stat().st_ino


# CLI, against a fake Lumina server


@dataclass
class Request:
    path: str
    authorization: str | None
    body: dict[str, Any]


@dataclass
class FakeLumina:
    """A Lumina server on a local port: the read-only key lookup push makes first, then ``/api/metadata`` pushes."""

    url: str = ""
    # The lookup's answer (default: NOT_FOUND).
    status: int = 200
    headers: dict[str, str] = field(default_factory=dict)
    # The body of a 200 lookup answer instead of NOT_FOUND (one that is not a Lumina metadata response).
    lookup_body: Any = None
    requests: list[Request] = field(default_factory=list)
    # Pushes: the status to answer for a member's input name (default 200), what was stored.
    push_status: dict[str, int] = field(default_factory=dict)
    # Pushes of these inputs get their connection reset (a transport failure, not retried).
    reset_on: set[str] = field(default_factory=set)
    # A push of this input interrupts the main thread, as Ctrl-C does.
    interrupt_on: str | None = None
    stored: set[str] = field(default_factory=set)

    @property
    def host(self) -> str:
        return self.url.split("://", 1)[1]

    @property
    def pushes(self) -> list[dict[str, Any]]:
        return [r.body for r in self.requests if r.path == "/api/metadata"]

    def answer(self, request: Request) -> tuple[int, dict[str, str], Any] | None:
        """Status, headers and JSON body; None resets the connection."""
        if request.authorization != f"Bearer {KEY}":
            return 401, {}, {"error": "unauthorized"}
        if request.path.endswith("/api/metadata/lookup"):
            if self.status != 200:
                message = "admin privilege required" if self.status == 403 else "nope"
                return self.status, self.headers, {"error": "forbidden", "message": message}
            if self.lookup_body is not None:
                return 200, {}, self.lookup_body
            return 200, {}, {"results": [{"code": "NOT_FOUND"}]}
        assert request.path == "/api/metadata", request.path
        name = request.body["input"]
        if name == self.interrupt_on:
            _thread.interrupt_main()
        if name in self.reset_on:
            return None
        status = self.push_status.get(name, 200)
        if status != 200:
            return status, {}, {"error": "scripted"}
        codes = [{"code": "OK" if f["pattern"] in self.stored else "ADDED"} for f in request.body["funcs"]]
        self.stored.update(f["pattern"] for f in request.body["funcs"])
        return 200, {}, {"results": codes}


def _handler(fake: FakeLumina) -> type[BaseHTTPRequestHandler]:
    class Handler(BaseHTTPRequestHandler):
        def do_POST(self) -> None:
            length = int(self.headers.get("Content-Length", "0"))
            request = Request(self.path, self.headers.get("Authorization"), json.loads(self.rfile.read(length)))
            fake.requests.append(request)
            answer = fake.answer(request)
            if answer is None:
                # Linger 0: close with RST, not FIN.
                self.connection.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
                self.close_connection = True
                self.connection.close()
                return
            status, headers, body = answer
            payload = json.dumps(body).encode()
            self.send_response(status)
            for name, value in headers.items():
                self.send_header(name, value)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

        def finish(self) -> None:
            try:
                super().finish()
            except OSError:
                pass  # a reset connection

        def log_message(self, format: str, *args: Any) -> None:
            pass

    return Handler


@contextlib.contextmanager
def serve_lumina(tls: ssl.SSLContext | None = None) -> Generator[FakeLumina, None, None]:
    """A FakeLumina on a free local port (over HTTPS with ``tls``); the proxy variables are cleared by conftest."""
    fake = FakeLumina()
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), _handler(fake))
    if tls is not None:
        httpd.socket = tls.wrap_socket(httpd.socket, server_side=True)
    fake.url = f"{'https' if tls else 'http'}://127.0.0.1:{httpd.server_port}"
    thread = threading.Thread(target=httpd.serve_forever, args=(0.05,), daemon=True)
    thread.start()
    try:
        yield fake
    finally:
        httpd.shutdown()
        httpd.server_close()


@pytest.fixture
def lumina() -> Generator[FakeLumina, None, None]:
    """A fake Lumina server for ida-packs' server check and pushes."""
    with serve_lumina() as fake:
        yield fake


@pytest.fixture
def push_repo(cache_root: Path, monkeypatch: pytest.MonkeyPatch, lumina: FakeLumina) -> FakeBackend:
    backend = FakeBackend(_release_objects())
    use_backend(monkeypatch, backend)
    return backend


def _invoke(*args: str, env: dict[str, str] | None = None) -> Result:
    return CliRunner().invoke(packs, list(args), env=env, catch_exceptions=False)


def test_push_pushes_each_pack_and_records_state(push_repo: FakeBackend, lumina: FakeLumina) -> None:
    result = _invoke(
        "lumina", "push", "msvc/windows-all-x8*", "--server", lumina.url + "/", "--json", env={API_KEY_ENV: KEY}
    )
    assert result.exit_code == 0, result.output
    output = json.loads(result.output)
    assert output["server"] == lumina.url
    assert "uploader" not in output
    assert [(p["address"], p["source"]) for p in output["packs"]] == [
        ("msvc/windows-all-x86", "temp"),
        ("msvc/windows-all-x86_64", "temp"),
    ]
    assert any("is plain http" in w for w in output["packs"][0]["warnings"])
    assert output["total"]["pushed"] == 2 * ROWS_PER_PACK and output["total"]["packs"] == 2
    assert output["total"]["added"] == 2 * ROWS_PER_PACK

    # One member, one batch per pack, in order, and the key only ever in the header.
    assert [push["input"] for push in lumina.pushes] == ["lib-x86", "lib-x86_64"]
    assert all(len(push["funcs"]) == ROWS_PER_PACK for push in lumina.pushes)
    assert KEY not in result.output

    state = load_state(parse_server(lumina.url))
    assert set(state.packs) == {"msvc/windows-all-x86", "msvc/windows-all-x86_64"}
    assert state.packs["msvc/windows-all-x86"].totals.added == ROWS_PER_PACK
    assert not cached_pack_path(_pack("x86")).exists()  # temp download, not kept


def test_sync_pushes_what_is_missing_then_is_up_to_date(push_repo: FakeBackend, lumina: FakeLumina) -> None:
    env = {API_KEY_ENV: KEY, "HCLI_LUMINA_SERVER": lumina.url}
    assert _invoke("lumina", "push", "msvc/windows-all-x86", "--keep", env=env).exit_code == 0

    dry = json.loads(_invoke("lumina", "sync", "--dry-run", "--json", env=env).output)
    assert [(item["address"], item["action"]) for item in dry["plan"]] == [
        ("msvc/windows-all-arm64", "push"),
        ("msvc/windows-all-x86", "up_to_date"),
        ("msvc/windows-all-x86_64", "push"),
    ]
    assert [entry["address"] for entry in dry["packs"]] == ["msvc/windows-all-arm64", "msvc/windows-all-x86_64"]
    assert len(lumina.pushes) == 1  # the dry run pushed nothing

    human = _invoke("lumina", "sync", env=env)
    assert human.exit_code == 0, human.output
    assert f"SERVER HAS is what this machine recorded pushing to {lumina.host}" in human.output
    # The table shows labels; --json the slugs.
    assert "up to date" in human.output and "up_to_date" not in human.output
    assert (
        f"✓ msvc/windows-all-arm64 r2: {ROWS_PER_PACK} pushed · {ROWS_PER_PACK} added · 0 already present"
        in human.output
    )
    assert len(lumina.pushes) == 3

    done = json.loads(_invoke("lumina", "sync", "--json", env=env).output)
    assert {item["action"] for item in done["plan"]} == {"up_to_date"}
    assert done["packs"] == []
    assert len(lumina.pushes) == 3


def test_sync_upgrades_a_pack_recorded_with_other_bytes(push_repo: FakeBackend, lumina: FakeLumina) -> None:
    server = parse_server(lumina.url)
    pack = _pack("arm64")
    record_push(server, _record(pack.address, "d" * 64, revision=1))
    result = json.loads(
        _invoke("lumina", "sync", "--arch", "arm64", "--json", "--server", lumina.url, env={API_KEY_ENV: KEY}).output
    )
    assert [(item["server_has"], item["action"]) for item in result["plan"]] == [(1, "upgrade")]
    assert load_state(server).packs[pack.address].sha256 == pack.sha256


@pytest.mark.parametrize(
    ("status", "kind", "words"),
    [(401, "access_denied", "HTTP 401 Unauthorized"), (400, "server_refused", "HTTP 400 Bad Request")],
)
def test_push_maps_a_refusal_and_keeps_earlier_packs(
    push_repo: FakeBackend, lumina: FakeLumina, status: int, kind: str, words: str
) -> None:
    lumina.push_status["lib-x86"] = status
    result = _invoke("lumina", "push", "msvc/windows-all-x86", "--server", lumina.url, "--json", env={API_KEY_ENV: KEY})
    assert result.exit_code == 1
    error = json.loads(result.output)
    assert error["kind"] == kind
    assert error["error"].startswith("Could not push msvc/windows-all-x86 r2: ")
    assert f"batch rejected with {words}" in error["error"]
    assert error["completed"]["packs"] == []
    assert load_state(parse_server(lumina.url)).packs == {}


def test_push_human_output(push_repo: FakeBackend, lumina: FakeLumina) -> None:
    result = _invoke("lumina", "push", "msvc/windows-all-x86", "--server", lumina.url, env={API_KEY_ENV: KEY})
    assert result.exit_code == 0, result.output
    assert "• lumina msvc/windows-all-x86 r2: downloaded to temp, sha256 ✓" in result.output
    assert f"↑ pushing 1,001 functions to {lumina.url} …" in result.output
    assert f"✓ msvc/windows-all-x86 r2: {ROWS_PER_PACK} pushed · {ROWS_PER_PACK} added" in result.output
    assert KEY not in result.output


def test_push_without_a_key_fails_before_anything_runs(push_repo: FakeBackend, lumina: FakeLumina) -> None:
    result = _invoke("lumina", "push", "msvc/windows-all-x86", "--server", lumina.url, "--json")
    assert result.exit_code == 1
    error = json.loads(result.output)
    assert error["kind"] == "missing_api_key"
    assert error["hint"].startswith("export LUMINA_API_KEY=")
    assert push_repo.reads == []
    assert lumina.requests == []


def test_push_without_a_server(push_repo: FakeBackend) -> None:
    result = _invoke("lumina", "push", "msvc/windows-all-x86", "--json", env={API_KEY_ENV: KEY})
    assert result.exit_code == 1
    assert json.loads(result.output)["kind"] == "invalid_server"


def test_dry_run_downloads_and_pushes_nothing(
    push_repo: FakeBackend, lumina: FakeLumina, isolated_push_env: Path
) -> None:
    # No key: a dry run reports it instead of failing.
    result = _invoke("lumina", "push", "msvc/*", "--server", lumina.url, "--dry-run", "--json")
    assert result.exit_code == 0, result.output
    output = json.loads(result.output)
    assert output["dry_run"] is True
    assert output["api_key"] is None
    assert "uploader" not in output
    assert [entry["source"] for entry in output["packs"]] == ["would_download"] * 3
    assert push_repo.reads == ["lumina/release"]
    assert lumina.requests == []
    assert not isolated_push_env.exists()


def test_a_pack_that_does_not_match_the_release_pushes_nothing(push_repo: FakeBackend, lumina: FakeLumina) -> None:
    # The repository serves other bytes than the Release lists: refused before any push.
    key = next(k for k in push_repo.objects if k.endswith("windows-all-x86/pack"))
    push_repo.objects[key] = PAYLOADS["arm64"]
    result = _invoke("lumina", "push", "msvc/windows-all-x86", "--server", lumina.url, "--json", env={API_KEY_ENV: KEY})
    assert result.exit_code == 1
    assert json.loads(result.output)["kind"] == "integrity"
    assert lumina.pushes == []


def test_ctrl_c_during_a_push_stops_with_the_packs_already_pushed(push_repo: FakeBackend, lumina: FakeLumina) -> None:
    lumina.interrupt_on = "lib-x86"
    result = _invoke("lumina", "push", "msvc/*", "--server", lumina.url, "--json", env={API_KEY_ENV: KEY})
    assert result.exit_code == 1
    error = json.loads(result.output)
    assert error["kind"] == "interrupted"
    assert error["error"] == "Interrupted while pushing msvc/windows-all-x86 r2."
    assert [entry["address"] for entry in error["completed"]["packs"]] == ["msvc/windows-all-arm64"]


# push --from: pack files on disk, no login, no portal


def _local_packs(root: Path) -> Path:
    """The folder ``get -o`` writes: <root>/lumina/msvc/<published filename>."""
    for arch in ARCHES:
        path = root / "lumina" / "msvc" / _pack(arch).filename
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(PAYLOADS[arch])
    return root


def test_push_from_a_folder_needs_no_login_or_portal(
    push_repo: FakeBackend, lumina: FakeLumina, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    log_out(monkeypatch)
    root = _local_packs(tmp_path / "packs")
    result = _invoke("lumina", "push", "--from", str(root), "--server", lumina.url, "--json", env={API_KEY_ENV: KEY})
    assert result.exit_code == 0, result.output
    output = json.loads(result.output)
    assert output["from"] == [str(root)]
    assert "snapshot" not in output
    assert [Path(p["path"]).name for p in output["packs"]] == [_pack(arch).filename for arch in ARCHES]
    assert output["packs"][0]["size"] == len(PAYLOADS["arm64"])
    assert output["total"]["packs"] == 3 and output["total"]["added"] == 3 * ROWS_PER_PACK
    assert [push["input"] for push in lumina.pushes] == ["lib-arm64", "lib-x86", "lib-x86_64"]
    assert push_repo.reads == []
    # Not recorded: there is no Release to tie the files to.
    assert load_state(parse_server(lumina.url)).packs == {}


def test_push_from_files_human_output(push_repo: FakeBackend, lumina: FakeLumina, tmp_path: Path) -> None:
    root = _local_packs(tmp_path / "packs")
    file = root / "lumina" / "msvc" / _pack("x86").filename
    # A file given twice (once inside a folder) is pushed once.
    args = ["--from", str(file), "--from", str(root / "lumina"), "--server", lumina.url]
    result = _invoke("lumina", "push", *args, env={API_KEY_ENV: KEY})
    assert result.exit_code == 0, result.output
    assert f"• {file.name}: " in result.output
    assert f"• msvc/{_pack('arm64').filename}: " in result.output
    assert f"✓ msvc/{_pack('arm64').filename}: {ROWS_PER_PACK} pushed · {ROWS_PER_PACK} added" in result.output
    assert [push["input"] for push in lumina.pushes] == ["lib-x86", "lib-arm64", "lib-x86_64"]


def test_push_from_a_folder_skips_flirt_and_older_revisions(
    push_repo: FakeBackend, lumina: FakeLumina, tmp_path: Path
) -> None:
    root = _local_packs(tmp_path / "packs")
    msvc = root / "lumina" / "msvc"
    # get -o keeps every revision it downloaded; r10 sorts before r2 by name.
    (msvc / "windows-all-x86-r1.tar.zst").write_bytes(b"older")
    (msvc / "windows-all-x86-r10.tar.zst").write_bytes(PAYLOADS["x86"])
    # macOS leaves AppleDouble files beside each copied file on a FAT/exFAT stick.
    (msvc / "._windows-all-arm64-r1.tar.zst").write_bytes(b"\x00\x05\x16\x07")
    # get -o puts FLIRT packs beside the Lumina ones.
    flirt = root / "flirt" / "msvc" / "windows-all-x86-r1.tar.zst"
    flirt.parent.mkdir(parents=True)
    flirt.write_bytes(b"not a lumina pack")
    result = _invoke("lumina", "push", "--from", str(root), "--server", lumina.url, "--dry-run", "--json")
    assert result.exit_code == 0, result.output
    assert [Path(entry["path"]).relative_to(msvc).as_posix() for entry in json.loads(result.output)["packs"]] == [
        _pack("arm64").filename,
        "windows-all-x86-r10.tar.zst",
        _pack("x86_64").filename,
    ]


def test_push_from_dry_run_reads_and_pushes_nothing(push_repo: FakeBackend, lumina: FakeLumina, tmp_path: Path) -> None:
    root = _local_packs(tmp_path / "packs")
    result = _invoke("lumina", "push", "--from", str(root), "--server", lumina.url, "--dry-run", "--json")
    assert result.exit_code == 0, result.output
    output = json.loads(result.output)
    assert output["api_key"] is None
    assert [entry["size"] for entry in output["packs"]] == [len(PAYLOADS[arch]) for arch in ARCHES]
    assert lumina.requests == []


def test_push_from_a_broken_pack_pushes_nothing(push_repo: FakeBackend, lumina: FakeLumina, tmp_path: Path) -> None:
    broken = tmp_path / "broken.tar.zst"
    broken.write_bytes(b"not a pack")
    result = _invoke("lumina", "push", "--from", str(broken), "--server", lumina.url, "--json", env={API_KEY_ENV: KEY})
    assert result.exit_code == 1
    error = json.loads(result.output)
    assert error["kind"] == "integrity"
    assert error["error"].startswith("Could not push broken.tar.zst: ")
    assert lumina.pushes == []


def test_push_from_a_folder_without_packs(push_repo: FakeBackend, lumina: FakeLumina, tmp_path: Path) -> None:
    result = _invoke(
        "lumina", "push", "--from", str(tmp_path), "--server", lumina.url, "--json", env={API_KEY_ENV: KEY}
    )
    assert result.exit_code == 1
    assert json.loads(result.output)["kind"] == "unknown_pack"
    assert lumina.requests == []


@pytest.mark.parametrize("args", [[], ["msvc/*", "--from", "."]])
def test_push_needs_exactly_one_of_packs_and_from(push_repo: FakeBackend, args: list[str]) -> None:
    result = CliRunner().invoke(packs, ["lumina", "push", *args, "--server", SERVER])
    assert result.exit_code == 2
    assert "--from" in result.output


def test_push_from_the_portal_still_needs_a_login(
    push_repo: FakeBackend, lumina: FakeLumina, monkeypatch: pytest.MonkeyPatch
) -> None:
    log_out(monkeypatch)
    result = _invoke("lumina", "push", "msvc/*", "--server", lumina.url, env={API_KEY_ENV: KEY})
    assert result.exit_code == 1
    assert "not logged in" in result.output
    assert push_repo.reads == [] and lumina.requests == []


# list shows what was pushed


def test_list_shows_pushed_revisions(push_repo: FakeBackend) -> None:
    server = parse_server(SERVER)
    record_push(server, _record("msvc/windows-all-x86", _pack("x86").sha256))
    record_push(server, _record("msvc/windows-all-arm64", "e" * 64, revision=1))
    output = json.loads(_invoke("lumina", "list", "--json", env={"HCLI_LUMINA_SERVER": SERVER}).output)
    assert output["lumina_server"] == SERVER
    pushed = {entry["address"]: entry["pushed"] for entry in output["packs"]}
    assert pushed["msvc/windows-all-x86"]["up_to_date"] is True
    assert pushed["msvc/windows-all-arm64"] == {
        "revision": 1,
        "sha256": "e" * 64,
        "pushed_at": "2026-11-02T10:00:00Z",
        "up_to_date": False,
    }
    assert pushed["msvc/windows-all-x86_64"] is None

    human = _invoke("lumina", "list", env={"HCLI_LUMINA_SERVER": SERVER}).output
    assert "cached ↑r2" not in human  # nothing is cached in this test
    assert "- ↑r2" in human and "- ↑r1" in human and "pushed to 127.0.0.1:18080" in human


def test_list_without_a_server_has_no_pushed_column(push_repo: FakeBackend) -> None:
    output = json.loads(_invoke("lumina", "list", "--json").output)
    assert "lumina_server" not in output
    assert all("pushed" not in entry for entry in output["packs"])
    assert os.environ.get("HCLI_LUMINA_SERVER") is None


# failing early: state, key, URL (before any pack download)


@pytest.mark.parametrize(
    ("content", "message"),
    [("{not json", "is unreadable"), (json.dumps({"schema_version": 99, "server": SERVER}), "schema_version 99")],
)
def test_push_with_bad_state_fails_before_downloading(
    push_repo: FakeBackend, lumina: FakeLumina, monkeypatch: pytest.MonkeyPatch, content: str, message: str
) -> None:
    path = state_path(parse_server(lumina.url))
    path.parent.mkdir(parents=True)
    path.write_text(content, encoding="utf-8")
    result = _invoke("lumina", "push", "msvc/*", "--server", lumina.url, "--json", env={API_KEY_ENV: KEY})
    assert result.exit_code == 1
    error = json.loads(result.output)
    assert error["kind"] == "invalid_state" and message in error["error"]
    assert "completed" not in error
    assert push_repo.reads == ["lumina/release"]
    assert lumina.requests == []


@pytest.mark.parametrize(
    ("status", "headers", "kind", "hint_part"),
    [
        (401, {}, "access_denied", "(or --api-key-file) is a valid importer key"),
        (403, {}, "access_denied", "valid importer key"),
        (404, {}, "invalid_server", "/api/metadata is appended"),
        (301, {"Location": "https://127.0.0.1:18080/"}, "invalid_server", "redirects are not followed"),
        (503, {}, "transient", "Lumina server is running"),
        (400, {}, "server_refused", "next-gen Lumina server"),
    ],
)
def test_push_checks_the_key_before_downloading(
    push_repo: FakeBackend,
    lumina: FakeLumina,
    monkeypatch: pytest.MonkeyPatch,
    status: int,
    headers: dict[str, str],
    kind: str,
    hint_part: str,
) -> None:
    lumina.status, lumina.headers = status, headers
    result = _invoke("lumina", "push", "msvc/*", "--server", lumina.url, "--json", env={API_KEY_ENV: KEY})
    assert result.exit_code == 1
    error = json.loads(result.output)
    assert (error["kind"], f"HTTP {status}" in error["error"]) == (kind, True)
    assert hint_part in error["hint"]
    assert KEY not in result.output
    assert push_repo.reads == ["lumina/release"]
    assert [request.path for request in lumina.requests] == ["/api/metadata/lookup"]
    if status == 301:
        assert "Location: https://127.0.0.1:18080/" in error["error"]  # the scripted Location


def test_a_wrong_key_is_refused_before_downloading(push_repo: FakeBackend, lumina: FakeLumina) -> None:
    result = _invoke("lumina", "push", "msvc/*", "--server", lumina.url, "--json", env={API_KEY_ENV: "hrlu_wrong"})
    assert result.exit_code == 1
    error = json.loads(result.output)
    assert error["kind"] == "access_denied" and "HTTP 401" in error["error"]
    assert error["hint"] == "check that LUMINA_API_KEY (or --api-key-file) is a valid importer key for this server"
    assert push_repo.reads == ["lumina/release"]
    assert [request.path for request in lumina.requests] == ["/api/metadata/lookup"]


def test_a_server_that_is_not_lumina_is_refused_before_downloading(push_repo: FakeBackend, lumina: FakeLumina) -> None:
    lumina.lookup_body = {"results": ""}
    result = _invoke("lumina", "push", "msvc/*", "--server", lumina.url, "--json", env={API_KEY_ENV: KEY})
    assert result.exit_code == 1
    error = json.loads(result.output)
    assert error["kind"] == "invalid_server"
    assert error["hint"].startswith(f"check that --server / HCLI_LUMINA_SERVER ({lumina.url})")
    assert push_repo.reads == ["lumina/release"]
    assert [request.path for request in lumina.requests] == ["/api/metadata/lookup"]


def test_a_tls_handshake_with_a_plain_http_server_is_a_tls_error(push_repo: FakeBackend, lumina: FakeLumina) -> None:
    server = lumina.url.replace("http://", "https://", 1)
    result = _invoke("lumina", "push", "msvc/*", "--server", server, "--json", env={API_KEY_ENV: KEY})
    assert result.exit_code == 1
    error = json.loads(result.output)
    assert error["kind"] == "tls"
    # Not a certificate problem: the hint points at the scheme and port, not at --ca-cert.
    assert "check the scheme and port" in error["hint"] and "--ca-cert" not in error["hint"]
    assert push_repo.reads == ["lumina/release"]
    assert lumina.requests == []


def test_push_key_check_network_failure(
    push_repo: FakeBackend, lumina: FakeLumina, monkeypatch: pytest.MonkeyPatch
) -> None:
    # A port nothing listens on: the probe's connection is refused.
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        closed = f"127.0.0.1:{probe.getsockname()[1]}"
    result = _invoke(
        "lumina", "push", "msvc/windows-all-x86", "--server", f"http://{closed}", "--json", env={API_KEY_ENV: KEY}
    )
    error = json.loads(result.output)
    assert error["kind"] == "transient"
    assert f"{closed}/api/metadata/lookup" in error["error"]
    assert error["hint"].startswith("check that the Lumina server is running")
    assert push_repo.reads == ["lumina/release"]


def test_push_with_only_an_api_key_file(push_repo: FakeBackend, lumina: FakeLumina, tmp_path: Path) -> None:
    key_file = tmp_path / "key"
    key_file.write_text(KEY + "\n", encoding="utf-8")
    key_file.chmod(0o600)
    result = _invoke(
        "lumina", "push", "msvc/windows-all-x86", "--server", lumina.url, "--api-key-file", str(key_file), "--json"
    )
    assert result.exit_code == 0, result.output
    # FakeLumina checks the Bearer key on the probe and on the push.
    assert [request.path for request in lumina.requests] == ["/api/metadata/lookup", "/api/metadata"]
    assert json.loads(result.output)["packs"][0]["address"] == "msvc/windows-all-x86"


def test_ca_cert_env_reaches_the_check_and_the_push(
    push_repo: FakeBackend, lumina: FakeLumina, monkeypatch: pytest.MonkeyPatch
) -> None:
    import certifi

    # Any PEM bundle: the server is plain http, so it is loaded but never needed.
    ca = Path(certifi.where())
    probe_cas: list[object] = []
    push_cas: list[object] = []
    real_check, real_push = ida_lumina.check_server, ida_lumina.push_packs

    def check(*args: Any, **kwargs: Any) -> None:
        probe_cas.append(kwargs["ca_cert"])
        real_check(*args, **kwargs)

    def push(*args: Any, **kwargs: Any) -> Any:
        push_cas.append(kwargs["ca_cert"])
        return real_push(*args, **kwargs)

    monkeypatch.setattr(ida_lumina, "check_server", check)
    monkeypatch.setattr(ida_lumina, "push_packs", push)
    env = {API_KEY_ENV: KEY, "HCLI_LUMINA_CA_CERT": str(ca)}
    result = _invoke("lumina", "push", "msvc/windows-all-x86", "--server", lumina.url, "--json", env=env)
    assert result.exit_code == 0, result.output
    assert (probe_cas, push_cas) == ([ca], [ca])


def test_dry_run_sends_no_key_check(push_repo: FakeBackend, lumina: FakeLumina) -> None:
    lumina.status = 401
    result = _invoke("lumina", "push", "msvc/*", "--server", lumina.url, "--dry-run", "--json", env={API_KEY_ENV: KEY})
    assert result.exit_code == 0, result.output
    assert lumina.requests == []


# failing (or not) after a successful push


def test_state_write_failure_after_a_push_warns_and_continues(
    push_repo: FakeBackend, lumina: FakeLumina, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    def unwritable(_server: object, record: PushRecord, _root: object = None) -> Path:
        raise LocalIOError("write", tmp_path / "state.json", PermissionError(13, "Permission denied"))

    monkeypatch.setattr(importlib.import_module("hcli.commands.packs.push"), "record_push", unwritable)
    result = _invoke("lumina", "push", "msvc/windows-all-x8*", "--server", lumina.url, "--json", env={API_KEY_ENV: KEY})
    assert result.exit_code == 0, result.output
    output = json.loads(result.output)
    assert [entry["recorded"] for entry in output["packs"]] == [False, False]
    assert len(lumina.pushes) == 2  # the second pack was still pushed
    warning = output["packs"][0]["warnings"][-1]
    assert warning.startswith("pushed, but not recorded for sync") and "Permission denied" in warning

    human = _invoke("lumina", "push", "msvc/windows-all-x86", "--server", lumina.url, env={API_KEY_ENV: KEY})
    assert human.exit_code == 0, human.output
    assert f"✓ msvc/windows-all-x86 r2: {ROWS_PER_PACK} pushed" in human.output
    assert "! msvc/windows-all-x86 r2: pushed, but not recorded for sync" in human.output


@pytest.mark.parametrize("command", ["push", "sync"])
def test_failure_mid_run_reports_the_packs_already_pushed(
    push_repo: FakeBackend, lumina: FakeLumina, command: str
) -> None:
    lumina.reset_on.add("lib-x86_64")  # a transport failure: transient, not retried
    args = ["lumina", "push", "msvc/*"] if command == "push" else ["lumina", "sync"]
    result = _invoke(*args, "--server", lumina.url, "--json", env={API_KEY_ENV: KEY})
    assert result.exit_code == 1
    error = json.loads(result.output)
    assert error["kind"] == "transient"
    assert error["hint"] == "re-run to push it (pushes are idempotent)"
    completed = error["completed"]
    assert [entry["address"] for entry in completed["packs"]] == ["msvc/windows-all-arm64", "msvc/windows-all-x86"]
    assert completed["total"]["pushed"] == 2 * ROWS_PER_PACK
    assert set(load_state(parse_server(lumina.url)).packs) == {"msvc/windows-all-arm64", "msvc/windows-all-x86"}

    human = _invoke(*args, "--server", lumina.url, env={API_KEY_ENV: KEY})
    assert human.exit_code == 1
    if command == "push":
        assert f"✓ msvc/windows-all-arm64 r2: {ROWS_PER_PACK} pushed" in human.output
    assert "✗ Could not push msvc/windows-all-x86_64 r2: " in human.output


# dry run: no side effects


def test_dry_run_creates_no_cache_folders(
    push_repo: FakeBackend, monkeypatch: pytest.MonkeyPatch, cache_root: Path, isolated_push_env: Path
) -> None:
    for args in (["lumina", "push", "msvc/*"], ["lumina", "sync"]):
        result = _invoke(*args, "--server", SERVER, "--dry-run", "--json")
        assert result.exit_code == 0, result.output
    assert not cache_root.parent.exists()  # no <cache>/packs
    assert not isolated_push_env.exists()


def test_dry_run_cached_uses_the_size_check(push_repo: FakeBackend, cache_root: Path) -> None:
    right, truncated = _pack("x86"), _pack("arm64")
    cache_root.mkdir(parents=True)
    cached_pack_path(right).write_bytes(b"?" * right.size)  # not hashed: the size is right
    cached_pack_path(truncated).write_bytes(b"short")
    output = json.loads(_invoke("lumina", "push", "msvc/*", "--server", SERVER, "--dry-run", "--json").output)
    sources = {entry["address"]: entry["source"] for entry in output["packs"]}
    assert sources == {
        "msvc/windows-all-arm64": "would_download",
        "msvc/windows-all-x86": "cached",
        "msvc/windows-all-x86_64": "would_download",
    }


# sync filters


@pytest.mark.parametrize(
    ("args", "message", "hint"),
    [
        (
            ["--arch", "armm64"],
            "No lumina pack has arch 'armm64' (available: arm64, x86, x86_64)",
            "did you mean arm64?",
        ),
        (["--component", "msvcc"], "No lumina pack has component 'msvcc' (available: msvc)", "did you mean msvc?"),
        (["--component", "zzz"], "has component 'zzz'", "hcli packs lumina list"),
    ],
)
def test_sync_filter_typo_is_an_unknown_pack(push_repo: FakeBackend, args: list[str], message: str, hint: str) -> None:
    result = _invoke("lumina", "sync", *args, "--server", SERVER, "--dry-run", "--json")
    assert result.exit_code == 1
    error = json.loads(result.output)
    assert error["kind"] == "unknown_pack"
    assert message in error["error"]
    assert hint in error["hint"]


# the server probes' TLS trust


def test_ca_bundle_loads_into_the_probe_context(tmp_path: Path) -> None:
    import certifi

    assert _verify(None) is True
    assert isinstance(_verify(Path(certifi.where())), ssl.SSLContext)
    garbage = tmp_path / "garbage.pem"
    garbage.write_text("not a certificate", encoding="utf-8")
    with pytest.raises(PacksError) as info:
        _verify(garbage)
    assert info.value.kind == "tls"
    with pytest.raises(PacksError) as info:
        _verify(tmp_path / "missing.pem")
    assert info.value.kind == "local_io"


def test_tls_failure_hints_the_ca_bundle() -> None:
    error = httpx.ConnectError("handshake failed")
    error.__context__ = ssl.SSLCertVerificationError("self-signed certificate")
    mapped = _request_error(error, parse_server("https://lumina.example.com"), "check it")
    assert mapped.kind == "tls"
    assert mapped.hint is not None and "--ca-cert" in mapped.hint and CA_CERT_ENV in mapped.hint


def test_refused_key_on_an_api_path_hints_the_base_url(push_repo: FakeBackend, lumina: FakeLumina) -> None:
    # The server answers unknown /api/metadata/... paths with 403 "admin privilege required".
    lumina.status = 403
    result = _invoke(
        "lumina", "push", "msvc/*", "--server", lumina.url + "/api/metadata", "--json", env={API_KEY_ENV: KEY}
    )
    error = json.loads(result.output)
    assert error["kind"] == "access_denied"
    assert "returned HTTP 403 Forbidden" in error["error"] and "admin privilege required" in error["error"]
    assert error["hint"].startswith(f"check that --server / HCLI_LUMINA_SERVER ({lumina.url}/api/metadata)")
    assert error["hint"].endswith(
        "otherwise check that LUMINA_API_KEY (or --api-key-file) is a valid importer key for this server"
    )
    assert lumina.requests[0].path == "/api/metadata/api/metadata/lookup"


def test_a_local_failure_during_the_push_keeps_its_kind(
    push_repo: FakeBackend, lumina: FakeLumina, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    # Errors are not rebuilt from their class (LocalIOError takes other arguments): context is added in place.
    def full_disk(dest: Path, _data: bytes) -> None:
        raise LocalIOError("write", dest, OSError(28, "No space left on device"))

    # Writing the Release entry ida-packs verifies the pack against.
    monkeypatch.setattr(importlib.import_module("hcli.commands.packs.push"), "write_atomic", full_disk)
    result = _invoke("lumina", "push", "msvc/windows-all-x86", "--server", lumina.url, "--json", env={API_KEY_ENV: KEY})
    assert result.exit_code == 1
    error = json.loads(result.output)
    assert error["kind"] == "local_io"
    assert error["error"].startswith("Could not push msvc/windows-all-x86 r2: Could not write ")
    assert "No space left on device" in error["error"] and "close any program" in error["hint"]
    assert lumina.pushes == []


# TLS: ida-packs' check refuses an untrusted certificate before any download


@pytest.fixture(scope="module")
def tls_files(tmp_path_factory: pytest.TempPathFactory) -> tuple[Path, ssl.SSLContext]:
    """A throwaway CA (its PEM) and a server context with a certificate it issued for 127.0.0.1 (needs openssl)."""
    if shutil.which("openssl") is None:
        pytest.skip("openssl is not installed")
    folder = tmp_path_factory.mktemp("tls")
    (folder / "ca.cnf").write_text(
        "[req]\ndistinguished_name = dn\nprompt = no\nx509_extensions = ext\n[dn]\nCN = hcli test CA\n"
        "[ext]\nbasicConstraints = critical, CA:TRUE\nkeyUsage = critical, keyCertSign, cRLSign\n"
        "subjectKeyIdentifier = hash\n",
        encoding="utf-8",
    )
    (folder / "leaf.cnf").write_text(
        "[req]\ndistinguished_name = dn\nprompt = no\n[dn]\nCN = 127.0.0.1\n"
        "[ext]\nsubjectAltName = IP:127.0.0.1\nbasicConstraints = CA:FALSE\n"
        "keyUsage = digitalSignature, keyEncipherment\nextendedKeyUsage = serverAuth\n",
        encoding="utf-8",
    )
    for command in (
        "req -x509 -newkey rsa:2048 -nodes -days 2 -keyout ca.key -out ca.pem -config ca.cnf",
        "req -newkey rsa:2048 -nodes -keyout leaf.key -out leaf.csr -config leaf.cnf",
        (
            "x509 -req -in leaf.csr -CA ca.pem -CAkey ca.key -CAcreateserial -days 2 -out leaf.pem "
            "-extfile leaf.cnf -extensions ext"
        ),
    ):
        subprocess.run(["openssl", *command.split()], cwd=folder, check=True, capture_output=True)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(folder / "leaf.pem", folder / "leaf.key")
    return folder / "ca.pem", context


@pytest.fixture
def tls_lumina(
    tls_files: tuple[Path, ssl.SSLContext], monkeypatch: pytest.MonkeyPatch
) -> Generator[FakeLumina, None, None]:
    # The native client trusts SSL_CERT_FILE/SSL_CERT_DIR instead of the system store: neither may name the CA.
    monkeypatch.delenv("SSL_CERT_FILE", raising=False)
    monkeypatch.delenv("SSL_CERT_DIR", raising=False)
    with serve_lumina(tls_files[1]) as fake:
        yield fake


def test_an_untrusted_certificate_is_refused_before_downloading(
    push_repo: FakeBackend, tls_lumina: FakeLumina, tls_files: tuple[Path, ssl.SSLContext]
) -> None:
    result = _invoke("lumina", "push", "msvc/*", "--server", tls_lumina.url, "--json", env={API_KEY_ENV: KEY})
    assert result.exit_code == 1
    error = json.loads(result.output)
    assert error["kind"] == "tls"
    assert "--ca-cert" in error["hint"] and CA_CERT_ENV in error["hint"]
    assert push_repo.reads == ["lumina/release"]
    assert tls_lumina.requests == []  # refused in the handshake

    trusted = _invoke(
        "lumina",
        "push",
        "msvc/windows-all-x86",
        "--server",
        tls_lumina.url,
        "--ca-cert",
        str(tls_files[0]),
        "--json",
        env={API_KEY_ENV: KEY},
    )
    assert trusted.exit_code == 0, trusted.output
    assert [request.path for request in tls_lumina.requests] == ["/api/metadata/lookup", "/api/metadata"]
    assert not any("plain http" in w for w in json.loads(trusted.output)["packs"][0]["warnings"])


def test_a_ca_bundle_without_certificates_hints_the_ca_option(
    push_repo: FakeBackend, lumina: FakeLumina, tmp_path: Path
) -> None:
    junk = tmp_path / "junk.pem"
    junk.write_text("not a certificate\n", encoding="utf-8")
    result = _invoke(
        "lumina", "push", "msvc/*", "--server", lumina.url, "--ca-cert", str(junk), "--json", env={API_KEY_ENV: KEY}
    )
    assert result.exit_code == 1
    error = json.loads(result.output)
    assert error["kind"] == "uploader_config"
    assert f"CA bundle {junk} holds no certificates" in error["error"]
    assert error["hint"] == f"point --ca-cert / {CA_CERT_ENV} at a PEM file of CA certificates"
    assert push_repo.reads == ["lumina/release"]
    assert lumina.requests == []


@pytest.mark.parametrize("retry_hint", ["check hint", RERUN_HINT])
def test_a_hintless_usage_failure_naming_the_ca_bundle_hints_the_ca_option(retry_hint: str) -> None:
    # The same mapping for the server check and for a push.
    ca_cert = Path("/etc/lumina/ca.pem")
    report = ida_lumina.Report(False, [], _no_totals())
    error = ida_packs.PackError("usage", f"CA bundle {ca_cert} holds no certificates", None, 1, report)  # type: ignore[arg-type]
    mapped = pack_error(error, parse_server(SERVER), retry_hint, ca_cert)
    assert (mapped.kind, mapped.hint) == (
        "uploader_config",
        f"point --ca-cert / {CA_CERT_ENV} at a PEM file of CA certificates",
    )
    # A usage failure about something else gets no CA advice.
    other = ida_packs.PackError("usage", "read pack /tmp/x.tar.zst: denied", None, 1, report)  # type: ignore[arg-type]
    assert pack_error(other, parse_server(SERVER), retry_hint, ca_cert).hint is None
    assert pack_error(error, parse_server(SERVER), retry_hint).hint is None


# doctor's key check: ida-packs' check_server, as push runs it


def _ready_transport() -> httpx.MockTransport:
    """doctor's readiness probe (httpx) answers ready; the key check goes to the real FakeLumina."""
    return httpx.MockTransport(lambda request: httpx.Response(200, json={"ready": True, "db": "up"}))


@pytest.mark.parametrize(
    ("key", "status", "kind"), [(KEY, Status.OK, None), ("hrlu_wrong", Status.FAIL, "access_denied")]
)
def test_doctor_checks_the_key_with_ida_packs(
    lumina: FakeLumina, monkeypatch: pytest.MonkeyPatch, key: str, status: Status, kind: str | None
) -> None:
    monkeypatch.setenv("HCLI_LUMINA_SERVER", lumina.url)
    monkeypatch.setenv(API_KEY_ENV, key)
    checks = {check.name: check for check in _doctor_check_server(_ready_transport())}
    assert checks["lumina server"].status is Status.OK
    assert (checks["lumina api key"].status, checks["lumina api key"].kind) == (status, kind)
    if status is Status.OK:
        assert checks["lumina api key"].detail == f"{API_KEY_ENV} accepted (read-only lookup)"
    # ida-packs' lookup (no patterns), not hcli's httpx one (a probe pattern).
    assert [(r.path, r.body) for r in lumina.requests] == [("/api/metadata/lookup", {"patterns": []})]


def test_doctor_reports_ida_packs_that_cannot_load(lumina: FakeLumina, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("HCLI_LUMINA_SERVER", lumina.url)
    monkeypatch.setenv(API_KEY_ENV, KEY)
    _failing_import(monkeypatch, ImportError("dlopen failed"))
    checks = {check.name: check for check in _doctor_check_server(_ready_transport())}
    assert (checks["lumina api key"].status, checks["lumina api key"].kind) == (Status.FAIL, "uploader_config")
    assert lumina.requests == []


# the API key file's permissions


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX permissions")
@pytest.mark.parametrize(("mode", "warns"), [(0o600, False), (0o644, True)])
def test_a_group_or_world_readable_key_file_warns(
    push_repo: FakeBackend, lumina: FakeLumina, tmp_path: Path, mode: int, warns: bool
) -> None:
    key_file = tmp_path / "key"
    key_file.write_text(f"\n  {KEY}\n", encoding="utf-8")
    key_file.chmod(mode)
    args = ["lumina", "push", "msvc/windows-all-x8*", "--server", lumina.url, "--api-key-file", str(key_file)]
    result = _invoke(*args, "--json")
    assert result.exit_code == 0, result.output
    warning = f"API key file {key_file} has mode 644; other users can read it (chmod 600 it)"
    output = json.loads(result.output)
    # Once for the run, not once per pack.
    assert output["warnings"] == ([warning] if warns else [])
    assert len(output["packs"]) == 2
    assert not any("other users can read it" in w for pack in output["packs"] for w in pack["warnings"])
    assert lumina.requests[-1].authorization == f"Bearer {KEY}"  # trimmed

    human = _invoke(*args)
    assert human.exit_code == 0, human.output
    assert human.output.count("other users can read it") == (1 if warns else 0)
    if warns:
        # Printed after the key check, before the first download.
        assert human.output.index("other users can read it") < human.output.index("msvc/windows-all-x86 r")


# ida-packs missing, unloadable, or not built for this platform


def _failing_import(monkeypatch: pytest.MonkeyPatch, error: ImportError) -> None:
    """``import ida_packs.lumina`` raises ``error``."""
    real_import = builtins.__import__

    def fake_import(name: str, *args: Any, **kwargs: Any) -> Any:
        if name == "ida_packs.lumina":
            raise error
        return real_import(name, *args, **kwargs)

    monkeypatch.setattr(builtins, "__import__", fake_import)


@pytest.mark.parametrize(
    ("environment", "supported"),
    [
        ({"sys_platform": "linux", "platform_machine": "x86_64"}, True),
        ({"sys_platform": "linux", "platform_machine": "aarch64"}, True),
        ({"sys_platform": "darwin", "platform_machine": "arm64"}, True),
        ({"sys_platform": "darwin", "platform_machine": "x86_64"}, True),
        ({"sys_platform": "win32", "platform_machine": "AMD64"}, True),
        ({"sys_platform": "win32", "platform_machine": "ARM64"}, True),
        ({"sys_platform": "linux", "platform_machine": "riscv64"}, False),
        ({"sys_platform": "win32", "platform_machine": "x86"}, False),
        ({"sys_platform": "freebsd14", "platform_machine": "amd64"}, False),
    ],
)
def test_ida_packs_platform_follows_the_dependency_marker(environment: dict[str, str], supported: bool) -> None:
    assert ida_packs_platform(environment) is supported


@pytest.mark.parametrize(("frozen", "hint"), [(False, "`pip install ida-packs`"), (True, "download hcli again")])
def test_require_ida_packs_when_it_is_not_installed(monkeypatch: pytest.MonkeyPatch, frozen: bool, hint: str) -> None:
    _failing_import(monkeypatch, ModuleNotFoundError("No module named 'ida_packs'", name="ida_packs"))
    push_module = importlib.import_module("hcli.commands.packs.push")
    monkeypatch.setattr(push_module, "is_binary", lambda: frozen)
    with pytest.raises(PushConfigError) as info:
        require_ida_packs()
    assert info.value.message == "Pushing Lumina packs needs the ida-packs package, which is not installed."
    assert info.value.hint is not None and hint in info.value.hint
    assert frozen is ("pip" not in info.value.hint)


def test_require_ida_packs_on_a_platform_without_it(monkeypatch: pytest.MonkeyPatch) -> None:
    _failing_import(monkeypatch, ModuleNotFoundError("No module named 'ida_packs'", name="ida_packs"))
    push_module = importlib.import_module("hcli.commands.packs.push")
    monkeypatch.setattr(push_module, "ida_packs_platform", lambda: False)
    with pytest.raises(PushConfigError) as info:
        require_ida_packs()
    assert "is not available on this platform" in info.value.message
    assert info.value.hint is not None and "pip" not in info.value.hint


@pytest.mark.parametrize(
    "error",
    [
        ImportError("dlopen(_native.abi3.so): symbol not found"),
        # A missing piece of ida-packs, not ida-packs itself.
        ModuleNotFoundError("No module named 'ida_packs._native'", name="ida_packs._native"),
    ],
)
def test_require_ida_packs_when_it_cannot_load(monkeypatch: pytest.MonkeyPatch, error: ImportError) -> None:
    _failing_import(monkeypatch, error)
    # Even where it has no build: it is there, so the failure is the load.
    monkeypatch.setattr(importlib.import_module("hcli.commands.packs.push"), "ida_packs_platform", lambda: False)
    with pytest.raises(PushConfigError) as info:
        require_ida_packs()
    assert info.value.message.startswith("Pushing Lumina packs needs the ida-packs package, which could not be loaded")
    assert str(error) in info.value.message


def test_push_without_ida_packs_fails_before_anything_runs(
    push_repo: FakeBackend, lumina: FakeLumina, monkeypatch: pytest.MonkeyPatch
) -> None:
    _failing_import(monkeypatch, ModuleNotFoundError("No module named 'ida_packs'", name="ida_packs"))
    result = _invoke("lumina", "push", "msvc/*", "--server", lumina.url, "--json", env={API_KEY_ENV: KEY})
    assert result.exit_code == 1
    assert json.loads(result.output)["kind"] == "uploader_config"
    assert push_repo.reads == ["lumina/release"]
    assert lumina.requests == []


# ida-packs failures as hcli's


@pytest.mark.parametrize("kind", typing.get_args(ida_packs.ErrorKind))
def test_every_ida_packs_failure_class_is_mapped(kind: str) -> None:
    error = ida_packs.PackError(kind, "it failed", None, 1, ida_lumina.Report(False, [], _no_totals()))  # type: ignore[arg-type]
    mapped = pack_error(error, parse_server(SERVER), "retry")
    expected = {
        "usage": "uploader_config",
        "verification": "integrity",
        "refused": "server_refused",
        "transient": "transient",
        "cancelled": "interrupted",
    }
    assert (mapped.kind, mapped.message) == (expected[kind], "it failed")


# The failure class ida-packs gives each hint code, and what hcli makes of it.
_HINT_CODES: dict[str, tuple[str, str, str]] = {
    "untrusted_certificate": ("usage", "tls", "--ca-cert"),
    "tls_handshake": ("transient", "tls", "check the scheme and port"),
    "not_lumina": ("usage", "invalid_server", "/api/metadata is appended"),
}


def _pack_failure(
    kind: str, hint: str | None = None, hint_code: str | None = None, status: int | None = None
) -> ida_packs.PackError:
    report = ida_lumina.Report(False, [], _no_totals())
    return ida_packs.PackError(kind, "returned HTTP 401 Unauthorized", hint, 1, report, hint_code, status)  # type: ignore[arg-type]


def test_the_hint_code_table_covers_every_hint_code() -> None:
    assert set(_HINT_CODES) == set(typing.get_args(ida_packs.HintCode))


@pytest.mark.parametrize("hint_code", typing.get_args(ida_packs.HintCode))
def test_every_ida_packs_hint_code_is_mapped(hint_code: str) -> None:
    kind, expected, hint_part = _HINT_CODES[hint_code]
    mapped = pack_error(_pack_failure(kind, "ida-packs' own advice", hint_code), parse_server(SERVER), "retry")
    assert mapped.kind == expected
    assert mapped.hint is not None and hint_part in mapped.hint and "ida-packs' own advice" not in mapped.hint


@pytest.mark.parametrize(
    ("status", "expected"),
    [
        (401, "access_denied"),
        (403, "access_denied"),
        (301, "invalid_server"),
        (302, "invalid_server"),
        (307, "invalid_server"),
        (308, "invalid_server"),
        (404, "invalid_server"),
        (400, "server_refused"),
        (413, "server_refused"),
        # The status comes from the field only: "HTTP 401" in the message alone is not a key problem.
        (None, "server_refused"),
    ],
)
def test_a_refusal_maps_by_its_status(status: int | None, expected: str) -> None:
    mapped = pack_error(_pack_failure("refused", "server advice", status=status), parse_server(SERVER), "retry")
    assert mapped.kind == expected
    if expected == "server_refused":
        assert mapped.hint == "server advice"


def test_a_transient_failure_with_a_status_stays_transient() -> None:
    mapped = pack_error(_pack_failure("transient", status=503), parse_server(SERVER), "retry")
    assert (mapped.kind, mapped.hint) == ("transient", "retry")


def test_an_unknown_hint_code_is_a_bug() -> None:
    with pytest.raises(AssertionError):
        pack_error(_pack_failure("usage", "advice", "exploded"), parse_server(SERVER), "retry")


def test_an_unknown_failure_class_is_a_bug() -> None:
    error = ida_packs.PackError("exploded", "it failed", None, 1, ida_lumina.Report(False, [], _no_totals()))  # type: ignore[arg-type]
    with pytest.raises(AssertionError):
        pack_error(error, parse_server(SERVER), "retry")


def _no_totals() -> ida_lumina.Totals:
    return ida_lumina.Totals(0, 0, 0, 0, 0, 0, 0, 0)


@contextlib.contextmanager
def _raising_progress(error: BaseException) -> Generator[Callable[[], None], None, None]:
    def advance() -> None:
        raise error

    yield advance


def test_an_error_raised_in_an_event_handler_is_a_pack_failure(
    push_repo: FakeBackend, lumina: FakeLumina, monkeypatch: pytest.MonkeyPatch
) -> None:
    push_module = importlib.import_module("hcli.commands.packs.push")
    calls: list[int] = []

    def progress(show: bool, description: str, total: int) -> Any:
        calls.append(total)
        if len(calls) == 1:
            return contextlib.nullcontext(None)  # the first pack pushes normally
        return _raising_progress(RuntimeError("terminal went away"))

    monkeypatch.setattr(push_module, "member_progress", progress)
    result = _invoke("lumina", "push", "msvc/*", "--server", lumina.url, "--json", env={API_KEY_ENV: KEY})
    assert result.exit_code == 1
    error = json.loads(result.output)
    assert error["kind"] == "repository_error"
    assert error["error"] == "Could not push msvc/windows-all-x86 r2: RuntimeError: terminal went away"
    assert [entry["address"] for entry in error["completed"]["packs"]] == ["msvc/windows-all-arm64"]


def test_a_panic_in_ida_packs_is_a_pack_failure(
    push_repo: FakeBackend, lumina: FakeLumina, monkeypatch: pytest.MonkeyPatch
) -> None:
    # pyo3's PanicException, which no module exports: a BaseException named so in module pyo3_runtime.
    panic = type("PanicException", (BaseException,), {"__module__": "pyo3_runtime"})

    def push(*args: Any, **kwargs: Any) -> Any:
        raise panic("index out of bounds")

    monkeypatch.setattr(ida_lumina, "push_packs", push)
    result = _invoke("lumina", "push", "msvc/windows-all-x86", "--server", lumina.url, "--json", env={API_KEY_ENV: KEY})
    assert result.exit_code == 1
    error = json.loads(result.output)
    assert error["error"] == "Could not push msvc/windows-all-x86 r2: ida-packs failed internally: index out of bounds"
    assert error["completed"]["packs"] == []


def test_other_base_exceptions_pass_through(
    push_repo: FakeBackend, lumina: FakeLumina, monkeypatch: pytest.MonkeyPatch
) -> None:
    def push(*args: Any, **kwargs: Any) -> Any:
        raise SystemExit(3)

    monkeypatch.setattr(ida_lumina, "push_packs", push)
    result = _invoke("lumina", "push", "msvc/windows-all-x86", "--server", lumina.url, "--json", env={API_KEY_ENV: KEY})
    # The exit status SystemExit asked for, not a push failure's.
    assert (result.exit_code, result.output) == (3, "")


# Ctrl-C and the progress bar


def test_interruptible_restores_the_previous_handler() -> None:
    def handler(signum: int, frame: Any) -> None:
        pass

    previous = signal.signal(signal.SIGINT, handler)
    try:
        with interruptible():
            assert signal.getsignal(signal.SIGINT) is signal.default_int_handler
        assert signal.getsignal(signal.SIGINT) is handler
        with pytest.raises(RuntimeError), interruptible():
            raise RuntimeError("push failed")
        assert signal.getsignal(signal.SIGINT) is handler
    finally:
        signal.signal(signal.SIGINT, previous)


def test_interruptible_leaves_python_s_handler_for_one_it_cannot_restore(monkeypatch: pytest.MonkeyPatch) -> None:
    # signal.signal returns None for a handler installed by C code, which Python cannot reinstall.
    installed: list[object] = []
    monkeypatch.setattr(signal, "signal", lambda _signum, handler: installed.append(handler))
    with interruptible():
        pass
    assert installed == [signal.default_int_handler, signal.default_int_handler]


def test_the_progress_bar_counts_members(
    push_repo: FakeBackend, lumina: FakeLumina, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("TERM", "xterm-256color")  # conftest's "dumb" turns rich's live display off
    stream = io.StringIO()
    terminal = Console(file=stream, force_terminal=True, width=120)
    monkeypatch.setattr(importlib.import_module("hcli.commands.packs.push"), "stderr_console", terminal)
    result = _invoke("lumina", "push", "msvc/windows-all-x86", "--server", lumina.url, env={API_KEY_ENV: KEY})
    assert result.exit_code == 0, result.output
    # The Release's member count is the total; the pack's one member was pushed.
    bar = re.sub(r"\x1b\[[0-9;?]*[A-Za-z]", "", stream.getvalue())
    assert "lumina msvc/windows-all-x86" in bar
    assert f"1/{_pack('x86').members} members" in bar
