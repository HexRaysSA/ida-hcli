"""``hcli packs lumina push`` against a real Lumina server.

Skipped unless LUMINA_SERVER_BIN names a Lumina server binary.
"""

from __future__ import annotations

import io
import json
import os
import re
import shutil
import socket
import subprocess
import tarfile
import tempfile
import time
from collections.abc import Callable, Generator
from pathlib import Path
from typing import Any

import httpx
import pyarrow as pa
import pytest
import zstandard
from click.testing import CliRunner
from conftest import FIXTURE_PACK, FIXTURE_PRODUCER, FIXTURE_RELEASE, FIXTURE_RETAINED_ROWS, FakeBackend, use_backend
from pyarrow import ipc

from hcli.commands.packs import packs
from hcli.lib.packs.models import PackFormat, Release
from hcli.lib.packs.repository import pack_key, release_key
from hcli.lib.packs.server import API_KEY_ENV, parse_server
from hcli.lib.packs.state import load_state

UNKNOWN_MD5 = "00112233445566778899aabbccddeeff"
ADMIN = ("ops", "ops-password-123")
IMPORTER = ("importer", "importer-password-123")
ADDRESS = "rust/windows-msvc-x86_64"

SERVER_BIN = os.environ.get("LUMINA_SERVER_BIN")
pytestmark = pytest.mark.skipif(not SERVER_BIN, reason="LUMINA_SERVER_BIN is not set (a pinned Lumina server build)")


class LuminaServer:
    """A throwaway Lumina server with a SQLite database, as the pack builder's tests start it."""

    def __init__(self, extra_env: dict[str, str] | None = None) -> None:
        assert SERVER_BIN is not None
        self.bin = SERVER_BIN
        self.work = Path(tempfile.mkdtemp(prefix="lumina-"))
        (self.work / "config").mkdir()
        (self.work / "db").mkdir()
        (self.work / "config/config.yaml").write_text(f"sqlite3:\n  path: {self.work / 'db/lumina.db'}\n")
        with socket.socket() as probe:
            probe.bind(("127.0.0.1", 0))
            port = probe.getsockname()[1]
        self.env = {
            **os.environ,
            "LS_WORK_DIR": str(self.work),
            "LS_HOST": "127.0.0.1",
            "LS_PORT": str(port),
            "LS_RPC_ENABLED": "false",
            "LS_RPC_TLS": "false",  # required even with RPC disabled
            **(extra_env or {}),
        }
        self.base = f"http://127.0.0.1:{port}"
        self._log = (self.work / "server.log").open("wb")
        self.process = subprocess.Popen(
            [self.bin, "start"],
            env=self.env,
            cwd=self.work,
            stdin=subprocess.DEVNULL,
            stdout=self._log,
            stderr=self._log,
        )
        deadline = time.monotonic() + 60
        while True:
            assert self.process.poll() is None, (self.work / "server.log").read_text()[-2000:]
            try:
                ready = httpx.get(f"{self.base}/api/health/ready", timeout=1)
                if ready.is_success and ready.json().get("ready") is True:
                    break
            except (httpx.HTTPError, ValueError):
                pass
            assert time.monotonic() < deadline, "Lumina server not ready"
            time.sleep(0.05)
        self.key = self._mint_key()

    def _account(self, user: tuple[str, str], admin: bool) -> None:
        command = [self.bin, "admin", "create", "--username", user[0], "--password", user[1]]
        subprocess.run(
            [*command, *([] if admin else ["--no-admin"])], env=self.env, cwd=self.work, check=True, capture_output=True
        )

    def _mint_key(self) -> str:
        """An importer key owned by a non-admin account, minted through the admin console."""
        self._account(ADMIN, True)
        self._account(IMPORTER, False)
        with httpx.Client(base_url=self.base, follow_redirects=False) as http:
            login = http.post("/admin/login", data={"user_name": ADMIN[0], "password": ADMIN[1], "next": "/admin"})
            assert login.status_code == 302
            session = next(
                v.split(";")[0].removeprefix("hr_admin_session=")
                for v in login.headers.get_list("set-cookie")
                if v.startswith("hr_admin_session=")
            )
            cookie = {"Cookie": f"hr_admin_session={session}"}
            users = http.get("/admin/users", headers=cookie).raise_for_status().text
            row = users.index(f">{IMPORTER[0]}</span>")
            match = re.match(r"\d+", users[row:].split("api-keys-btn-", 1)[1])
            assert match is not None
            page = http.post(f"/admin/api-keys/modal?user={match.group(0)}", headers=cookie, data={"name": "hcli-test"})
            key = max(re.findall(r"hrlu_[A-Za-z0-9_]+", page.raise_for_status().text), key=len)
        assert self.lookup([UNKNOWN_MD5], key)[0]["code"] == "NOT_FOUND"
        return key

    def lookup(self, md5s: list[str], key: str | None = None) -> list[dict[str, Any]]:
        response = httpx.post(
            f"{self.base}/api/metadata/lookup",
            headers={"Authorization": f"Bearer {key or self.key}"},
            json={"patterns": md5s},
            timeout=30,
        )
        return response.raise_for_status().json()["results"]

    def stop(self) -> None:
        self.process.terminate()
        self.process.wait(10)
        self._log.close()
        shutil.rmtree(self.work, ignore_errors=True)


@pytest.fixture
def start() -> Generator[Callable[..., LuminaServer], None, None]:
    servers: list[LuminaServer] = []

    def make(extra_env: dict[str, str] | None = None) -> LuminaServer:
        servers.append(LuminaServer(extra_env))
        return servers[-1]

    yield make
    for server in servers:
        server.stop()


@pytest.fixture
def fixture_repo(cache_root: Path, monkeypatch: pytest.MonkeyPatch) -> FakeBackend:
    """The portal serves the fixture Release and its one pack."""
    release = Release.model_validate_json(FIXTURE_RELEASE)
    backend = FakeBackend(
        {
            release_key(PackFormat.LUMINA): FIXTURE_RELEASE,
            pack_key(PackFormat.LUMINA, release.packs[0]): FIXTURE_PACK.read_bytes(),
        }
    )
    use_backend(monkeypatch, backend)
    return backend


def fixture_md5s() -> list[str]:
    """The MD5 of every row of the fixture pack's one member, read with pyarrow's reference reader."""
    with tarfile.open(
        fileobj=io.BytesIO(zstandard.ZstdDecompressor().stream_reader(FIXTURE_PACK.open("rb")).read()), mode="r:"
    ) as tar:
        member = tar.extractfile(f"arrows/{FIXTURE_PRODUCER}.arrow")
        assert member is not None
        table = ipc.open_file(pa.BufferReader(member.read())).read_all()
    return [md5.hex() for md5 in table.column("md5").to_pylist()]


def push(server: LuminaServer, key: str) -> Any:
    return CliRunner().invoke(
        packs,
        ["lumina", "push", ADDRESS, "--server", server.base, "--json"],
        env={API_KEY_ENV: key},
        catch_exceptions=False,
    )


def test_push_adds_every_row_and_is_idempotent(start: Callable[..., LuminaServer], fixture_repo: FakeBackend) -> None:
    server = start()
    md5s = fixture_md5s()
    assert len(md5s) == FIXTURE_RETAINED_ROWS
    assert {result["code"] for result in server.lookup(md5s)} == {"NOT_FOUND"}

    first = push(server, server.key)
    assert first.exit_code == 0, first.output
    total = json.loads(first.output)["total"]
    assert (total["pushed"], total["added"], total["ok"]) == (FIXTURE_RETAINED_ROWS, FIXTURE_RETAINED_ROWS, 0)
    assert {result["code"] for result in server.lookup(md5s)} == {"OK"}
    assert server.lookup([UNKNOWN_MD5])[0]["code"] == "NOT_FOUND"
    assert load_state(parse_server(server.base)).packs[ADDRESS].totals.added == FIXTURE_RETAINED_ROWS

    again = push(server, server.key)
    assert again.exit_code == 0, again.output
    total = json.loads(again.output)["total"]
    assert (total["pushed"], total["added"], total["ok"]) == (FIXTURE_RETAINED_ROWS, 0, FIXTURE_RETAINED_ROWS)


def test_a_wrong_key_is_refused_before_the_download(
    start: Callable[..., LuminaServer], fixture_repo: FakeBackend
) -> None:
    server = start()
    result = push(server, "hrlu_not_a_key")
    assert result.exit_code == 1
    error = json.loads(result.output)
    assert error["kind"] == "access_denied"
    assert "/api/metadata/lookup returned HTTP 401" in error["error"]
    assert error["hint"] == f"check that {API_KEY_ENV} (or --api-key-file) is a valid importer key for this server"
    assert fixture_repo.reads == [release_key(PackFormat.LUMINA)]
