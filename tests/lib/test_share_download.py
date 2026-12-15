"""Shared files are user files: a download must give the requested share and keep local files on failure."""

import asyncio
from collections.abc import AsyncIterator, Callable, Iterator
from pathlib import Path

import httpx
import pytest
from fixtures import temp_env_var

from hcli.lib.api.asset import download_shared_file
from hcli.lib.api.common import APIClient

FIRST = "https://storage.example/shares/aaa/report.idb"
SECOND = "https://storage.example/shares/bbb/report.idb"
SHARES = {FIRST: b"first share", SECOND: b"other share"}


@pytest.fixture(autouse=True)
def isolated_env(tmp_path: Path) -> Iterator[None]:
    with temp_env_var("HCLI_CACHE_DIR", str(tmp_path / "cache")), temp_env_var("HCLI_API_KEY", "hrk_test_key"):
        yield


def _download(handler: Callable[[httpx.Request], httpx.Response], url: str, target_dir: Path) -> Path:
    client = APIClient()
    client.client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    return Path(asyncio.run(download_shared_file(client, url, target_dir, "report.idb")))


def _serve_shares(request: httpx.Request) -> httpx.Response:
    return httpx.Response(200, content=SHARES[str(request.url)])


def test_shares_with_same_name_and_size_keep_their_own_content(tmp_path: Path) -> None:
    assert len(SHARES[FIRST]) == len(SHARES[SECOND])

    first = _download(_serve_shares, FIRST, tmp_path / "one")
    second = _download(_serve_shares, SECOND, tmp_path / "two")

    assert first.read_bytes() == b"first share"
    assert second.read_bytes() == b"other share"


def _drop_connection(request: httpx.Request) -> httpx.Response:
    async def body() -> AsyncIterator[bytes]:
        yield b"partial"
        raise httpx.ReadError("connection lost")

    return httpx.Response(200, content=body())


def test_interrupted_download_keeps_the_existing_file(tmp_path: Path) -> None:
    target_dir = tmp_path / "out"
    target_dir.mkdir()
    existing = target_dir / "report.idb"
    existing.write_bytes(b"local work")

    with pytest.raises(httpx.ReadError):
        _download(_drop_connection, FIRST, target_dir)

    assert existing.read_bytes() == b"local work"
    assert [path.name for path in target_dir.iterdir()] == ["report.idb"]
