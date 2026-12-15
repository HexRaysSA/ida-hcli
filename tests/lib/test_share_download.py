"""Shared files are user files: a download must return the share that was asked for."""

import asyncio
from collections.abc import Iterator
from pathlib import Path

import httpx
import pytest
from fixtures import temp_env_var

from hcli.lib.api.asset import download_shared_file
from hcli.lib.api.common import APIClient

FIRST = "https://storage.example/shares/aaa/report.idb"
SECOND = "https://storage.example/shares/bbb/report.idb"
SHARES = {FIRST: b"first share", SECOND: b"other share"}


@pytest.fixture
def cache(tmp_path: Path) -> Iterator[Path]:
    path = tmp_path / "cache"
    with temp_env_var("HCLI_CACHE_DIR", str(path)), temp_env_var("HCLI_API_KEY", "hrk_test_key"):
        yield path


def _client() -> APIClient:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, content=SHARES[str(request.url)])

    client = APIClient()
    client.client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    return client


def _download(url: str, target_dir: Path) -> Path:
    return Path(asyncio.run(download_shared_file(_client(), url, target_dir, "report.idb")))


def test_shares_with_same_name_and_size_keep_their_own_content(tmp_path: Path, cache: Path) -> None:
    assert len(SHARES[FIRST]) == len(SHARES[SECOND])

    first = _download(FIRST, tmp_path / "one")
    second = _download(SECOND, tmp_path / "two")

    assert first.read_bytes() == b"first share"
    assert second.read_bytes() == b"other share"
    assert not any(path.is_file() for path in cache.rglob("*"))
