"""Credentialed requests must not carry hcli credentials off the API origin."""

import asyncio
from pathlib import Path

import httpx
import pytest

from hcli.env import ENV
from hcli.lib.api.common import APIClient, _AsyncClient

API = "https://api.example"
KEY = "hrk_test_secret"
PAYLOAD = b"payload"
FOREIGN = "https://attacker.example/loot.bin"


@pytest.fixture(autouse=True)
def api_env(tmp_path, monkeypatch):
    # ENV reads these once, at import, so the attributes are what count.
    monkeypatch.setattr(ENV, "HCLI_API_URL", API)
    monkeypatch.setattr(ENV, "HCLI_API_KEY", KEY)
    monkeypatch.setenv("HCLI_CACHE_DIR", str(tmp_path / "cache"))


def _client(routes: dict[str, httpx.Response]) -> tuple[APIClient, list[httpx.Request]]:
    """APIClient answering each absolute URL from ``routes``; records every request."""
    requests: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        url = str(request.url.copy_with(query=None))
        if url not in routes:
            raise AssertionError(f"unexpected request: {request.method} {url}")
        return routes[url]

    client = APIClient()
    client.client = _AsyncClient(base_url=API, transport=httpx.MockTransport(handler))
    return client, requests


def _redirect(location: str) -> httpx.Response:
    return httpx.Response(302, headers={"location": location})


def _download(client: APIClient, url: str, target: Path, **kwargs) -> str:
    return asyncio.run(client.download_file(url, target_dir=target, auth=True, **kwargs))


def _key_by_host(requests: list[httpx.Request]) -> list[tuple[str, str, str | None]]:
    return [(r.method, r.url.host, r.headers.get("x-api-key")) for r in requests]


def test_api_key_not_forwarded_on_cross_origin_redirect(tmp_path):
    client, requests = _client(
        {
            f"{API}/api/assets/s/abc": _redirect(FOREIGN),
            FOREIGN: httpx.Response(200, content=PAYLOAD),
        }
    )

    path = _download(client, f"{API}/api/assets/s/abc", tmp_path / "out")

    assert Path(path).read_bytes() == PAYLOAD
    assert _key_by_host(requests) == [("GET", "api.example", KEY), ("GET", "attacker.example", None)]


def test_cache_revalidation_head_does_not_leak_api_key(tmp_path):
    cached = tmp_path / "cache" / "downloads" / "k"
    cached.parent.mkdir(parents=True)
    cached.write_bytes(PAYLOAD)
    client, requests = _client(
        {
            f"{API}/dl": _redirect(FOREIGN),
            FOREIGN: httpx.Response(200, headers={"content-length": str(len(PAYLOAD))}),
        }
    )

    _download(client, f"{API}/dl", tmp_path / "out", asset_key="k")

    assert _key_by_host(requests) == [("HEAD", "api.example", KEY), ("HEAD", "attacker.example", None)]


def test_server_supplied_foreign_url_never_gets_api_key(tmp_path):
    # Asset.url comes straight from a server response.
    client, requests = _client({FOREIGN: httpx.Response(200, content=PAYLOAD)})

    _download(client, FOREIGN, tmp_path / "out", cache=False)

    assert _key_by_host(requests) == [("GET", "attacker.example", None)]


@pytest.mark.parametrize(
    "lookalike",
    [
        "http://api.example/dl",  # downgrade
        "https://api.example:8443/dl",  # other port
        "https://api.example.attacker.example/dl",  # suffix trick
    ],
)
def test_lookalike_origins_get_no_api_key(tmp_path, lookalike):
    client, requests = _client(
        {
            f"{API}/start": _redirect(lookalike),
            lookalike: httpx.Response(200, content=PAYLOAD),
        }
    )

    _download(client, f"{API}/start", tmp_path / "out", cache=False)

    assert requests[1].headers.get("x-api-key") is None


def test_same_origin_redirect_keeps_api_key(tmp_path):
    client, requests = _client(
        {
            f"{API}/old": _redirect("/new"),
            f"{API}/new": httpx.Response(200, content=PAYLOAD),
        }
    )

    _download(client, f"{API}/old", tmp_path / "out", cache=False)

    assert [r.headers.get("x-api-key") for r in requests] == [KEY, KEY]


def test_key_stays_dropped_after_bouncing_through_foreign_host(tmp_path):
    # Once a hop leaves the API origin the credential is gone for the rest of the chain,
    # so an open redirect cannot steer a credentialed request back through itself.
    client, requests = _client(
        {
            f"{API}/a": _redirect(FOREIGN),
            FOREIGN: _redirect(f"{API}/b"),
            f"{API}/b": httpx.Response(200, content=PAYLOAD),
        }
    )

    _download(client, f"{API}/a", tmp_path / "out", cache=False)

    assert _key_by_host(requests) == [
        ("GET", "api.example", KEY),
        ("GET", "attacker.example", None),
        ("GET", "api.example", None),
    ]


def test_json_calls_keep_api_key_on_api_origin():
    client, requests = _client({f"{API}/api/me": httpx.Response(200, json={})})

    asyncio.run(client.get_json("/api/me"))

    assert requests[0].headers.get("x-api-key") == KEY
