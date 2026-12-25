"""Tests for the download counts in `hcli plugin search`."""

import contextlib
import io
import json
import threading
import zipfile
from collections.abc import Generator
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest
from fixtures import PLUGINS_DIR

from hcli.commands.plugin.search import collect_keyword_matches, get_recent_downloads
from hcli.lib.ida import COMMUNITY_REPO_NAME, HEXRAYS_REPO_NAME
from hcli.lib.ida.plugin.repo import Plugin, PluginArchiveIndex

# A response of the production server, saved without changes.
STATS_RESPONSE = (Path(__file__).parent.parent / "data" / "api" / "community-plugin-stats.json").read_bytes()


def make_plugins(*identities: tuple[str, str, str]) -> list[Plugin]:
    """Plugins with the given name, repository URL and description."""
    index = PluginArchiveIndex()
    source = PLUGINS_DIR / "plugin1" / "plugin1-v1.0.0.zip"
    for name, host, description in identities:
        buf = io.BytesIO()
        with zipfile.ZipFile(source) as src, zipfile.ZipFile(buf, "w") as dst:
            for item in src.infolist():
                data = src.read(item.filename)
                if item.filename.endswith("ida-plugin.json"):
                    doc = json.loads(data)
                    doc["plugin"]["name"] = name
                    doc["plugin"]["description"] = description
                    doc["plugin"]["urls"]["repository"] = host
                    data = json.dumps(doc).encode("utf-8")
                dst.writestr(item, data)
        index.index_plugin_archive(buf.getvalue(), f"file:///{name}.zip")
    return index.get_plugins()


@contextlib.contextmanager
def serve_response(status: int, body: bytes) -> Generator[str, None, None]:
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            self.send_response(status if self.path == "/api/plugins/community/stats" else 404)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, format: str, *args: object) -> None:
            pass

    httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=httpd.serve_forever, args=(0.05,), daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{httpd.server_port}"
    finally:
        httpd.shutdown()
        httpd.server_close()


def from_community(plugin: Plugin) -> str:
    return COMMUNITY_REPO_NAME


def search_names(plugins: list[Plugin], query: str, downloads: dict[str, int]) -> list[str]:
    recent_downloads = {(p.name, p.host): downloads[p.name] for p in plugins}
    matches = collect_keyword_matches(plugins, query, "9.2", "linux-x86_64", [], recent_downloads=recent_downloads)
    return [match.name for match in matches]


KEYWORD_PLUGINS = [
    ("alpha", "https://github.com/a/alpha", "finds yara matches"),
    ("beta", "https://github.com/a/beta", "finds yara matches"),
    ("yara-one", "https://github.com/a/yara-one", "a scanner"),
    ("yara-two", "https://github.com/a/yara-two", "a scanner"),
]


def test_keyword_search_lists_name_matches_first_then_most_downloaded():
    downloads = {"alpha": 5, "beta": 900, "yara-one": 1, "yara-two": 20}
    assert search_names(make_plugins(*KEYWORD_PLUGINS), "YARA", downloads) == ["yara-two", "yara-one", "beta", "alpha"]


def test_search_without_query_stays_alphabetical():
    downloads = {"alpha": 5, "beta": 900, "yara-one": 1, "yara-two": 20}
    assert search_names(make_plugins(*KEYWORD_PLUGINS), "", downloads) == ["alpha", "beta", "yara-one", "yara-two"]


def test_keyword_search_keeps_repository_groups():
    """A private plugin has no count, and must not move below the community plugins."""
    plugins = make_plugins(*KEYWORD_PLUGINS)

    def repo_of(plugin: Plugin) -> str:
        return HEXRAYS_REPO_NAME if plugin.name == "alpha" else COMMUNITY_REPO_NAME

    matches = collect_keyword_matches(
        plugins,
        "yara",
        "9.2",
        "linux-x86_64",
        [],
        repo_of=repo_of,
        recent_downloads={(p.name, p.host): 10 for p in plugins if p.name != "alpha"},
    )

    assert [match.name for match in matches] == ["alpha", "yara-one", "yara-two", "beta"]


def test_recent_downloads_reads_server_response():
    plugins = make_plugins(
        ("ida-mcp", "https://github.com/hexrayssa/ida-mcp", "d"),
        ("never-downloaded", "https://github.com/a/never-downloaded", "d"),
    )
    expected = {p["name"]: p["downloads_recent"] for p in json.loads(STATS_RESPONSE)["plugins"]}["ida-mcp"]

    with serve_response(200, STATS_RESPONSE) as url:
        recent_downloads = get_recent_downloads(plugins, from_community, url + "/")

    assert recent_downloads == {
        ("ida-mcp", "https://github.com/hexrayssa/ida-mcp"): expected,
        ("never-downloaded", "https://github.com/a/never-downloaded"): 0,
    }


def test_recent_downloads_has_no_count_for_plugins_of_other_repositories():
    plugins = make_plugins(
        ("ida-mcp", "https://github.com/hexrayssa/ida-mcp", "d"),
        ("private", "https://github.com/a/private", "d"),
    )

    def repo_of(plugin: Plugin) -> str:
        return HEXRAYS_REPO_NAME if plugin.name == "private" else COMMUNITY_REPO_NAME

    with serve_response(200, STATS_RESPONSE) as url:
        recent_downloads = get_recent_downloads(plugins, repo_of, url)

    assert list(recent_downloads) == [("ida-mcp", "https://github.com/hexrayssa/ida-mcp")]


@pytest.mark.parametrize(("status", "body"), [(503, b""), (200, b"<html>"), (200, b'{"plugins": [{"name": "x"}]}')])
def test_search_works_without_download_counts(status, body):
    plugins = make_plugins(*KEYWORD_PLUGINS)

    with serve_response(status, body) as url:
        assert get_recent_downloads(plugins, from_community, url) == {}


def test_search_works_with_a_malformed_api_url():
    assert get_recent_downloads(make_plugins(*KEYWORD_PLUGINS), from_community, "http://localhost:xx") == {}


def test_search_works_when_the_server_is_unreachable():
    with serve_response(200, b"") as url:
        pass
    assert get_recent_downloads(make_plugins(*KEYWORD_PLUGINS), from_community, url) == {}


def test_search_shows_the_latest_compatible_version():
    index = PluginArchiveIndex()
    for version, ida_version in (("1.0.0", "9.0"), ("2.0.0", "9.3")):
        buf = io.BytesIO()
        source = PLUGINS_DIR / "plugin1" / "plugin1-v1.0.0.zip"
        with zipfile.ZipFile(source) as src, zipfile.ZipFile(buf, "w") as dst:
            for item in src.infolist():
                data = src.read(item.filename)
                if item.filename.endswith("ida-plugin.json"):
                    doc = json.loads(data)
                    doc["plugin"]["version"] = version
                    doc["plugin"]["idaVersions"] = [ida_version]
                    data = json.dumps(doc).encode("utf-8")
                dst.writestr(item, data)
        index.index_plugin_archive(buf.getvalue(), f"file:///plugin1-{version}.zip")

    [match] = collect_keyword_matches(index.get_plugins(), "", "9.0", "linux-x86_64", [])

    assert (match.version, match.compatible) == ("1.0.0", True)
