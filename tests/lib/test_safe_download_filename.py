"""Server-supplied download names must stay inside the directory the user chose.

Portal filenames, URL path tails, and release asset names are joined onto a
local directory. These cases are names that have been uploaded or are shaped
like the ones that have: POSIX traversal, Windows separators, drive and UNC
prefixes, and a normal name.
"""

import asyncio
from pathlib import Path, PurePosixPath, PureWindowsPath

import httpx
import pytest

from hcli.commands.share.get import resolve_share_output
from hcli.lib.api.common import APIClient
from hcli.lib.ida.plugin.repo.github import GitHubReleaseAsset, get_release_asset_cache, set_release_asset_cache
from hcli.lib.update.release import asset_destination
from hcli.lib.util.io import ensure_within_directory, safe_download_filename

PAYLOAD = b"payload"
URL = "https://storage.example/bucket/sample.bin?sig=abc"

# (portal or asset name, local component that may be joined onto the download directory)
CASES = [
    ("report.idb", "report.idb"),
    ("My Report (final).idb", "My Report (final).idb"),
    (".hidden.idb", ".hidden.idb"),
    ("sub/../hcli_probe.txt", "hcli_probe.txt"),
    ("sub/../hcli_probe*.txt", "hcli_probe_.txt"),
    (
        "..\\..\\AppData\\Roaming\\Microsoft\\Windows\\Start Menu\\Programs\\Startup\\pwn-final.txt",
        "pwn-final.txt",
    ),
    ("/tmp/mine/victim/ABS_WRITE.txt", "ABS_WRITE.txt"),
    ("C:\\Windows\\System32\\evil.dll", "evil.dll"),
    ("C:evil.dll", "evil.dll"),
    ("\\\\server\\share\\evil.dll", "evil.dll"),
    ("\\\\?\\C:\\Windows\\System32\\evil.dll", "evil.dll"),
    ("foo/../../etc/passwd", "passwd"),
    ("", "download"),
    (".", "download"),
    ("..", "download"),
    (".. ", "download"),
    ("foo/..", "download"),
    ("...", "download"),
    ("notes:final.txt", "notes_final.txt"),
    ("foo\x00/../../etc/passwd", "passwd"),
]


def _confined(root: PurePosixPath | PureWindowsPath, name: str) -> None:
    """A single safe component joins under ``root`` on this path flavour."""
    child = root / name
    assert child.parent == root
    assert child.name == name
    assert "/" not in name and "\\" not in name and ":" not in name
    assert name not in ("", ".", "..")


@pytest.mark.parametrize(("raw", "expected"), CASES)
def test_safe_download_filename_reduces_to_one_component(raw: str, expected: str) -> None:
    assert safe_download_filename(raw) == expected
    # Applying it twice does not rename a name that is already safe.
    assert safe_download_filename(expected) == expected


@pytest.mark.parametrize(("raw", "expected"), CASES)
def test_safe_name_stays_inside_on_posix_and_windows(raw: str, expected: str) -> None:
    name = safe_download_filename(raw)
    assert name == expected
    _confined(PurePosixPath("/downloads"), name)
    _confined(PureWindowsPath("C:/Users/victim/Downloads"), name)


def test_ensure_within_directory_rejects_parents_and_absolute_paths(tmp_path: Path) -> None:
    root = tmp_path / "downloads"
    root.mkdir()

    inside = ensure_within_directory(root, root / "report.idb")
    assert inside == (root / "report.idb").resolve()

    with pytest.raises(ValueError, match="outside"):
        ensure_within_directory(root, root / ".." / "outside.txt")
    with pytest.raises(ValueError, match="outside"):
        ensure_within_directory(root, Path("/tmp/mine/victim/ABS_WRITE.txt"))


def test_ensure_within_directory_rejects_symlink_that_points_outside(tmp_path: Path) -> None:
    root = tmp_path / "downloads"
    root.mkdir()
    secret = tmp_path / "secret"
    secret.write_bytes(b"nope")
    link = root / "report.idb"
    link.symlink_to(secret)

    with pytest.raises(ValueError, match="outside"):
        ensure_within_directory(root, link)
    assert secret.read_bytes() == b"nope"


def test_resolve_share_output_keeps_explicit_output_file(tmp_path: Path) -> None:
    chosen = tmp_path / "nested" / ".." / "renamed-file.idb"
    directory, filename, trusted = resolve_share_output(
        "..\\..\\AppData\\Roaming\\Startup\\pwn-final.txt",
        tmp_path / "ignored",
        chosen,
    )

    assert trusted is True
    assert filename == "renamed-file.idb"
    assert directory == tmp_path.resolve()


def test_resolve_share_output_reduces_portal_filename(tmp_path: Path) -> None:
    directory, filename, trusted = resolve_share_output(
        "..\\..\\AppData\\Roaming\\Microsoft\\Windows\\Start Menu\\Programs\\Startup\\pwn-final.txt",
        tmp_path / "downloads",
        None,
    )

    assert trusted is False
    assert filename == "pwn-final.txt"
    assert directory == (tmp_path / "downloads").resolve()
    _confined(PurePosixPath(directory.as_posix()), filename)
    _confined(PureWindowsPath("C:/downloads"), filename)


def test_asset_destination_confines_release_asset_name(tmp_path: Path) -> None:
    normal = asset_destination(tmp_path, "hcli-linux-x86_64")
    assert normal == (tmp_path / "hcli-linux-x86_64").resolve()

    probed = asset_destination(tmp_path, "..\\..\\Startup\\pwn-final.txt")
    assert probed == (tmp_path / "pwn-final.txt").resolve()
    assert probed.parent == tmp_path.resolve()


def _client() -> APIClient:
    def handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, content=PAYLOAD)

    client = APIClient()
    client.client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    return client


def _download(
    client: APIClient,
    target_dir: Path,
    *,
    target_filename: str | None = None,
    asset_key: str | None = None,
    cache: bool = False,
    trust_filename: bool = False,
) -> str:
    return asyncio.run(
        client.download_file(
            URL,
            target_dir=target_dir,
            target_filename=target_filename,
            asset_key=asset_key,
            cache=cache,
            trust_filename=trust_filename,
        )
    )


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("report.idb", "report.idb"),
        ("sub/../hcli_probe*.txt", "hcli_probe_.txt"),
        (
            "..\\..\\AppData\\Roaming\\Microsoft\\Windows\\Start Menu\\Programs\\Startup\\pwn-final.txt",
            "pwn-final.txt",
        ),
        ("/tmp/mine/victim/ABS_WRITE.txt", "ABS_WRITE.txt"),
        ("C:\\Windows\\System32\\evil.dll", "evil.dll"),
        ("\\\\server\\share\\evil.dll", "evil.dll"),
        ("../outside.txt", "outside.txt"),
    ],
)
def test_download_file_writes_server_filename_inside_target(tmp_path: Path, raw: str, expected: str) -> None:
    dest = tmp_path / "downloads"
    outside = tmp_path / "outside.txt"
    absolute = Path("/tmp/mine/victim/ABS_WRITE.txt")
    absolute_existed = absolute.exists()

    try:
        saved = Path(_download(_client(), dest, target_filename=raw, cache=False))
        assert saved == (dest / expected).resolve()
        assert saved.read_bytes() == PAYLOAD
        assert saved.parent == dest.resolve()
        assert not outside.exists()
        if not absolute_existed:
            assert not absolute.exists()
        # A rewritten portal string must not also be created as a literal filename.
        if raw != expected:
            assert not any(path.name == raw for path in dest.iterdir())
    finally:
        if not absolute_existed and absolute.is_file() and absolute.read_bytes() == PAYLOAD:
            absolute.unlink()


def test_download_file_trusted_output_name_is_not_rewritten(tmp_path: Path) -> None:
    """``--output-file`` passes the user's final component through unchanged."""
    dest = tmp_path / "downloads"
    saved = Path(_download(_client(), dest, target_filename="renamed-file.idb", trust_filename=True, cache=False))
    assert saved == (dest / "renamed-file.idb").resolve()
    assert saved.read_bytes() == PAYLOAD

    # A colon is illegal in a server-supplied name, but it is a legal POSIX name
    # when the user asked for it explicitly.
    explicit = Path(_download(_client(), dest, target_filename="notes: final.idb", trust_filename=True, cache=False))
    assert explicit.name == "notes: final.idb"
    assert explicit.read_bytes() == PAYLOAD
    # The same characters are replaced when the name comes from the server,
    # because Windows cannot create them.
    assert safe_download_filename("notes: final.idb") == "notes_ final.idb"


def test_download_file_trusted_parent_traversal_is_refused(tmp_path: Path) -> None:
    dest = tmp_path / "downloads"
    with pytest.raises(ValueError, match="outside"):
        _download(_client(), dest, target_filename="..", trust_filename=True, cache=False)
    assert not any(path.is_file() for path in tmp_path.rglob("*"))


def test_download_file_url_tail_cannot_escape(tmp_path: Path) -> None:
    dest = tmp_path / "downloads"

    def run(url: str) -> Path:
        return Path(asyncio.run(_client().download_file(url, target_dir=dest, cache=False)))

    dotted = run("https://storage.example/bucket/..")
    assert dotted == (dest / "download").resolve()
    assert dotted.read_bytes() == PAYLOAD

    nested = run("https://storage.example/foo/../../etc/passwd")
    assert nested == (dest / "passwd").resolve()
    assert nested.read_bytes() == PAYLOAD


def test_download_file_cache_key_cannot_escape_cache(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    cache = tmp_path / "cache"
    monkeypatch.setenv("HCLI_CACHE_DIR", str(cache))
    dest = tmp_path / "downloads"
    escape = tmp_path / "escaped"

    with pytest.raises(ValueError, match="outside"):
        _download(_client(), dest, asset_key="../../escaped", cache=True)

    assert not escape.exists()
    assert not any(path.is_file() for path in tmp_path.rglob("*"))


def test_download_file_nested_asset_key_stays_in_cache(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    cache = tmp_path / "cache"
    monkeypatch.setenv("HCLI_CACHE_DIR", str(cache))
    dest = tmp_path / "downloads"
    key = "release/9.2/ida-pro/ida-pro_92_x64linux.run"

    saved = Path(_download(_client(), dest, asset_key=key, cache=True))

    assert saved == (dest / "sample.bin").resolve()
    cached = cache / "downloads" / "release" / "9.2" / "ida-pro" / "ida-pro_92_x64linux.run"
    assert cached.read_bytes() == PAYLOAD
    assert cached.resolve().is_relative_to((cache / "downloads").resolve())


def test_download_file_caches_sanitized_filename(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    cache = tmp_path / "cache"
    monkeypatch.setenv("HCLI_CACHE_DIR", str(cache))
    dest = tmp_path / "downloads"
    raw = "..\\..\\AppData\\Roaming\\Microsoft\\Windows\\Start Menu\\Programs\\Startup\\pwn-final.txt"

    saved = Path(_download(_client(), dest, target_filename=raw, cache=True))

    assert saved == (dest / "pwn-final.txt").resolve()
    cached = cache / "downloads" / "pwn-final.txt"
    assert cached.read_bytes() == PAYLOAD
    assert [path.name for path in cache.rglob("*") if path.is_file()] == ["pwn-final.txt"]


def test_release_asset_cache_confines_asset_name(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    cache = tmp_path / "cache"
    monkeypatch.setenv("HCLI_CACHE_DIR", str(cache))
    asset = GitHubReleaseAsset(
        name="..\\..\\..\\..\\..\\pwn-final.txt",
        content_type="application/zip",
        size=4,
        download_url="https://example.invalid/asset",
    )

    set_release_asset_cache("owner", "repo", "rel1", asset, b"zip!")

    assert get_release_asset_cache("owner", "repo", "rel1", asset) == b"zip!"
    files = [path for path in tmp_path.rglob("*") if path.is_file()]
    assert [path.name for path in files] == ["pwn-final.txt"]
    assert files[0].is_relative_to(cache / "plugins")

    plain = GitHubReleaseAsset(
        name="plugin-1.0.0.zip",
        content_type="application/zip",
        size=3,
        download_url="https://example.invalid/plugin",
    )
    set_release_asset_cache("owner", "repo", "rel1", plain, b"ok!")
    assert get_release_asset_cache("owner", "repo", "rel1", plain) == b"ok!"
