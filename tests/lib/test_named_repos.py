"""Tests for named plugin repository support: type dispatch, aggregate loading, and config."""

from __future__ import annotations

import io
import json
import os
import re
import shutil
import subprocess
import zipfile
from pathlib import Path

import pytest
from click.testing import CliRunner
from fixtures import *
from test_plugin_bundle_commands import HOST, _make_plugin_zip

from hcli.commands.plugin import plugin as plugin_group
from hcli.env import ENV
from hcli.lib.ida import (
    COMMUNITY_REPO_NAME,
    HEXRAYS_REPO_NAME,
    RESERVED_PLUGIN_REPOSITORIES,
    IDAConfigJson,
    PluginRepository,
    PluginRepositoryConfig,
    get_plugin_repositories,
)
from hcli.lib.ida.plugin.exceptions import PluginAccessDeniedError
from hcli.lib.ida.plugin.install import get_installed_plugin_records
from hcli.lib.ida.plugin.repo import repo_from_url
from hcli.lib.ida.plugin.repo.aggregate import AggregatePluginRepo, render_repository_failure
from hcli.lib.ida.plugin.repo.bundle import PluginBundleRepo
from hcli.lib.ida.plugin.repo.file import JSONFilePluginRepo
from hcli.lib.ida.plugin.repo.fs import FileSystemPluginRepo

TESTS_DIR = Path(__file__).parent.parent
PLUGIN1_V1 = TESTS_DIR / "data" / "plugins" / "plugin1" / "plugin1-v1.0.0.zip"
PLUGIN1_V2 = TESTS_DIR / "data" / "plugins" / "plugin1" / "plugin1-v2.0.0.zip"


def _make_json_repo_file(tmp_path: Path, *plugin_zips: Path) -> Path:
    from hcli.lib.ida.plugin.repo import PluginArchiveIndex

    index = PluginArchiveIndex()
    for zip_path in plugin_zips:
        data = zip_path.read_bytes()
        index.index_plugin_archive(data, zip_path.as_uri())
    plugins = index.get_plugins()
    json_repo = JSONFilePluginRepo(plugins)
    p = tmp_path / "plugin-repository.json"
    p.write_text(json_repo.to_json(), encoding="utf-8")
    return p


def _current_platform_tag() -> dict:
    """Build a bundle target tag matching the current test environment."""
    import platform as _platform
    import sys

    system = _platform.system()
    if system == "Darwin":
        version = _platform.uname().version
        ida_platform = "macos-aarch64" if "RELEASE_ARM64" in version else "macos-x86_64"
    elif system == "Windows":
        ida_platform = "windows-x86_64"
    else:
        ida_platform = "linux-x86_64"

    py_ver = f"{sys.version_info.major}.{sys.version_info.minor}"
    cp_tag = f"cp{sys.version_info.major}{sys.version_info.minor}"
    tag_id = f"{ida_platform}-{cp_tag}"
    return {
        "id": tag_id,
        "idaPlatform": ida_platform,
        "pythonVersion": py_ver,
        "implementation": "cp",
        "abis": [cp_tag, "abi3", "none"],
        "pipPlatformTags": ["any"],
        "wheelhouse": f"dependencies/python/{tag_id}",
    }


def _make_bundle_manifest() -> dict:
    return {
        "version": 1,
        "kind": "hcli-plugin-bundle",
        "builtAt": "2026-04-28T16:00:00Z",
        "createdBy": {"tool": "hcli", "version": "0.0.0"},
        "targetPlatformTags": [_current_platform_tag()],
    }


def _make_bundle_zip(plugin_zips: dict[str, bytes] | None = None) -> bytes:
    buf = io.BytesIO()
    manifest = _make_bundle_manifest()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("plugin-bundle.json", json.dumps(manifest))
        if plugin_zips:
            for name, data in plugin_zips.items():
                zf.writestr(f"plugins/{name}", data)
        for target in manifest["targetPlatformTags"]:
            wh = target["wheelhouse"]
            zf.writestr(f"{wh}/placeholder.whl", b"fake-wheel")
    return buf.getvalue()


def _write_bundle(tmp_path: Path) -> Path:
    p = tmp_path / "bundle.zip"
    p.write_bytes(_make_bundle_zip({"plugin1-v1.0.0.zip": PLUGIN1_V1.read_bytes()}))
    return p


def _make_fs_repo(tmp_path: Path) -> Path:
    d = tmp_path / "fs-repo"
    d.mkdir()
    shutil.copy(PLUGIN1_V1, d / "plugin1-v1.0.0.zip")
    return d


# --- block_network fixture sanity checks ---


def test_block_network_blocks_in_process_http(block_network):
    """The block_network fixture must prevent in-process HTTP requests (httpx)."""
    import httpx

    with pytest.raises((httpx.ConnectError, httpx.ProxyError)):
        httpx.get("http://example.com", timeout=5)


def test_block_network_blocks_subprocess_http(block_network):
    """The block_network fixture must prevent subprocess HTTP requests (urllib)."""
    import subprocess
    import sys

    try:
        result = subprocess.run(
            [sys.executable, "-c", "import urllib.request; urllib.request.urlopen('http://example.com', timeout=5)"],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
    except subprocess.TimeoutExpired:
        # On Windows the dead proxy can cause a hang rather than a fast refusal;
        # a timeout still proves the network path is blocked.
        return
    assert result.returncode != 0
    assert "ProxyError" in result.stderr or "URLError" in result.stderr or "ConnectionRefusedError" in result.stderr


# --- repo_from_url dispatch ---


def test_repo_from_url_json_file(tmp_path):
    json_path = _make_json_repo_file(tmp_path, PLUGIN1_V1)
    repo = repo_from_url(json_path.as_uri())
    assert isinstance(repo, JSONFilePluginRepo)
    assert len(repo.get_plugins()) >= 1


def test_repo_from_url_bundle(tmp_path):
    bundle_path = _write_bundle(tmp_path)
    repo = repo_from_url(bundle_path.as_uri())
    assert isinstance(repo, PluginBundleRepo)
    plugins = repo.get_plugins()
    assert len(plugins) >= 1
    repo.close()


def test_repo_from_url_directory(tmp_path):
    fs_path = _make_fs_repo(tmp_path)
    repo = repo_from_url(fs_path.as_uri())
    assert isinstance(repo, FileSystemPluginRepo)
    assert len(repo.get_plugins()) >= 1


def test_repo_from_url_https_treated_as_json():
    import httpx

    with pytest.raises((httpx.ConnectError, httpx.TimeoutException)):
        repo_from_url("https://nonexistent.invalid/plugin-repository.json")


# --- AggregatePluginRepo with different child types ---


def test_aggregate_loads_json_repo(tmp_path):
    json_path = _make_json_repo_file(tmp_path, PLUGIN1_V1)
    repos = {"test": PluginRepository(name="test", url=json_path.as_uri(), reserved=False)}
    agg = AggregatePluginRepo(repos)
    plugins = agg.get_plugins()
    assert len(plugins) >= 1
    child = agg.get_child_repo("test")
    assert isinstance(child, JSONFilePluginRepo)


def test_aggregate_loads_bundle_repo(tmp_path):
    bundle_path = _write_bundle(tmp_path)
    repos = {"offline": PluginRepository(name="offline", url=bundle_path.as_uri(), reserved=False)}
    agg = AggregatePluginRepo(repos)
    plugins = agg.get_plugins()
    assert len(plugins) >= 1
    child = agg.get_child_repo("offline")
    assert isinstance(child, PluginBundleRepo)


def test_aggregate_loads_fs_repo(tmp_path):
    fs_path = _make_fs_repo(tmp_path)
    repos = {"local": PluginRepository(name="local", url=fs_path.as_uri(), reserved=False)}
    agg = AggregatePluginRepo(repos)
    plugins = agg.get_plugins()
    assert len(plugins) >= 1
    child = agg.get_child_repo("local")
    assert isinstance(child, FileSystemPluginRepo)


def test_aggregate_child_repo_preserves_bundle_type(tmp_path):
    bundle_path = _write_bundle(tmp_path)
    repos = {"offline": PluginRepository(name="offline", url=bundle_path.as_uri(), reserved=False)}
    agg = AggregatePluginRepo(repos)
    agg.get_plugins()

    child = agg.get_child_repo("offline")
    assert isinstance(child, PluginBundleRepo)
    assert child.target_ids == [_current_platform_tag()["id"]]


def test_aggregate_mixed_repos(tmp_path):
    json_path = _make_json_repo_file(tmp_path, PLUGIN1_V1)
    bundle_path = _write_bundle(tmp_path)
    repos = {
        "json-repo": PluginRepository(name="json-repo", url=json_path.as_uri(), reserved=False),
        "bundle-repo": PluginRepository(name="bundle-repo", url=bundle_path.as_uri(), reserved=False),
    }
    agg = AggregatePluginRepo(repos)
    plugins = agg.get_plugins()
    assert len(plugins) >= 1

    assert isinstance(agg.get_child_repo("json-repo"), JSONFilePluginRepo)
    assert isinstance(agg.get_child_repo("bundle-repo"), PluginBundleRepo)


# --- Reserved repo removal ---


def _config_with_repos(**repos: str) -> IDAConfigJson:
    plugin_repos = {name: PluginRepositoryConfig(url=url) for name, url in repos.items()}
    config = IDAConfigJson()
    config.settings.plugin_repositories = plugin_repos
    return config


def test_reserved_repos_present_by_default():
    config = _config_with_repos(
        hexrays=RESERVED_PLUGIN_REPOSITORIES[HEXRAYS_REPO_NAME],
        community=RESERVED_PLUGIN_REPOSITORIES[COMMUNITY_REPO_NAME],
    )
    repos = get_plugin_repositories(config)
    assert HEXRAYS_REPO_NAME in repos
    assert COMMUNITY_REPO_NAME in repos
    assert repos[HEXRAYS_REPO_NAME].reserved
    assert repos[COMMUNITY_REPO_NAME].reserved


def test_reserved_repo_removed_when_absent_from_nonempty_config():
    config = _config_with_repos(
        community=RESERVED_PLUGIN_REPOSITORIES[COMMUNITY_REPO_NAME],
        custom="file:///tmp/my-repo/plugin-repository.json",
    )
    repos = get_plugin_repositories(config)
    assert HEXRAYS_REPO_NAME not in repos
    assert COMMUNITY_REPO_NAME in repos
    assert "custom" in repos


def test_both_reserved_repos_removed():
    config = _config_with_repos(
        custom="file:///tmp/my-repo/plugin-repository.json",
    )
    repos = get_plugin_repositories(config)
    assert HEXRAYS_REPO_NAME not in repos
    assert COMMUNITY_REPO_NAME not in repos
    assert "custom" in repos


def test_reserved_repos_injected_on_empty_config():
    config = IDAConfigJson()
    repos = get_plugin_repositories(config)
    assert HEXRAYS_REPO_NAME in repos
    assert COMMUNITY_REPO_NAME in repos


# --- CLI integration: airgapped workflow with named bundle repo ---


def _write_bundle_with_plugins(tmp_path: Path, *plugin_zips: Path) -> Path:
    buf = io.BytesIO()
    manifest = _make_bundle_manifest()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("plugin-bundle.json", json.dumps(manifest))
        for zip_path in plugin_zips:
            zf.writestr(f"plugins/{zip_path.name}", zip_path.read_bytes())
        for target in manifest["targetPlatformTags"]:
            wh = target["wheelhouse"]
            zf.writestr(f"{wh}/placeholder.whl", b"fake-wheel")
    p = tmp_path / "plugins-offline.zip"
    p.write_bytes(buf.getvalue())
    return p


def _write_fs_repo_with_plugins(tmp_path: Path, *plugin_zips: Path) -> Path:
    d = tmp_path / "fs-repo"
    d.mkdir()
    for zip_path in plugin_zips:
        shutil.copy(zip_path, d / zip_path.name)
    return d


def _invoke(runner: CliRunner, *args: str):
    return runner.invoke(plugin_group, list(args))


def test_airgapped_workflow_bundle_repo(virtual_ida_environment_with_venv, block_network, tmp_path):
    """Full airgapped workflow: remove default repos, add a bundle, search, install."""
    bundle_path = _write_bundle_with_plugins(tmp_path, PLUGIN1_V1, PLUGIN1_V2)
    bundle_url = bundle_path.as_uri()
    runner = CliRunner(mix_stderr=False)

    result = _invoke(runner, "repo", "remove", "hexrays")
    assert result.exit_code == 0, result.output
    assert "removed" in result.output

    result = _invoke(runner, "repo", "remove", "community")
    assert result.exit_code == 0, result.output
    assert "removed" in result.output

    result = _invoke(runner, "repo", "add", "offline", bundle_url)
    assert result.exit_code == 0, result.output
    assert "added" in result.output

    result = _invoke(runner, "repo", "set-default", "offline")
    assert result.exit_code == 0, result.output

    result = _invoke(runner, "repo", "list")
    assert result.exit_code == 0, result.output
    assert "offline" in result.output
    assert "hexrays" not in result.output
    assert "community" not in result.output

    result = _invoke(runner, "search")
    assert result.exit_code == 0, result.output
    assert "plugin1" in result.output

    result = _invoke(runner, "install", "offline/plugin1==1.0.0")
    assert result.exit_code == 0, result.output
    assert "plugin1" in result.output
    installed = [(r.name, r.version) for r in get_installed_plugin_records()]
    assert ("plugin1", "1.0.0") in installed

    result = _invoke(runner, "upgrade", "offline/plugin1==2.0.0")
    assert result.exit_code == 0, result.output
    installed = [(r.name, r.version) for r in get_installed_plugin_records()]
    assert ("plugin1", "2.0.0") in installed


def test_airgapped_workflow_fs_repo(virtual_ida_environment, block_network, tmp_path):
    """Full airgapped workflow with a directory repo."""
    fs_path = _write_fs_repo_with_plugins(tmp_path, PLUGIN1_V1, PLUGIN1_V2)
    fs_url = fs_path.as_uri()
    runner = CliRunner(mix_stderr=False)

    result = _invoke(runner, "repo", "remove", "hexrays")
    assert result.exit_code == 0, result.output

    result = _invoke(runner, "repo", "remove", "community")
    assert result.exit_code == 0, result.output

    result = _invoke(runner, "repo", "add", "local", fs_url)
    assert result.exit_code == 0, result.output

    result = _invoke(runner, "repo", "set-default", "local")
    assert result.exit_code == 0, result.output

    result = _invoke(runner, "search")
    assert result.exit_code == 0, result.output
    assert "plugin1" in result.output

    result = _invoke(runner, "install", "local/plugin1==1.0.0")
    assert result.exit_code == 0, result.output
    installed = [(r.name, r.version) for r in get_installed_plugin_records()]
    assert ("plugin1", "1.0.0") in installed


def test_restore_reserved_repo_after_removal(virtual_ida_environment):
    """A removed reserved repo can be restored with repo add and its canonical URL."""
    runner = CliRunner(mix_stderr=False)

    result = _invoke(runner, "repo", "remove", "hexrays")
    assert result.exit_code == 0, result.output

    result = _invoke(runner, "repo", "list")
    assert result.exit_code == 0, result.output
    assert "hexrays" not in result.output

    canonical = RESERVED_PLUGIN_REPOSITORIES[HEXRAYS_REPO_NAME]
    result = _invoke(runner, "repo", "add", "hexrays", canonical)
    assert result.exit_code == 0, result.output

    result = _invoke(runner, "repo", "list")
    assert result.exit_code == 0, result.output
    assert "hexrays" in result.output


def test_reserved_repo_cannot_be_repointed(virtual_ida_environment):
    """Adding a reserved repo with a non-canonical URL is rejected."""
    runner = CliRunner(mix_stderr=False)

    result = _invoke(runner, "repo", "add", "hexrays", "https://evil.example.com/repo.json")
    assert result.exit_code != 0
    assert "reserved" in result.output


# --- Warnings about repositories that could not be consulted ---


def test_render_repository_failure_tells_logged_out_user_to_log_in():
    error = PluginAccessDeniedError("https://hexrays.plugins.hex-rays.com/x.json", 401, authenticated=False)
    text = render_repository_failure(error)
    assert text.startswith("not logged in.")
    assert f"{ENV.HCLI_BINARY_NAME} login" in text


def test_render_repository_failure_tells_rejected_user_to_log_in_again():
    error = PluginAccessDeniedError("https://hexrays.plugins.hex-rays.com/x.json", 401, authenticated=True)
    text = render_repository_failure(error)
    assert "credentials rejected" in text
    assert f"{ENV.HCLI_BINARY_NAME} login" in text
    assert "HCLI_API_KEY" in text


def test_render_repository_failure_has_no_login_hint_when_not_entitled():
    error = PluginAccessDeniedError("https://hexrays.plugins.hex-rays.com/x.json", 403, authenticated=True)
    text = render_repository_failure(error)
    assert "not entitled" in text
    assert "login" not in text


def _setup_local_and_broken_repos(runner: CliRunner, tmp_path: Path) -> None:
    fs_url = _write_fs_repo_with_plugins(tmp_path, PLUGIN1_V1).as_uri()
    missing_url = (tmp_path / "missing" / "plugin-repository.json").as_uri()
    for args in (
        ("repo", "remove", "hexrays"),
        ("repo", "remove", "community"),
        ("repo", "add", "local", fs_url),
        ("repo", "add", "broken", missing_url),
        ("repo", "set-default", "local"),
    ):
        result = _invoke(runner, *args)
        assert result.exit_code == 0, result.output


def test_status_warns_about_skipped_repository(virtual_ida_environment, block_network, tmp_path):
    runner = CliRunner(mix_stderr=False)
    _setup_local_and_broken_repos(runner, tmp_path)

    result = _invoke(runner, "install", "local/plugin1==1.0.0")
    assert result.exit_code == 0, result.output

    result = _invoke(runner, "status")
    assert result.exit_code == 0, result.output
    assert "plugin1" in result.stdout
    assert '\nWarning: Skipping plugins from "broken" repository: ' in result.stderr
    assert "broken" in result.stderr
    assert "broken" not in result.stdout


def test_status_without_upgrade_check_does_not_warn(virtual_ida_environment, block_network, tmp_path):
    runner = CliRunner(mix_stderr=False)
    _setup_local_and_broken_repos(runner, tmp_path)

    result = _invoke(runner, "status", "--skip-upgrade-check")
    assert result.exit_code == 0, result.output
    assert "broken" not in result.stderr


def test_search_json_keeps_warnings_off_stdout(virtual_ida_environment, block_network, tmp_path):
    runner = CliRunner(mix_stderr=False)
    _setup_local_and_broken_repos(runner, tmp_path)

    result = _invoke(runner, "search", "--json")
    assert result.exit_code == 0, result.output
    payload = json.loads(result.stdout)
    assert any("broken" in note for note in payload["repository_notes"])
    assert "Warning:" in result.stderr
    assert "broken" in result.stderr


def test_search_text_warns_once(virtual_ida_environment, block_network, tmp_path):
    runner = CliRunner(mix_stderr=False)
    _setup_local_and_broken_repos(runner, tmp_path)

    result = _invoke(runner, "search")
    assert result.exit_code == 0, result.output
    assert "plugin1" in result.stdout
    assert "broken" not in result.stdout
    assert result.stderr.count("broken") == 1


def test_aggregate_notes_only_repositories_that_get_plugins_skipped(tmp_path):
    missing_url = (tmp_path / "missing" / "plugin-repository.json").as_uri()
    repos = {"broken": PluginRepository(name="broken", url=missing_url, reserved=False)}
    agg = AggregatePluginRepo(repos)

    with pytest.raises(FileNotFoundError):
        agg.get_child_repo("broken")
    assert agg.notes() == []

    assert agg.get_plugins() == []
    assert len(agg.notes()) == 1
    assert agg.notes()[0].startswith('Skipping plugins from "broken" repository: ')


# --- CLI integration: bundle with Python dependencies, network blocked ---


def _get_venv_python_version() -> tuple[int, int]:
    out = subprocess.run(
        [os.environ["HCLI_CURRENT_IDA_PYTHON_EXE"], "-c", "import sys; print(*sys.version_info[:2])"],
        check=True,
        capture_output=True,
        text=True,
    ).stdout
    major, minor = out.split()
    return int(major), int(minor)


def _write_wheel(directory: Path, name: str) -> None:
    dist = name.replace("-", "_")
    with zipfile.ZipFile(directory / f"{dist}-1.0-py3-none-any.whl", "w") as zf:
        zf.writestr(f"{dist}/__init__.py", "")
        zf.writestr(f"{dist}-1.0.dist-info/METADATA", f"Metadata-Version: 2.1\nName: {name}\nVersion: 1.0\n")
        zf.writestr(f"{dist}-1.0.dist-info/WHEEL", "Wheel-Version: 1.0\nRoot-Is-Purelib: true\nTag: py3-none-any\n")
        zf.writestr(f"{dist}-1.0.dist-info/RECORD", "")


def _write_bundle_dir_with_python_dependency(tmp_path: Path) -> Path:
    """Extracted bundle whose plugin `offdep` needs `offline-only-pkg`, a wheel that only the bundle has."""
    tag = _current_platform_tag()
    major, minor = _get_venv_python_version()
    tag_id = f"{tag['idaPlatform']}-cp{major}{minor}"
    tag.update(
        id=tag_id,
        pythonVersion=f"{major}.{minor}",
        abis=[f"cp{major}{minor}", "abi3", "none"],
        wheelhouse=f"dependencies/python/{tag_id}",
    )
    manifest = _make_bundle_manifest()
    manifest["targetPlatformTags"] = [tag]

    root = tmp_path / "bundle"
    (root / "plugins").mkdir(parents=True)
    (root / "plugin-bundle.json").write_text(json.dumps(manifest), encoding="utf-8")
    wheelhouse = root / tag["wheelhouse"]
    wheelhouse.mkdir(parents=True)
    _write_wheel(wheelhouse, "offline-only-pkg")

    metadata = {
        "IDAMetadataDescriptorVersion": 1,
        "plugin": {
            "name": "offdep",
            "version": "1.0.0",
            "entryPoint": "offdep.py",
            "urls": {"repository": "https://github.com/example/offdep"},
            "authors": [{"name": "Test", "email": "test@example.com"}],
            "pythonDependencies": ["offline-only-pkg"],
        },
    }
    with zipfile.ZipFile(root / "plugins" / "offdep-1.0.0.zip", "w") as zf:
        zf.writestr("offdep/ida-plugin.json", json.dumps(metadata))
        zf.writestr("offdep/offdep.py", "# plugin")
    return root


def _is_installed_in_venv(distribution: str) -> bool:
    result = subprocess.run(
        [
            os.environ["HCLI_CURRENT_IDA_PYTHON_EXE"],
            "-c",
            f"import importlib.metadata as m; m.version({distribution!r})",
        ],
        check=False,
        capture_output=True,
    )
    return result.returncode == 0


def test_install_from_extracted_bundle_directory(virtual_ida_environment_with_venv, block_network, tmp_path):
    bundle_dir = _write_bundle_dir_with_python_dependency(tmp_path)

    result = _invoke(CliRunner(mix_stderr=False), "--repo", str(bundle_dir), "install", "offdep")

    assert result.exit_code == 0, result.output + result.stderr
    assert ("offdep", "1.0.0") in [(r.name, r.version) for r in get_installed_plugin_records()]
    assert _is_installed_in_venv("offline-only-pkg")


def test_offline_install_from_named_bundle_repository(virtual_ida_environment_with_venv, block_network, tmp_path):
    bundle_dir = _write_bundle_dir_with_python_dependency(tmp_path)
    runner = CliRunner(mix_stderr=False)
    assert _invoke(runner, "repo", "add", "offline", bundle_dir.as_uri()).exit_code == 0

    result = _invoke(runner, "--offline", "install", "offline/offdep")

    assert result.exit_code == 0, result.output + result.stderr
    assert ("offdep", "1.0.0") in [(r.name, r.version) for r in get_installed_plugin_records()]
    assert _is_installed_in_venv("offline-only-pkg")


def test_offline_install_from_named_online_repository_is_refused(virtual_ida_environment, tmp_path):
    json_path = _make_json_repo_file(tmp_path, PLUGIN1_V1)
    runner = CliRunner(mix_stderr=False)
    assert _invoke(runner, "repo", "add", "local-index", json_path.as_uri()).exit_code == 0

    result = _invoke(runner, "--offline", "install", "local-index/plugin1==1.0.0")

    assert result.exit_code != 0
    assert "--offline requires --pip-find-links or a plugin bundle repository" in result.output


def test_offline_bundle_create_without_find_links_is_refused(virtual_ida_environment, tmp_path):
    json_path = _make_json_repo_file(tmp_path, PLUGIN1_V1)
    runner = CliRunner(mix_stderr=False)
    assert _invoke(runner, "repo", "add", "local-index", json_path.as_uri()).exit_code == 0

    result = _invoke(runner, "--offline", "bundle", "create", "--path", str(tmp_path / "out.zip"), "plugin1")

    assert result.exit_code != 0
    assert "--offline requires --pip-find-links or a plugin bundle repository" in result.output
    assert not (tmp_path / "out.zip").exists()


# --- CLI integration: archive install when the name is ambiguous across repositories ---


def _add_fs_repo(runner: CliRunner, tmp_path: Path, name: str, archives: dict[str, bytes]) -> None:
    d = tmp_path / name
    d.mkdir()
    for filename, data in archives.items():
        (d / filename).write_bytes(data)
    result = _invoke(runner, "repo", "add", name, d.as_uri())
    assert result.exit_code == 0, result.output


def test_install_archive_whose_name_is_listed_under_two_hosts(
    virtual_ida_environment_with_venv, block_network, tmp_path
):
    """The archive's own host picks the bundle that serves it, despite a same-named plugin elsewhere."""
    bundle_dir = _write_bundle_dir_with_python_dependency(tmp_path)
    runner = CliRunner(mix_stderr=False)
    assert _invoke(runner, "repo", "add", "offline", bundle_dir.as_uri()).exit_code == 0
    _add_fs_repo(runner, tmp_path, "other", {"offdep.zip": _make_plugin_zip("offdep", "1.0.0", host=HOST)})

    result = _invoke(runner, "--offline", "install", str(bundle_dir / "plugins" / "offdep-1.0.0.zip"))

    assert result.exit_code == 0, result.output + result.stderr
    assert ("offdep", "1.0.0") in [(r.name, r.version) for r in get_installed_plugin_records()]
    assert _is_installed_in_venv("offline-only-pkg")


def test_install_archive_listed_by_two_repositories(virtual_ida_environment, block_network, tmp_path):
    """One plugin served by two repositories cannot pick a bundle, but must still install from the archive."""
    runner = CliRunner(mix_stderr=False)
    zip_data = _make_plugin_zip("dup", "1.0.0", host="https://github.com/a/dup")
    _add_fs_repo(runner, tmp_path, "first", {"dup.zip": zip_data})
    _add_fs_repo(runner, tmp_path, "second", {"dup.zip": zip_data})
    archive = tmp_path / "dup-1.0.0.zip"
    archive.write_bytes(zip_data)

    result = _invoke(runner, "install", str(archive))

    assert result.exit_code == 0, result.output + result.stderr
    assert ("dup", "1.0.0") in [(r.name, r.version) for r in get_installed_plugin_records()]


@pytest.mark.parametrize("query", ["dup", "dup>=1.0.0"])
def test_search_name_listed_by_two_repositories_is_one_plugin(virtual_ida_environment, block_network, tmp_path, query):
    """Two repositories that list the same name and host list one plugin, with the versions of both."""
    runner = CliRunner(mix_stderr=False)
    _add_fs_repo(
        runner, tmp_path, "first", {"dup.zip": _make_plugin_zip("dup", "1.0.0", host="https://github.com/a/dup")}
    )
    _add_fs_repo(
        runner, tmp_path, "second", {"dup.zip": _make_plugin_zip("dup", "2.0.0", host="https://github.com/a/dup")}
    )
    assert _invoke(runner, "repo", "set-default", "second").exit_code == 0

    result = _invoke(runner, "search", query)

    assert result.exit_code == 0, result.output + result.stderr
    assert "1.0.0" in result.output
    assert "2.0.0" in result.output
    assert re.findall(r"install with: hcli plugin install (\S+)", result.output) == ["dup"]


def test_install_ambiguous_dependency_hint_names_the_repository_of_each_candidate(
    virtual_ida_environment, block_network, tmp_path
):
    """The install command for a candidate outside the default repository installs it from its repository."""
    runner = CliRunner(mix_stderr=False)
    _add_fs_repo(
        runner,
        tmp_path,
        "main",
        {
            "a.zip": _make_plugin_zip("a", "1.0.0", deps=["b"]),
            "b-one.zip": _make_plugin_zip("b", "1.0.0", host="https://github.com/one/b"),
        },
    )
    _add_fs_repo(
        runner, tmp_path, "extra", {"b-two.zip": _make_plugin_zip("b", "1.0.0", host="https://github.com/two/b")}
    )
    assert _invoke(runner, "repo", "set-default", "main").exit_code == 0

    result = _invoke(runner, "install", "a")

    assert result.exit_code != 0
    hints = re.findall(r"plugin install (\S+@\S+)", result.output)
    assert hints == ["b@https://github.com/one/b", "extra/b@https://github.com/two/b"]

    assert _invoke(runner, "install", hints[1]).exit_code == 0
    result = _invoke(runner, "install", "a")
    assert result.exit_code == 0, result.output + result.stderr
    assert {r.name: r.host for r in get_installed_plugin_records()} == {
        "a": HOST,
        "b": "https://github.com/two/b",
    }
