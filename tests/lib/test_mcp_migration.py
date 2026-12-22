"""Migrate the standalone Nexus plugin without retaining its old pip pin."""

from __future__ import annotations

import errno
import importlib
import json
from pathlib import Path

import pytest
import rich_click as click

from hcli.commands.plugin import plugin as plugin_group
from hcli.lib.ida.plugin.install import collect_python_dependency_constraints, get_installed_plugin_records, sweep_trash

mcp_install = importlib.import_module("hcli.commands.mcp.install")
plugin_install = importlib.import_module("hcli.lib.ida.plugin.install")


@pytest.fixture
def plugins(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    directory = tmp_path / "plugins"
    directory.mkdir()
    monkeypatch.setattr(plugin_install, "get_plugins_directory", lambda: directory)
    monkeypatch.setattr(plugin_group, "callback", lambda **kwargs: None)
    return directory


def place_plugin(
    plugins: Path,
    name: str = "ida-nexus",
    *,
    dependencies: list[str] | None = None,
    python_dependencies: list[str] | None = None,
    repository: str | None = None,
) -> Path:
    path = plugins / name
    path.mkdir()
    metadata = {
        "IDAMetadataDescriptorVersion": 1,
        "plugin": {
            "name": name,
            "version": "0.14.2",
            "entryPoint": "plugin.py",
            "description": "Test plugin",
            "authors": [{"name": "Test", "email": "test@example.com"}],
            "urls": {"repository": repository or f"https://github.com/HexRaysSA/{name}"},
            "dependencies": dependencies or [],
            "pythonDependencies": python_dependencies or [],
        },
    }
    (path / "ida-plugin.json").write_text(json.dumps(metadata), encoding="utf-8")
    (path / "plugin.py").write_text("# entry point\n", encoding="utf-8")
    return path


def invoke_install(monkeypatch: pytest.MonkeyPatch, callback) -> None:
    monkeypatch.setattr(mcp_install.install_plugin, "callback", callback)
    with click.Context(click.Group("mcp"), obj=None) as ctx:
        mcp_install._install_ida_plugin(ctx)


@pytest.mark.parametrize("mcp_already_installed", [False, True])
def test_migration_removes_only_nexus_constraint(plugins, monkeypatch, mcp_already_installed):
    nexus = place_plugin(plugins, python_dependencies=["ida-nexus==0.14.2"])
    other = place_plugin(plugins, "other", python_dependencies=["other-package==1.0"])
    if mcp_already_installed:
        place_plugin(plugins, "ida-mcp")
    settings = plugins.parent / "nexus-settings.json"
    settings.write_text("keep me", encoding="utf-8")

    def install(**kwargs):
        assert kwargs["upgrade"] is True
        assert not nexus.exists()
        assert collect_python_dependency_constraints(get_installed_plugin_records()) == ["other-package==1.0"]
        # The real install command sweeps trash before installing. It must not
        # destroy our rollback copy.
        sweep_trash()
        backups = list(plugins.parent.glob(".mcp-nexus-migration-*/ida-nexus"))
        assert len(backups) == 1
        assert (backups[0] / "plugin.py").is_file()

    invoke_install(monkeypatch, install)
    assert not nexus.exists()
    assert other.exists()
    assert settings.read_text(encoding="utf-8") == "keep me"
    assert not list(plugins.parent.glob(".mcp-nexus-migration-*"))


@pytest.mark.parametrize("failure", [click.Abort, RuntimeError, KeyboardInterrupt])
def test_failed_install_restores_nexus_and_pin(plugins, monkeypatch, failure):
    nexus = place_plugin(plugins, python_dependencies=["ida-nexus==0.14.2"])
    original = (nexus / "ida-plugin.json").read_bytes()

    def install(**kwargs):
        assert not nexus.exists()
        sweep_trash()
        raise failure()

    with pytest.raises(failure):
        invoke_install(monkeypatch, install)
    assert (nexus / "ida-plugin.json").read_bytes() == original
    assert collect_python_dependency_constraints(get_installed_plugin_records()) == ["ida-nexus==0.14.2"]
    assert not list(plugins.parent.glob(".mcp-nexus-migration-*"))


@pytest.mark.parametrize("unrelated_nexus", [False, True])
def test_no_standalone_nexus_is_a_noop(plugins, monkeypatch, unrelated_nexus):
    if unrelated_nexus:
        place_plugin(plugins, repository="https://github.com/someone/another-plugin")
    calls = []
    invoke_install(monkeypatch, lambda **kwargs: calls.append(kwargs))
    assert len(calls) == 1
    assert not list(plugins.parent.glob(".mcp-nexus-migration-*"))
    if unrelated_nexus:
        assert (plugins / "ida-nexus").exists()


@pytest.mark.parametrize("component", [False, True])
def test_other_plugin_dependency_prevents_migration(plugins, monkeypatch, component):
    nexus = place_plugin(plugins)
    suite = place_plugin(plugins, "other", dependencies=[] if component else ["ida-nexus"])
    if component:
        place_plugin(suite, "child", dependencies=["ida-nexus"])
        manifest = suite / "ida-plugin.json"
        metadata = json.loads(manifest.read_text(encoding="utf-8"))
        metadata["plugin"]["components"] = ["child"]
        manifest.write_text(json.dumps(metadata), encoding="utf-8")

    def install(**kwargs):
        pytest.fail("must not install when another plugin needs standalone Nexus")

    with pytest.raises(click.ClickException, match="other depends on it"):
        invoke_install(monkeypatch, install)
    assert nexus.exists()
    assert not list(plugins.parent.glob(".mcp-nexus-migration-*"))


def test_locked_plugin_is_untouched(plugins, monkeypatch):
    nexus = place_plugin(plugins)
    original_rename = Path.rename

    def rename(path, target):
        if path == nexus:
            raise PermissionError(errno.EACCES, "locked")
        return original_rename(path, target)

    monkeypatch.setattr(Path, "rename", rename)
    with pytest.raises(click.ClickException, match="in use"):
        invoke_install(monkeypatch, lambda **kwargs: pytest.fail("must not install"))
    assert nexus.exists()
    assert not list(plugins.parent.glob(".mcp-nexus-migration-*"))


@pytest.mark.parametrize("fail", [False, True])
def test_editable_plugin_keeps_source(plugins, monkeypatch, fail):
    source = place_plugin(plugins.parent)
    nexus = plugins / "ida-nexus"
    try:
        nexus.symlink_to(source, target_is_directory=True)
    except OSError:
        pytest.skip("symlinks unavailable")
    removed_pth: list[str] = []
    monkeypatch.setattr(mcp_install, "_remove_editable_pth_file", removed_pth.append)

    def install(**kwargs):
        assert not nexus.exists()
        if fail:
            raise click.Abort()

    if fail:
        with pytest.raises(click.Abort):
            invoke_install(monkeypatch, install)
        assert nexus.is_symlink()
        assert nexus.resolve() == source
        assert removed_pth == []
    else:
        invoke_install(monkeypatch, install)
        assert not nexus.is_symlink()
        assert removed_pth == ["ida-nexus"]
    assert (source / "plugin.py").is_file()


def test_restore_failure_preserves_backup(plugins, monkeypatch):
    nexus = place_plugin(plugins)
    original_rename = Path.rename

    def rename(path, target):
        if target == nexus:
            raise PermissionError(errno.EACCES, "locked")
        return original_rename(path, target)

    def install(**kwargs):
        raise click.Abort()

    monkeypatch.setattr(Path, "rename", rename)
    with pytest.raises(click.ClickException, match=r"Restore .* manually"):
        invoke_install(monkeypatch, install)
    backups = list(plugins.parent.glob(".mcp-nexus-migration-*/ida-nexus"))
    assert len(backups) == 1
    assert (backups[0] / "plugin.py").is_file()
