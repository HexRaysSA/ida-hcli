import contextlib
import io
import json
import logging
import os
import stat
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path, PurePosixPath

import pytest
import rich.status
from click.testing import CliRunner
from fixtures import *
from fixtures import (
    PLUGINS_DIR,
    install_this_package_in_venv,
    make_test_install_context,
    run_hcli,
    temp_env_var,
)
from test_plugin_bundle_commands import _make_wheel

from hcli.commands.plugin import plugin as plugin_group
from hcli.lib.console import stderr_console
from hcli.lib.ida.plugin.exceptions import (
    BrokenPluginInstallationError,
    DependencyInstallationError,
    IDAVersionIncompatibleError,
    PlatformIncompatibleError,
    PluginAlreadyInstalledError,
    PluginInUseError,
    PluginNotInstalledError,
    PluginVersionDowngradeError,
    PythonVersionIncompatibleError,
)
from hcli.lib.ida.plugin.install import (
    ZIP_CREATE_SYSTEM_UNIX,
    extract_zip_subdirectory_to,
    get_installed_plugin_records,
    get_mode_with_execute_permission,
    get_plugin_directory,
    get_trash_directory,
    install_plugin_archive,
    is_plugin_installed,
    is_unix_executable_archive_entry,
    pack_plugin_directory_to_zip,
    sweep_trash,
    uninstall_plugin,
    upgrade_plugin_archive,
    validate_archive_entry,
)
from hcli.lib.ida.python import CantInstallPackagesError, IdatProbe, PipOptions, ResolvedPython
from hcli.lib.venv import PythonVersion

logger = logging.getLogger(__name__)


def get_installed_plugins() -> list[tuple[str, str]]:
    """(name, version) pairs for the currently installed plugins"""
    return [(r.name, r.version) for r in get_installed_plugin_records()]


def pip_freeze(python_exe: Path) -> str:
    """Distributions installed in the given interpreter, as `pip freeze` output."""
    argv = [str(python_exe), "-m", "pip", "freeze"]
    process = subprocess.run(argv, capture_output=True, check=True)
    return process.stdout.decode("utf-8", errors="replace")


def row_contains(*values: str):
    """Return a matcher function that checks if a line contains all values."""

    def matcher(output: str) -> bool:
        for line in output.splitlines():
            normalized = " ".join(line.split())
            if all(v in normalized for v in values):
                return True
        return False

    return matcher


def test_install_source_plugin_archive(virtual_ida_environment):
    ctx = make_test_install_context()
    plugin_path = PLUGINS_DIR / "plugin1" / "plugin1-v1.0.0.zip"
    buf = plugin_path.read_bytes()

    install_plugin_archive(buf, "plugin1", ctx)

    plugin_directory = get_plugin_directory("plugin1")
    assert plugin_directory.exists()
    assert (plugin_directory / "ida-plugin.json").exists()
    assert (plugin_directory / "plugin1.py").exists()

    assert ("plugin1", "1.0.0") in get_installed_plugins()


def test_install_source_plugin_archive_under_an_active_spinner(virtual_ida_environment):
    """`hcli plugin install` wraps the install in its own spinner, and the install
    starts more of its own. rich before 14.1 aborted the command there with
    `Only one live display may be active at once`.
    """
    ctx = make_test_install_context()
    plugin_path = PLUGINS_DIR / "plugin1" / "plugin1-v1.0.0.zip"
    buf = plugin_path.read_bytes()

    with rich.status.Status("installing plugin", console=stderr_console):
        install_plugin_archive(buf, "plugin1", ctx)

    assert is_plugin_installed("plugin1")


def test_install_binary_plugin_archive(virtual_ida_environment):
    ctx = make_test_install_context()
    plugin_path = PLUGINS_DIR / "zydisinfo" / "zydisinfo-v1.0.0.zip"
    buf = plugin_path.read_bytes()

    install_plugin_archive(buf, "zydisinfo", ctx)

    plugin_directory = get_plugin_directory("zydisinfo")
    assert plugin_directory.exists()
    assert (plugin_directory / "ida-plugin.json").exists()
    assert (plugin_directory / "zydisinfo.dll").exists()
    assert (plugin_directory / "zydisinfo.so").exists()
    assert (plugin_directory / "zydisinfo.dylib").exists()

    assert ("zydisinfo", "1.0.0") in get_installed_plugins()
    assert is_plugin_installed("zydisinfo")


def test_uninstall(virtual_ida_environment):
    ctx = make_test_install_context()
    plugin_path = PLUGINS_DIR / "plugin1" / "plugin1-v1.0.0.zip"
    buf = plugin_path.read_bytes()

    install_plugin_archive(buf, "plugin1", ctx)
    assert ("plugin1", "1.0.0") in get_installed_plugins()

    uninstall_plugin("plugin1")
    assert ("plugin1", "1.0.0") not in get_installed_plugins()
    assert not is_plugin_installed("plugin1")
    assert not get_plugin_directory("plugin1").exists()


def with_requires_python(zip_data: bytes, requirement: str) -> bytes:
    """Return a plugin archive with ``requiresPython`` added to its manifest."""
    source = io.BytesIO(zip_data)
    destination = io.BytesIO()
    with zipfile.ZipFile(source) as input_zip, zipfile.ZipFile(destination, "w") as output_zip:
        for info in input_zip.infolist():
            content = input_zip.read(info.filename)
            if info.filename.endswith("ida-plugin.json"):
                doc = json.loads(content)
                doc["plugin"]["requiresPython"] = requirement
                content = json.dumps(doc).encode()
            output_zip.writestr(info, content)
    return destination.getvalue()


def test_install_checks_requires_python_before_extracting(virtual_ida_environment, monkeypatch):
    ctx = make_test_install_context()
    original = (PLUGINS_DIR / "plugin1" / "plugin1-v1.0.0.zip").read_bytes()
    buf = with_requires_python(original, ">=3.12")
    monkeypatch.setattr("hcli.lib.ida.plugin.context.detect_current_python_version", lambda: PythonVersion(3, 11, 9))

    with pytest.raises(PythonVersionIncompatibleError) as exc_info:
        install_plugin_archive(buf, "plugin1", ctx)

    error = exc_info.value
    assert error.current == "3.11.9"
    assert error.required == ">=3.12"
    assert "IDA's Python environment uses Python 3.11.9" in str(error)
    assert "idapyswitch" in str(error)
    assert not get_plugin_directory("plugin1").exists()


def test_install_accepts_satisfied_requires_python(virtual_ida_environment, monkeypatch):
    ctx = make_test_install_context()
    original = (PLUGINS_DIR / "plugin1" / "plugin1-v1.0.0.zip").read_bytes()
    buf = with_requires_python(original, ">=3.11")
    monkeypatch.setattr("hcli.lib.ida.plugin.context.detect_current_python_version", lambda: PythonVersion(3, 11, 9))

    install_plugin_archive(buf, "plugin1", ctx)

    assert ("plugin1", "1.0.0") in get_installed_plugins()


def test_upgrade_checks_requires_python_before_replacing_plugin(virtual_ida_environment, monkeypatch):
    ctx = make_test_install_context()
    v1 = (PLUGINS_DIR / "plugin1" / "plugin1-v1.0.0.zip").read_bytes()
    v2 = (PLUGINS_DIR / "plugin1" / "plugin1-v2.0.0.zip").read_bytes()
    install_plugin_archive(v1, "plugin1", ctx)

    monkeypatch.setattr("hcli.lib.ida.plugin.context.detect_current_python_version", lambda: PythonVersion(3, 11, 9))

    with pytest.raises(PythonVersionIncompatibleError):
        upgrade_plugin_archive(with_requires_python(v2, ">=3.12"), "plugin1", ctx)

    assert ("plugin1", "1.0.0") in get_installed_plugins()


def test_upgrade(virtual_ida_environment):
    ctx = make_test_install_context()
    v1 = (PLUGINS_DIR / "plugin1" / "plugin1-v1.0.0.zip").read_bytes()
    v2 = (PLUGINS_DIR / "plugin1" / "plugin1-v2.0.0.zip").read_bytes()

    install_plugin_archive(v1, "plugin1", ctx)
    assert ("plugin1", "1.0.0") in get_installed_plugins()
    assert is_plugin_installed("plugin1")

    upgrade_plugin_archive(v2, "plugin1", ctx)
    assert ("plugin1", "2.0.0") in get_installed_plugins()
    assert is_plugin_installed("plugin1")

    uninstall_plugin("plugin1")

    install_plugin_archive(v2, "plugin1", ctx)
    with pytest.raises(PluginVersionDowngradeError):
        upgrade_plugin_archive(v1, "plugin1", ctx)


def test_plugin_python_dependencies(virtual_ida_environment_with_venv):
    ctx = make_test_install_context()
    plugin_path = PLUGINS_DIR / "plugin1" / "plugin1-v3.0.0.zip"
    buf = plugin_path.read_bytes()

    from hcli.lib.ida.plugin import get_metadata_from_plugin_archive
    from hcli.lib.ida.plugin.components import collect_python_dependencies_from_archive
    from hcli.lib.ida.plugin.install import install_python_dependencies

    metadata_path, metadata = get_metadata_from_plugin_archive(buf, "plugin1")
    python_deps = collect_python_dependencies_from_archive(buf, metadata_path, metadata)
    install_python_dependencies(python_deps, ctx)
    install_plugin_archive(buf, "plugin1", ctx)

    freeze = pip_freeze(Path(os.environ["HCLI_CURRENT_IDA_PYTHON_EXE"]))
    assert "packaging==25.0" in freeze


def _write_installed_plugin(name: str, python_dependencies: list[str]) -> None:
    plugin_dir = get_plugin_directory(name)
    plugin_dir.mkdir(parents=True)
    metadata = {
        "IDAMetadataDescriptorVersion": 1,
        "plugin": {
            "name": name,
            "version": "1.0.0",
            "entryPoint": "main.py",
            "pythonDependencies": python_dependencies,
            "urls": {"repository": f"https://github.com/example/{name}"},
            "authors": [{"name": "x", "email": "x@example.com"}],
        },
    }
    (plugin_dir / "ida-plugin.json").write_text(json.dumps(metadata), encoding="utf-8")
    (plugin_dir / "main.py").write_text("def PLUGIN_ENTRY(): pass\n", encoding="utf-8")


@pytest.fixture
def offline_install_context(tmp_path):
    """InstallContext whose only package source holds `present-pkg` 1.0."""
    wheels_dir = tmp_path / "wheels"
    wheels_dir.mkdir()
    _make_wheel(wheels_dir, "present-pkg")
    pip_options = PipOptions(offline=True, find_links=(wheels_dir,), disable_pip_version_check=True)
    return make_test_install_context(pip_options=pip_options)


def test_plugin_python_dependencies_ignore_missing_dependencies_of_other_plugins(
    virtual_ida_environment_with_venv, offline_install_context
):
    from hcli.lib.ida.plugin.install import install_python_dependencies

    _write_installed_plugin("other-plugin", ["missing-pkg"])

    install_python_dependencies(["present-pkg"], offline_install_context)

    freeze = pip_freeze(Path(os.environ["HCLI_CURRENT_IDA_PYTHON_EXE"]))
    assert "present-pkg==1.0" in freeze
    assert "missing-pkg" not in freeze


def test_plugin_python_dependencies_conflict_with_other_plugins(
    virtual_ida_environment_with_venv, offline_install_context
):
    from hcli.lib.ida.plugin.install import install_python_dependencies

    _write_installed_plugin("other-plugin", ["present-pkg<1"])

    with pytest.raises(CantInstallPackagesError):
        install_python_dependencies(["present-pkg"], offline_install_context)


def test_plugin_python_dependencies_warn_about_extras_of_other_plugins(
    virtual_ida_environment_with_venv, offline_install_context, capsys
):
    from hcli.lib.ida.plugin.install import install_python_dependencies

    _write_installed_plugin("other-plugin", ["missing-pkg[extra]>=1"])

    install_python_dependencies(["present-pkg"], offline_install_context)

    assert "plugin other-plugin depends on missing-pkg[extra]>=1" in capsys.readouterr().err


def test_plugin_python_dependencies_rejects_externally_managed_python_without_running_pip(
    virtual_ida_environment, monkeypatch
):
    """PEP 668 detection must short-circuit before any pip subprocess runs."""
    fake_python = Path("/opt/homebrew/bin/python3")
    probe = IdatProbe(
        prefix="/opt/homebrew",
        base_prefix="/opt/homebrew",
        executable=str(fake_python),
        version_major=3,
        version_minor=13,
        externally_managed=True,
    )
    resolved = ResolvedPython(fake_python, "derived from idat probe", probe)

    def _must_not_run_pip(*args, **kwargs):
        raise AssertionError("pip should never be invoked once PEP 668 is detected")

    monkeypatch.setattr("hcli.lib.ida.plugin.install.resolve_current_python", lambda **_: resolved)
    monkeypatch.setattr("hcli.lib.ida.plugin.install.has_pip", _must_not_run_pip)
    monkeypatch.setattr("hcli.lib.ida.plugin.install.verify_pip_can_install_packages", _must_not_run_pip)
    monkeypatch.setattr("hcli.lib.ida.plugin.install.pip_install_packages", _must_not_run_pip)

    from hcli.lib.ida.plugin import get_metadata_from_plugin_archive
    from hcli.lib.ida.plugin.components import collect_python_dependencies_from_archive
    from hcli.lib.ida.plugin.install import install_python_dependencies

    plugin_path = PLUGINS_DIR / "plugin1" / "plugin1-v3.0.0.zip"
    buf = plugin_path.read_bytes()

    metadata_path, metadata = get_metadata_from_plugin_archive(buf, "plugin1")
    python_deps = collect_python_dependencies_from_archive(buf, metadata_path, metadata)

    ctx = make_test_install_context()
    with pytest.raises(DependencyInstallationError) as exc_info:
        install_python_dependencies(python_deps, ctx)

    assert "PEP 668" in str(exc_info.value)
    assert not is_plugin_installed("plugin1")


def test_plugin_all(virtual_ida_environment_with_venv):
    idausr = Path(os.environ["HCLI_IDAUSR"])
    install_this_package_in_venv(idausr / "venv")

    with temp_env_var("TERM", "dumb"), temp_env_var("COLUMNS", "80"):
        p = run_hcli(f"plugin --repo {PLUGINS_DIR.absolute()} repo snapshot")
        assert "plugin1" in p.stdout
        assert "zydisinfo" in p.stdout
        assert "1.0.0" in p.stdout
        assert "4.0.0" in p.stdout
        # ensure it looks like json
        _ = json.loads(p.stdout)

        repo_path = idausr / "repo.json"
        repo_path.write_text(p.stdout, encoding="utf-8")

        p = run_hcli(f"plugin --repo {repo_path.absolute()} status")
        assert "No plugins found\n" == p.stdout

        # current platform: macos-aarch64
        # current version: 9.1
        #
        # plugin1    4.0.0    https://github.com/HexRaysSA/ida-hcli
        # zydisinfo  1.0.0    https://github.com/HexRaysSA/ida-hcli
        p = run_hcli(f"plugin --repo {repo_path.absolute()} search")
        assert row_contains("plugin1", "6.0.0", "https://github.com/HexRaysSA/ida-hcli")(p.stdout)
        assert row_contains("zydisinfo", "1.0.0", "https://github.com/HexRaysSA/ida-hcli")(p.stdout)

        p = run_hcli(f"plugin --repo {repo_path.absolute()} search zydis")
        assert row_contains("zydisinfo", "1.0.0", "https://github.com/HexRaysSA/ida-hcli")(p.stdout)
        assert not row_contains("plugin1", "6.0.0")(p.stdout)

        p = run_hcli(f"plugin --repo {repo_path.absolute()} search zydisinfo")
        assert "name: zydisinfo" in p.stdout
        assert "available versions:\n 1.0.0" in p.stdout

        p = run_hcli(f"plugin --repo {repo_path.absolute()} search zydisinfo==1.0.0")
        assert "name: zydisinfo" in p.stdout
        assert "download locations:\n" in p.stdout
        assert "IDA: 9.0-9.2  platforms: all" in p.stdout
        assert "file://" in p.stdout

        p = run_hcli(f"plugin --repo {repo_path.absolute()} install zydisinfo")
        assert "Installed plugin: zydisinfo==1.0.0\n" == p.stdout

        p = run_hcli(f"plugin --repo {repo_path.absolute()} status")
        assert row_contains("zydisinfo", "1.0.0")(p.stdout)

        p = run_hcli(f"plugin --repo {repo_path.absolute()} uninstall zydisinfo")
        assert "Uninstalled plugin: zydisinfo\n" == p.stdout

        p = run_hcli(f"plugin --repo {repo_path.absolute()} status")
        assert "No plugins found\n" == p.stdout

        # uppercase name: the repo lookup is case-insensitive and reports the canonical name
        p = run_hcli(f"plugin --repo {repo_path.absolute()} install PLUGIN1==1.0.0")
        assert "Installed plugin: plugin1==1.0.0\n" == p.stdout
        assert ("plugin1", "1.0.0") in get_installed_plugins()

        p = run_hcli(f"plugin --repo {repo_path.absolute()} status")
        assert row_contains("plugin1", "1.0.0", "upgradable to 6.0.0")(p.stdout)

        p = run_hcli(f"plugin --repo {repo_path.absolute()} upgrade plugin1==2.0.0")
        assert "Upgraded plugin: plugin1==2.0.0\n" == p.stdout

        # downgrade not supported
        with pytest.raises(subprocess.CalledProcessError) as e:
            run_hcli(f"plugin --repo {repo_path.absolute()} upgrade plugin1==1.0.0")
        # rich wraps the message to COLUMNS, so compare against unwrapped output
        assert "new version 1.0.0 is not greater than current version 2.0.0" in " ".join(e.value.stdout.split())

        # TODO: upgrade all

        p = run_hcli(f"plugin --repo {repo_path.absolute()} status")
        assert row_contains("plugin1", "2.0.0", "upgradable to 6.0.0")(p.stdout)

        p = run_hcli(f"plugin --repo {repo_path.absolute()} uninstall plugin1")
        assert "Uninstalled plugin: plugin1\n" == p.stdout

        p = run_hcli(
            f"plugin --repo {repo_path.absolute()} install {(PLUGINS_DIR / 'plugin1' / 'plugin1-v3.0.0.zip').absolute()}"
        )
        assert "Installed plugin: plugin1==3.0.0\n" == p.stdout

        p = run_hcli(f"plugin --repo {repo_path.absolute()} uninstall plugin1")
        assert "Uninstalled plugin: plugin1\n" == p.stdout

        # install from file:// path URI
        p = run_hcli(
            f"plugin --repo {repo_path.absolute()} install {(PLUGINS_DIR / 'plugin1' / 'plugin1-v4.0.0.zip').absolute().as_uri()}"
        )
        assert "Installed plugin: plugin1==4.0.0\n" == p.stdout

        # TODO: install by URL
        # which will require a plugin archive with a single plugin

        # work with the default index
        # if `hint-calls` becomes unmaintained, this plugin name can be changed.
        # the point is just to show the default index works.
        p = run_hcli("plugin search hint-ca")
        assert "hint-calls" in p.stdout

        p = run_hcli("plugin install hint-calls")
        assert "Installed plugin: hint-calls==" in p.stdout


def test_extract_zip_subdirectory_to_posix_paths():
    """
    Test that extract_zip_subdirectory_to works with forward-slash paths.

    ZIP files always use forward slashes internally (per ZIP specification).
    On Windows, Path objects convert to backslashes when str() is called,
    which would break path matching. This test verifies the fix using .as_posix().
    """
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("repo-main/plugin/ida-plugin.json", '{"test": true}')
        zf.writestr("repo-main/plugin/plugin.py", "# plugin code")
        zf.writestr("repo-main/plugin/subdir/helper.py", "# helper code")
    zip_data = buf.getvalue()

    subdirectory = Path("repo-main/plugin")

    with tempfile.TemporaryDirectory() as temp_dir:
        # nested like $IDAUSR/plugins/<name> so staging lands within temp_dir
        destination = Path(temp_dir) / "plugins" / "myplugin"
        destination.parent.mkdir()
        extract_zip_subdirectory_to(zip_data, subdirectory, destination)

        assert destination.exists()
        assert (destination / "ida-plugin.json").exists()
        assert (destination / "plugin.py").exists()
        assert (destination / "subdir" / "helper.py").exists()


@pytest.mark.parametrize(
    "filename,relative_path,external_attr,message",
    [
        ("plugin/../../../etc/passwd", "../../../etc/passwd", 0, "Path traversal"),
        # 0xA in the high nibble of external_attr marks a Unix symlink
        ("plugin/evil_symlink", "evil_symlink", 0xA0000000, "Symlinks not allowed"),
        ("/etc/passwd", "/etc/passwd", 0, "Absolute path"),
        ("D:/idausr/ida-config.json", "D:/idausr/ida-config.json", 0, "Drive letter"),
        ("plugin/D:/idausr/ida-config.json", "D:/idausr/ida-config.json", 0, "Drive letter"),
        ("plugin/d:evil.py", "d:evil.py", 0, "Drive letter"),
        ("plugin/main.py:stream", "main.py:stream", 0, "Drive letter"),
    ],
)
def test_validate_archive_entry_rejects_unsafe_entries(
    filename: str, relative_path: str, external_attr: int, message: str
):
    file_info = zipfile.ZipInfo(filename)
    file_info.external_attr = external_attr

    with pytest.raises(ValueError, match=message):
        validate_archive_entry(file_info, PurePosixPath(relative_path))


def test_install_already_installed(virtual_ida_environment):
    ctx = make_test_install_context()
    buf = (PLUGINS_DIR / "plugin1" / "plugin1-v1.0.0.zip").read_bytes()

    install_plugin_archive(buf, "plugin1", ctx)
    with pytest.raises(PluginAlreadyInstalledError):
        install_plugin_archive(buf, "plugin1", ctx)


def test_install_upgrade_flag(virtual_ida_environment):
    """`install --upgrade` upgrades an existing install instead of failing."""
    runner = CliRunner(mix_stderr=False)

    result = runner.invoke(plugin_group, ["--repo", str(PLUGINS_DIR), "install", "plugin1==1.0.0"])
    assert result.exit_code == 0, result.output
    assert ("plugin1", "1.0.0") in get_installed_plugins()

    # without the flag the install still fails, leaving the old version in place
    result = runner.invoke(plugin_group, ["--repo", str(PLUGINS_DIR), "install", "plugin1==2.0.0"])
    assert result.exit_code != 0
    # rich wraps the message to the console width, so compare against unwrapped output
    assert "Plugin 'plugin1' is already installed" in " ".join(result.output.split())
    assert ("plugin1", "1.0.0") in get_installed_plugins()

    result = runner.invoke(plugin_group, ["--repo", str(PLUGINS_DIR), "install", "--upgrade", "plugin1==2.0.0"])
    assert result.exit_code == 0, result.output
    assert "Upgraded plugin: plugin1==2.0.0" in " ".join(result.output.split())
    assert ("plugin1", "2.0.0") in get_installed_plugins()


@pytest.mark.parametrize("spec", ["plugin1==2.0.0", "plugin1==1.0.0"])
def test_install_upgrade_flag_when_already_up_to_date(virtual_ida_environment, spec):
    """`install --upgrade` succeeds without touching an install that is already current."""
    runner = CliRunner(mix_stderr=False)

    result = runner.invoke(plugin_group, ["--repo", str(PLUGINS_DIR), "install", "plugin1==2.0.0"])
    assert result.exit_code == 0, result.output

    result = runner.invoke(plugin_group, ["--repo", str(PLUGINS_DIR), "install", "-U", spec])
    assert result.exit_code == 0, result.output
    assert "Already installed plugin: plugin1==2.0.0" in " ".join(result.output.split())
    assert ("plugin1", "2.0.0") in get_installed_plugins()


def test_uninstall_not_installed(virtual_ida_environment):
    with pytest.raises(PluginNotInstalledError):
        uninstall_plugin("plugin1")


def break_installed_plugin(name: str) -> Path:
    """Simulate an interrupted uninstall (issue #228): the manifest is gone
    but other plugin files remain, so the directory is not a valid
    installation yet still blocks the name.
    """
    plugin_dir = get_plugin_directory(name)
    (plugin_dir / "ida-plugin.json").unlink()
    return plugin_dir


def test_uninstall_broken_plugin_directory(virtual_ida_environment):
    ctx = make_test_install_context()
    buf = (PLUGINS_DIR / "plugin1" / "plugin1-v1.0.0.zip").read_bytes()
    install_plugin_archive(buf, "plugin1", ctx)

    plugin_dir = break_installed_plugin("plugin1")
    assert not is_plugin_installed("plugin1")

    # must remove the remnants rather than raise PluginNotInstalledError
    uninstall_plugin("plugin1")
    assert not plugin_dir.exists()


def test_install_over_broken_plugin_directory(virtual_ida_environment):
    ctx = make_test_install_context()
    buf = (PLUGINS_DIR / "plugin1" / "plugin1-v1.0.0.zip").read_bytes()
    install_plugin_archive(buf, "plugin1", ctx)

    break_installed_plugin("plugin1")

    with pytest.raises(BrokenPluginInstallationError):
        install_plugin_archive(buf, "plugin1", ctx)

    uninstall_plugin("plugin1")
    install_plugin_archive(buf, "plugin1", ctx)
    assert is_plugin_installed("plugin1")


def test_uninstall_file_squatting_on_plugin_name(virtual_ida_environment):
    ctx = make_test_install_context()
    buf = (PLUGINS_DIR / "plugin1" / "plugin1-v1.0.0.zip").read_bytes()
    squatter = get_plugin_directory("plugin1")
    squatter.write_text("not a plugin")

    with pytest.raises(BrokenPluginInstallationError):
        install_plugin_archive(buf, "plugin1", ctx)

    uninstall_plugin("plugin1")
    assert not squatter.exists()

    install_plugin_archive(buf, "plugin1", ctx)
    assert is_plugin_installed("plugin1")


def test_trash_directory_not_scanned(virtual_ida_environment):
    ctx = make_test_install_context()
    buf = (PLUGINS_DIR / "plugin1" / "plugin1-v1.0.0.zip").read_bytes()
    install_plugin_archive(buf, "plugin1", ctx)

    # a trashed copy retains its manifest but must not count as installed
    trash_dir = get_trash_directory()
    trash_dir.mkdir(exist_ok=True)
    os.rename(get_plugin_directory("plugin1"), trash_dir / "plugin1-cafe0123")

    assert not is_plugin_installed("plugin1")
    assert get_installed_plugins() == []


def test_sweep_trash(virtual_ida_environment):
    trash_dir = get_trash_directory()
    trash_dir.mkdir(exist_ok=True)
    (trash_dir / "plugin1-deadbeef").mkdir()
    (trash_dir / "plugin1-deadbeef" / "plugin1.py").write_text("# leftover")
    (trash_dir / "plugin2.staging-deadbeef").mkdir()

    sweep_trash()
    assert list(trash_dir.iterdir()) == []


def test_sweep_trash_without_trash_directory(virtual_ida_environment):
    assert not get_trash_directory().exists()
    sweep_trash()


def append_path_traversal_entry(zip_data: bytes, prefix: str) -> bytes:
    """Append a malicious entry so extraction fails after validation of the
    metadata has already passed -- forcing failure mid-upgrade.
    """
    buf = io.BytesIO(zip_data)
    with zipfile.ZipFile(buf, "a") as zf:
        zf.writestr(f"{prefix}/../evil.txt", "malicious content")
    return buf.getvalue()


def test_upgrade_failure_rolls_back(virtual_ida_environment):
    ctx = make_test_install_context()
    v1 = (PLUGINS_DIR / "plugin1" / "plugin1-v1.0.0.zip").read_bytes()
    v2 = (PLUGINS_DIR / "plugin1" / "plugin1-v2.0.0.zip").read_bytes()

    install_plugin_archive(v1, "plugin1", ctx)

    corrupt_v2 = append_path_traversal_entry(v2, "src-v2")
    with pytest.raises(ValueError, match="Path traversal"):
        upgrade_plugin_archive(corrupt_v2, "plugin1", ctx)

    assert ("plugin1", "1.0.0") in get_installed_plugins()

    upgrade_plugin_archive(v2, "plugin1", ctx)
    assert ("plugin1", "2.0.0") in get_installed_plugins()


def test_failed_extraction_leaves_no_partial_destination():
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("plugin/ida-plugin.json", '{"test": true}')
        zf.writestr("plugin/../../../tmp/evil.txt", "malicious content")
    zip_data = buf.getvalue()

    with tempfile.TemporaryDirectory() as temp_dir:
        # nested like $IDAUSR/plugins/<name> so staging lands within temp_dir
        destination = Path(temp_dir) / "plugins" / "myplugin"
        destination.parent.mkdir()
        with pytest.raises(ValueError, match="Path traversal"):
            extract_zip_subdirectory_to(zip_data, Path("plugin"), destination)

        assert not destination.exists()
        assert list(get_trash_directory(destination.parent).iterdir()) == []


@pytest.mark.skipif(sys.platform != "win32", reason="drive letters are Windows-specific")
def test_extraction_rejects_drive_letter_entry():
    with tempfile.TemporaryDirectory() as temp_dir:
        outside = Path(temp_dir) / "outside" / "evil.py"
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as zf:
            zf.writestr("plugin/ida-plugin.json", '{"test": true}')
            zf.writestr("plugin/" + outside.as_posix(), "malicious content")
        zip_data = buf.getvalue()

        destination = Path(temp_dir) / "plugins" / "myplugin"
        destination.parent.mkdir()
        with pytest.raises(ValueError):
            extract_zip_subdirectory_to(zip_data, Path("plugin"), destination)

        assert not destination.exists()
        assert not outside.exists()


windows_only = pytest.mark.skipif(sys.platform != "win32", reason="zipfile converts backslashes only on Windows")


@pytest.mark.parametrize(
    "member",
    [
        "//server/share/x.py",
        pytest.param("\\\\server\\share\\x.py", marks=windows_only),
        pytest.param("\\\\?\\C:\\x.py", marks=windows_only),
    ],
)
def test_extraction_rejects_unc_entry_at_root(member: str):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("ida-plugin.json", '{"test": true}')
        zf.writestr(member, "malicious content")

    with tempfile.TemporaryDirectory() as temp_dir:
        destination = Path(temp_dir) / "plugins" / "myplugin"
        destination.parent.mkdir()
        with pytest.raises(ValueError):
            extract_zip_subdirectory_to(buf.getvalue(), Path("."), destination)

        assert not destination.exists()


@pytest.mark.parametrize(
    "member",
    [
        "plugin//server/share/x.py",
        pytest.param("plugin/\\\\server\\share\\x.py", marks=windows_only),
    ],
)
def test_extraction_keeps_unc_entry_in_subdirectory_inside(member: str):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("plugin/ida-plugin.json", '{"test": true}')
        zf.writestr(member, "content")

    with tempfile.TemporaryDirectory() as temp_dir:
        destination = Path(temp_dir) / "plugins" / "myplugin"
        destination.parent.mkdir()
        extract_zip_subdirectory_to(buf.getvalue(), Path("plugin"), destination)

        assert (destination / "server" / "share" / "x.py").read_text() == "content"


unix_only = pytest.mark.skipif(sys.platform == "win32", reason="Windows has no Unix permission bits")

ZIP_CREATE_SYSTEM_MSDOS = 0
ZIP_CREATE_SYSTEM_NTFS = 11


def _make_zip_info(name: str, mode: int, create_system: int = ZIP_CREATE_SYSTEM_UNIX) -> zipfile.ZipInfo:
    info = zipfile.ZipInfo(name)
    info.create_system = create_system
    info.external_attr = mode << 16
    return info


@pytest.mark.parametrize(
    "create_system, mode, expected",
    [
        (ZIP_CREATE_SYSTEM_UNIX, 0o100755, True),
        (ZIP_CREATE_SYSTEM_UNIX, 0o100700, True),
        (ZIP_CREATE_SYSTEM_UNIX, 0o100100, True),
        (ZIP_CREATE_SYSTEM_UNIX, 0o100001, True),
        (ZIP_CREATE_SYSTEM_UNIX, 0o104755, True),
        (ZIP_CREATE_SYSTEM_UNIX, 0o100644, False),
        (ZIP_CREATE_SYSTEM_UNIX, 0o100000, False),
        # only regular files
        (ZIP_CREATE_SYSTEM_UNIX, 0o040755, False),
        (ZIP_CREATE_SYSTEM_UNIX, 0o120777, False),
        # no file type recorded, as written by `ZipFile.writestr`
        (ZIP_CREATE_SYSTEM_UNIX, 0o755, True),
        (ZIP_CREATE_SYSTEM_UNIX, 0o644, False),
        # no Unix mode recorded
        (ZIP_CREATE_SYSTEM_UNIX, 0, False),
        # the high bits of external_attr have no Unix meaning in archives made on other systems
        (ZIP_CREATE_SYSTEM_MSDOS, 0o100755, False),
        (ZIP_CREATE_SYSTEM_NTFS, 0o100755, False),
    ],
)
def test_is_unix_executable_archive_entry(create_system: int, mode: int, expected: bool):
    assert is_unix_executable_archive_entry(_make_zip_info("tool", mode, create_system)) is expected


@pytest.mark.parametrize(
    "mode, expected",
    [
        (0o644, 0o755),
        (0o640, 0o750),
        (0o600, 0o700),
        (0o604, 0o705),
        (0o444, 0o555),
        (0o200, 0o200),
        (0o000, 0o000),
        (0o755, 0o755),
    ],
)
def test_get_mode_with_execute_permission(mode: int, expected: int):
    assert get_mode_with_execute_permission(mode) == expected


@contextlib.contextmanager
def temp_umask(mask: int):
    old = os.umask(mask)
    try:
        yield
    finally:
        os.umask(old)


@pytest.fixture
def umask_022():
    with temp_umask(0o022):
        yield


def _assert_extracted_file_mode(path: Path, expected_mode: int) -> None:
    assert path.read_text(encoding="utf-8") == "content"
    if sys.platform == "win32":
        # No execute bit to check. The file must stay writable, or uninstall and upgrade can't remove it.
        assert os.access(path, os.W_OK)
    else:
        assert stat.S_IMODE(path.stat().st_mode) == expected_mode


@pytest.mark.parametrize(
    "create_system, archive_mode, expected_mode",
    [
        (ZIP_CREATE_SYSTEM_UNIX, 0o100755, 0o755),
        (ZIP_CREATE_SYSTEM_UNIX, 0o100700, 0o755),
        (ZIP_CREATE_SYSTEM_UNIX, 0o100644, 0o644),
        (ZIP_CREATE_SYSTEM_UNIX, 0o100600, 0o644),
        (ZIP_CREATE_SYSTEM_UNIX, 0o755, 0o755),
        # read-only in the archive: still writable once installed
        (ZIP_CREATE_SYSTEM_UNIX, 0o100555, 0o755),
        (ZIP_CREATE_SYSTEM_UNIX, 0o100444, 0o644),
        # setuid/setgid/sticky and world-writable bits are never applied
        (ZIP_CREATE_SYSTEM_UNIX, 0o104755, 0o755),
        (ZIP_CREATE_SYSTEM_UNIX, 0o102755, 0o755),
        (ZIP_CREATE_SYSTEM_UNIX, 0o101755, 0o755),
        (ZIP_CREATE_SYSTEM_UNIX, 0o100777, 0o755),
        # no Unix mode recorded
        (ZIP_CREATE_SYSTEM_UNIX, 0, 0o644),
        (ZIP_CREATE_SYSTEM_MSDOS, 0, 0o644),
        (ZIP_CREATE_SYSTEM_MSDOS, 0o100755, 0o644),
    ],
)
def test_extraction_keeps_execute_permission(umask_022, create_system: int, archive_mode: int, expected_mode: int):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("plugin/ida-plugin.json", "content")
        zf.writestr(_make_zip_info("plugin/bin/tool", archive_mode, create_system), "content")

    with tempfile.TemporaryDirectory() as temp_dir:
        destination = Path(temp_dir) / "plugins" / "myplugin"
        destination.parent.mkdir()
        extract_zip_subdirectory_to(buf.getvalue(), Path("plugin"), destination)

        _assert_extracted_file_mode(destination / "bin" / "tool", expected_mode)
        _assert_extracted_file_mode(destination / "ida-plugin.json", 0o644)


@unix_only
def test_extraction_execute_permission_follows_umask():
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr(_make_zip_info("tool", 0o100755), "content")

    with temp_umask(0o077), tempfile.TemporaryDirectory() as temp_dir:
        destination = Path(temp_dir) / "plugins" / "myplugin"
        destination.parent.mkdir()
        extract_zip_subdirectory_to(buf.getvalue(), Path("."), destination)

        _assert_extracted_file_mode(destination / "tool", 0o700)


@unix_only
def test_directory_install_keeps_execute_permission(umask_022):
    with tempfile.TemporaryDirectory() as temp_dir:
        source = Path(temp_dir) / "source"
        (source / "bin").mkdir(parents=True)
        (source / "ida-plugin.json").write_text("content", encoding="utf-8")
        (source / "bin" / "tool").write_text("content", encoding="utf-8")
        (source / "bin" / "tool").chmod(0o755)

        destination = Path(temp_dir) / "plugins" / "myplugin"
        destination.parent.mkdir()
        extract_zip_subdirectory_to(pack_plugin_directory_to_zip(source), Path("."), destination)

        _assert_extracted_file_mode(destination / "bin" / "tool", 0o755)
        _assert_extracted_file_mode(destination / "ida-plugin.json", 0o644)


@pytest.mark.skipif(sys.platform != "win32", reason="file locking semantics are Windows-specific")
def test_uninstall_while_file_in_use_is_atomic(virtual_ida_environment):
    ctx = make_test_install_context()
    buf = (PLUGINS_DIR / "plugin1" / "plugin1-v1.0.0.zip").read_bytes()
    install_plugin_archive(buf, "plugin1", ctx)
    plugin_dir = get_plugin_directory("plugin1")

    # Python opens files without FILE_SHARE_DELETE, so while this handle is
    # held, renaming the plugin directory fails just like when a running IDA
    # has the plugin loaded.
    with (plugin_dir / "plugin1.py").open("rb"):
        with pytest.raises(PluginInUseError):
            uninstall_plugin("plugin1")

        # nothing was modified: still a fully valid installation
        assert is_plugin_installed("plugin1")
        assert (plugin_dir / "ida-plugin.json").exists()

    uninstall_plugin("plugin1")
    assert not is_plugin_installed("plugin1")


def rewrite_plugin_metadata(zip_data: bytes, **fields) -> bytes:
    """Return a plugin archive with top-level `plugin` fields replaced."""
    source = io.BytesIO(zip_data)
    destination = io.BytesIO()
    with zipfile.ZipFile(source) as input_zip, zipfile.ZipFile(destination, "w") as output_zip:
        for info in input_zip.infolist():
            content = input_zip.read(info.filename)
            if info.filename.endswith("ida-plugin.json"):
                doc = json.loads(content)
                doc["plugin"].update(fields)
                content = json.dumps(doc).encode()
            output_zip.writestr(info, content)
    return destination.getvalue()


def get_foreign_platform() -> str:
    current = os.environ.get("HCLI_CURRENT_IDA_PLATFORM", "linux-x86_64")
    return "macos-aarch64" if current != "macos-aarch64" else "linux-x86_64"


def test_install_incompatible_ida_version(virtual_ida_environment):
    buf = rewrite_plugin_metadata((PLUGINS_DIR / "plugin1" / "plugin1-v1.0.0.zip").read_bytes(), idaVersions=["9.0"])

    with pytest.raises(IDAVersionIncompatibleError):
        install_plugin_archive(buf, "plugin1", make_test_install_context())
    assert not is_plugin_installed("plugin1")

    install_plugin_archive(buf, "plugin1", make_test_install_context(allow_incompatible=True))
    assert ("plugin1", "1.0.0") in get_installed_plugins()


def test_install_incompatible_platform(virtual_ida_environment):
    buf = rewrite_plugin_metadata(
        (PLUGINS_DIR / "plugin1" / "plugin1-v1.0.0.zip").read_bytes(), platforms=[get_foreign_platform()]
    )

    with pytest.raises(PlatformIncompatibleError):
        install_plugin_archive(buf, "plugin1", make_test_install_context())
    assert not is_plugin_installed("plugin1")

    install_plugin_archive(buf, "plugin1", make_test_install_context(allow_incompatible=True))
    assert ("plugin1", "1.0.0") in get_installed_plugins()


def test_install_compatible_plugin_is_unaffected_by_allow_incompatible(virtual_ida_environment):
    buf = (PLUGINS_DIR / "plugin1" / "plugin1-v1.0.0.zip").read_bytes()

    install_plugin_archive(buf, "plugin1", make_test_install_context(allow_incompatible=True))
    assert ("plugin1", "1.0.0") in get_installed_plugins()


def build_incompatible_repo(tmp_path: Path) -> Path:
    """A repository holding one plugin that supports neither the current IDA
    version nor the current platform."""
    repo_dir = tmp_path / "repo"
    repo_dir.mkdir()
    buf = rewrite_plugin_metadata(
        (PLUGINS_DIR / "plugin1" / "plugin1-v1.0.0.zip").read_bytes(),
        idaVersions=["9.0"],
        platforms=[get_foreign_platform()],
    )
    (repo_dir / "plugin1-v1.0.0.zip").write_bytes(buf)
    return repo_dir


def test_cli_install_incompatible_plugin(virtual_ida_environment, tmp_path):
    repo_dir = build_incompatible_repo(tmp_path)
    runner = CliRunner()

    result = runner.invoke(plugin_group, ["--repo", str(repo_dir), "install", "plugin1"], obj={})
    assert result.exit_code != 0
    assert not is_plugin_installed("plugin1")
    # the error must point at the flag that unblocks it
    assert "--allow-incompatible" in result.output

    result = runner.invoke(plugin_group, ["--repo", str(repo_dir), "install", "-I", "plugin1"], obj={})
    assert result.exit_code == 0, result.output
    assert is_plugin_installed("plugin1")


def test_cli_install_missing_plugin_does_not_mention_allow_incompatible(virtual_ida_environment, tmp_path):
    repo_dir = tmp_path / "repo"
    repo_dir.mkdir()

    result = CliRunner().invoke(plugin_group, ["--repo", str(repo_dir), "install", "nosuchplugin"], obj={})

    assert result.exit_code != 0
    assert "--allow-incompatible" not in result.output
