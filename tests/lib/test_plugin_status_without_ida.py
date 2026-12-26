"""`hcli plugin list` and `hcli plugin search` when ida-config.json selects no usable IDA installation (#514)."""

import json
import os
from pathlib import Path

import pytest
from click.testing import CliRunner
from fixtures import *
from fixtures import PLUGINS_DIR, make_test_install_context, unset_env_var

from hcli.lib.ida.plugin.install import install_plugin_archive
from hcli.main import cli


@pytest.fixture
def stale_install_dir(virtual_ida_environment, tmp_path):
    """plugin1 is installed, and ida-install-dir names a directory that does not exist."""
    buf = (PLUGINS_DIR / "plugin1" / "plugin1-v1.0.0.zip").read_bytes()
    install_plugin_archive(buf, "plugin1", make_test_install_context())

    # the brackets must not be read as Rich markup
    install_dir = tmp_path / "IDA [old] 9.2"
    write_install_dir(str(install_dir))

    # a separate context, because virtual_ida_environment must find its variables at teardown
    with pytest.MonkeyPatch.context() as monkeypatch:
        for key in (
            "HCLI_CURRENT_IDA_PLATFORM",
            "HCLI_CURRENT_IDA_VERSION",
            "HCLI_CURRENT_IDA_INSTALL_DIR",
            "IDADIR",
        ):
            unset_env_var(monkeypatch, key)
        yield install_dir


def write_install_dir(install_dir: str) -> None:
    config_path = Path(os.environ["HCLI_IDAUSR"]) / "ida-config.json"
    config_path.write_text(json.dumps({"Version": 1, "Paths": {"ida-install-dir": install_dir}}), encoding="utf-8")


def run_plugin(*args: str):
    return CliRunner(mix_stderr=False).invoke(cli, ["plugin", "--repo", str(PLUGINS_DIR), *args])


@pytest.mark.parametrize("command", ["list", "status"])
def test_status_lists_plugins_when_install_dir_is_missing(stale_install_dir, command):
    result = run_plugin(command)

    assert result.exit_code == 0, result.output
    assert "plugin1" in result.stdout
    assert "skipped" in result.stdout
    assert f"ida-install-dir doesn't exist: {stale_install_dir}" in result.stderr


def test_status_json_stays_valid_when_install_dir_is_missing(stale_install_dir):
    result = run_plugin("list", "--json")

    assert result.exit_code == 0, result.output
    [entry] = json.loads(result.stdout)["plugins"]
    assert (entry["name"], entry["version"], entry["upgrade_checked"]) == ("plugin1", "1.0.0", False)
    assert str(stale_install_dir) in result.stderr


def test_status_lists_plugins_when_no_install_dir_is_configured(stale_install_dir):
    write_install_dir("")

    result = run_plugin("list")

    assert result.exit_code == 0, result.output
    assert "plugin1" in result.stdout
    assert "ida-config.json has no ida-install-dir" in result.stderr


def test_search_error_names_the_missing_install_dir(stale_install_dir):
    result = run_plugin("search")

    assert result.exit_code == 1
    assert f"ida-install-dir doesn't exist: {stale_install_dir}" in result.stdout
