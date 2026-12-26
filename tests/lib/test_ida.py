import json
import os
import platform
import re
import struct
import subprocess
import sys
import types
from pathlib import Path

import pytest
from click.testing import CliRunner
from fixtures import set_env_var, unset_env_var

import hcli.lib.config as config_module
from hcli.commands.ida import ida
from hcli.env import ENV
from hcli.lib.ida import (
    IdaProduct,
    MissingCurrentInstallationDirectory,
    _clean_env_for_idat,
    _is_ida_install_dir_name,
    _prepare_headless_ida_user_dir,
    _run_ida_batch_script,
    detect_binary_arch,
    find_current_ida_install_directory,
    find_current_ida_platform,
    find_current_ida_version,
    find_current_idat_executable,
    get_ida_binary_path,
    get_installer_args,
    install_ida,
    install_license,
    parse_version_from_dir_name,
    parse_version_from_ida_pro_py,
    parse_version_from_windows_registry,
    resolve_current_ida_install_directory,
    resolve_current_ida_version,
    run_installer,
)
from hcli.lib.ida.version import normalize_ida_binary_version, parse_version_from_ida_binary
from hcli.lib.util.io import get_os


def has_idat():
    if "HCLI_HAS_IDAT" not in os.environ:
        return True

    return os.environ["HCLI_HAS_IDAT"].lower() not in ("", "0", "false", "f")


def test_find_current_ida_install_directory():
    assert find_current_ida_install_directory().is_dir()


def test_resolve_current_ida_install_directory_precedence(tmp_path, monkeypatch):
    hcli_dir = tmp_path / "hcli"
    idadir = tmp_path / "idadir"
    set_env_var(monkeypatch, "HCLI_CURRENT_IDA_INSTALL_DIR", str(hcli_dir))
    set_env_var(monkeypatch, "IDADIR", str(idadir))

    resolved = resolve_current_ida_install_directory()
    assert (resolved.path, resolved.source) == (hcli_dir, "$HCLI_CURRENT_IDA_INSTALL_DIR")

    unset_env_var(monkeypatch, "HCLI_CURRENT_IDA_INSTALL_DIR")

    resolved = resolve_current_ida_install_directory()
    assert (resolved.path, resolved.source) == (idadir, "$IDADIR")


@pytest.mark.parametrize("configured", ["", "   ", "ida", "./ida"])
def test_resolve_current_ida_install_directory_rejects_cwd_relative_config(tmp_path, monkeypatch, configured):
    # #400: IDA writes an empty ida-install-dir, which must not select the working directory.
    unset_env_var(monkeypatch, "HCLI_CURRENT_IDA_INSTALL_DIR")
    unset_env_var(monkeypatch, "IDADIR")
    monkeypatch.setattr("hcli.lib.ida.is_running_in_ida", lambda: False)
    config_path = tmp_path / "ida-config.json"
    monkeypatch.setattr("hcli.lib.ida.get_ida_config_path", lambda: config_path)
    (tmp_path / "ida").mkdir()
    monkeypatch.chdir(tmp_path)

    config_path.write_text(json.dumps({"Paths": {"ida-install-dir": configured}}), encoding="utf-8")
    with pytest.raises(MissingCurrentInstallationDirectory):
        resolve_current_ida_install_directory()

    config_path.write_text(json.dumps({"Paths": {"ida-install-dir": str(tmp_path / "ida")}}), encoding="utf-8")
    assert resolve_current_ida_install_directory().path == tmp_path / "ida"


def test_set_default_keeps_unknown_keys_in_ida_config(tmp_path, monkeypatch):
    set_env_var(monkeypatch, "HCLI_IDAUSR", str(tmp_path / "idausr"))
    ida_dir = tmp_path / "ida"
    get_ida_binary_path(ida_dir).parent.mkdir(parents=True)
    get_ida_binary_path(ida_dir).touch()
    config_path = tmp_path / "idausr" / "ida-config.json"
    config_path.parent.mkdir()
    paths: dict[str, object] = {"ida-install-dir": "", "unknown-key": True}
    doc = {
        "Version": 1,
        "Paths": paths,
        "Settings": {"unknown-setting": "x"},
        "Plugins": {"some-plugin": {"settings": {"k": "v"}}},
        "Unknown": [1, 2, 3],
    }
    config_path.write_text(json.dumps(doc), encoding="utf-8")

    result = CliRunner().invoke(ida, ["set-default", str(ida_dir)])

    assert result.exit_code == 0, result.output
    paths["ida-install-dir"] = str(ida_dir.resolve())
    assert json.loads(config_path.read_text(encoding="utf-8")) == doc


@pytest.mark.parametrize("command", ["set-default", "switch"])
def test_set_default_rejects_instance_name(tmp_path, monkeypatch, command):
    set_env_var(monkeypatch, "HCLI_IDAUSR", str(tmp_path / "idausr"))
    monkeypatch.chdir(tmp_path)

    result = CliRunner().invoke(ida, [command, "ida-pro-9.1"])

    assert result.exit_code == 1
    assert "ida set-default PATH" in result.output
    assert not (tmp_path / "idausr").exists()


@pytest.mark.parametrize("args", [["list"], ["add", "--auto"], ["add", "ida", "/opt/ida"], ["remove", "--all"]])
def test_deprecated_instance_commands_do_nothing(tmp_path, monkeypatch, args):
    set_env_var(monkeypatch, "HCLI_IDAUSR", str(tmp_path / "idausr"))

    result = CliRunner(mix_stderr=False).invoke(ida, args)

    assert result.exit_code == 0
    assert result.stdout == ""
    assert "ida set-default" in result.stderr
    assert not (tmp_path / "idausr").exists()


def test_config_migration_deletes_ida_instance_keys(tmp_path, monkeypatch):
    config_dir = tmp_path / "hcli"
    monkeypatch.setattr(config_module, "user_config_dir", lambda *args, **kwargs: str(config_dir))
    config_dir.mkdir()
    config_file = config_dir / "config.json"
    config_file.write_text(
        json.dumps(
            {
                f"{ENV.HCLI_BINARY_NAME}.version": "0.0.0",
                "ida.instances": {"ida-pro-9.1": "/opt/ida-pro-9.1"},
                "ida.default": "ida-pro-9.1",
                "idb.sources": {"source-1": "/srv/idbs"},
            }
        ),
        encoding="utf-8",
    )

    config_module.ConfigStore()

    assert json.loads(config_file.read_text(encoding="utf-8")) == {
        f"{ENV.HCLI_BINARY_NAME}.version": ENV.HCLI_VERSION,
        "idb.sources": {"source-1": "/srv/idbs"},
    }


def test_resolve_current_ida_version_prefers_env(monkeypatch):
    set_env_var(monkeypatch, "HCLI_CURRENT_IDA_VERSION", "9.9")

    resolved = resolve_current_ida_version()

    assert resolved.version == "9.9"
    assert resolved.source == "$HCLI_CURRENT_IDA_VERSION"


@pytest.mark.skipif(not has_idat(), reason="Skip when idat not present (Free/Home)")
def test_find_current_idat_executable():
    assert find_current_idat_executable().is_file()


@pytest.mark.skipif(platform.system() != "Darwin", reason="requires arch detection of the real IDA binary")
def test_find_current_ida_platform_macos():
    assert find_current_ida_platform() in ("macos-x86_64", "macos-aarch64")


def test_find_current_ida_version():
    """The whole detection chain, run against the installation under test."""
    assert re.fullmatch(r"\d+\.\d+", find_current_ida_version())


@pytest.mark.skipif(not has_idat(), reason="editions with IDAPython should have python/ida_pro.py")
def test_parse_version_from_ida_pro_py():
    ida_dir = find_current_ida_install_directory()
    assert re.fullmatch(r"\d+\.\d+", parse_version_from_ida_pro_py(ida_dir) or "")


def test_parse_version_from_ida_pro_py_missing(tmp_path):
    assert parse_version_from_ida_pro_py(tmp_path) is None


def test_parse_version_from_dir_name():
    """Test parsing IDA version from directory names."""
    assert parse_version_from_dir_name(Path("/opt/IDA Professional 9.2")) == "9.2"
    assert parse_version_from_dir_name(Path("/opt/IDA-Professional-9.2")) == "9.2"
    assert parse_version_from_dir_name(Path("/opt/IDA Professional 9.1sp1")) == "9.1"
    assert parse_version_from_dir_name(Path("/Applications/IDA Professional 9.2.app")) == "9.2"
    assert parse_version_from_dir_name(Path("/opt/IDA Professional 9.4 beta 1")) == "9.4"
    assert parse_version_from_dir_name(Path("/opt/IDA-Professional-9.4-beta-1")) == "9.4"
    assert parse_version_from_dir_name(Path("/opt/ida-pro-9.4")) == "9.4"
    assert parse_version_from_dir_name(Path("/opt/my-ida")) is None


def test_normalize_ida_binary_version():
    assert normalize_ida_binary_version("9.4.260622.abc123def") == "9.4"
    assert normalize_ida_binary_version("9.0.241217") == "9.0"
    assert normalize_ida_binary_version("9.0.24.0925") == "9.0"
    assert normalize_ida_binary_version("9.4") == "9.4"
    assert normalize_ida_binary_version("not-a-version") is None


def test_parse_version_from_ida_binary_linux_fallback(monkeypatch, tmp_path):
    binary = tmp_path / "ida"
    binary.write_bytes(b"prefix 9.4.260622.abc123def suffix")

    monkeypatch.setattr("hcli.lib.ida.version.sys.platform", "linux")

    assert parse_version_from_ida_binary(binary) == "9.4"


def test_parse_version_from_ida_binary_windows_fallback(monkeypatch, tmp_path):
    binary = tmp_path / "ida.exe"
    binary.write_bytes(
        b"prefix"
        + "FileVersion".encode("utf-16-le")
        + b"\x00\x00"
        + "9.0.24.0925".encode("utf-16-le")
        + b"\x00\x00"
        + b"suffix"
    )

    monkeypatch.setattr("hcli.lib.ida.version.sys.platform", "win32")

    assert parse_version_from_ida_binary(binary) == "9.0"


def test_parse_version_from_windows_registry(monkeypatch):
    class FakeKey:
        def __init__(self, name):
            self.name = name

        def __enter__(self):
            return self

        def __exit__(self, exc_type, exc, tb):
            return False

    fake_winreg = types.SimpleNamespace(HKEY_LOCAL_MACHINE="HKLM", KEY_READ=1)

    def open_key(root, path, *_args):
        if root == "HKLM" and path == r"Software\Microsoft\Windows\CurrentVersion\Uninstall":
            return FakeKey("root")
        if isinstance(root, FakeKey) and root.name == "root" and path == "IDA Professional 9.1":
            return FakeKey("ida91")
        raise OSError

    def enum_key(_root, index):
        if index == 0:
            return "IDA Professional 9.1"
        raise OSError

    def query_value_ex(key, value_name):
        values = {
            "DisplayName": "IDA Professional 9.1",
            "DisplayVersion": "9.1",
            "InstallLocation": r"C:\IDA91",
        }
        if key.name == "ida91" and value_name in values:
            return values[value_name], None
        raise OSError

    fake_winreg.OpenKey = open_key
    fake_winreg.EnumKey = enum_key
    fake_winreg.QueryValueEx = query_value_ex
    fake_winreg.CloseKey = lambda _key: None

    monkeypatch.setitem(sys.modules, "winreg", fake_winreg)
    monkeypatch.setattr("hcli.lib.ida.is_ida_dir", lambda _path: True)

    # the install location is non-standard, so the registry display name is the only version source
    assert parse_version_from_windows_registry(Path(r"C:\IDA91")) == "9.1"


@pytest.mark.parametrize(
    "filename, expected",
    [
        ("ida-pro_94_x64linux.run", "IDA Professional 9.4"),
        ("ida-classroom_94_x64linux.run", "IDA Classroom 9.4"),
        ("ida-essential_94_x64linux.run", "IDA Essential 9.4"),
        ("ida-free_94_x64linux.run", "IDA Free 9.4"),
        ("ida-home-arm_94_x64linux.run", "IDA Home (ARM) 9.4"),
        ("ida-home-mips_94_x64linux.run", "IDA Home (MIPS) 9.4"),
        ("ida-home-pc_94_x64linux.run", "IDA Home (PC) 9.4"),
        ("ida-home-ppc_94_x64linux.run", "IDA Home (PPC) 9.4"),
        ("ida-home-riscv_94_x64linux.run", "IDA Home (RISC-V) 9.4"),
    ],
)
def test_installer_filename_parsing_matches_ida_xml_editions(filename, expected):
    """Installer filename editions should map to ida.xml's ida_edition names."""
    assert str(IdaProduct.from_installer_filename(filename)) == expected


@pytest.mark.parametrize(
    "name",
    [
        # Windows install directories and macOS app bundles from ida.xml.
        "IDA Professional 9.4",
        "IDA Classroom 9.4",
        "IDA Essential 9.4",
        "IDA Free 9.4",
        "IDA Home (ARM) 9.4",
        "IDA Home (MIPS) 9.4",
        "IDA Home (PC) 9.4",
        "IDA Home (PPC) 9.4",
        "IDA Home (RISC-V) 9.4.app",
        # Linux install directories from ida.xml.
        "ida-pro-9.4",
        "ida-classroom-9.4",
        "ida-essential-9.4",
        "ida-free-9.4",
        "ida-home-arm-9.4",
        "ida-home-mips-9.4",
        "ida-home-pc-9.4",
        "ida-home-ppc-9.4",
        "ida-home-riscv-9.4",
        # Legacy hcli Linux install directory names.
        "IDA Professional 9.2",
        "IDA-Professional-9.2",
        "IDA-Home-(PC)-9.2",
    ],
)
def test_ida_install_dir_name_detection_matches_ida_xml(name):
    assert _is_ida_install_dir_name(name)


@pytest.mark.parametrize("name", ["IDA 9.4", "ida-unknown-9.4", "IDA Professional", "my-ida-pro-9.4"])
def test_ida_install_dir_name_detection_rejects_non_installer_names(name):
    assert not _is_ida_install_dir_name(name)


def _elf_header(e_machine: int) -> bytes:
    header = bytearray(20)
    header[0:4] = b"\x7fELF"
    header[4] = 2  # 64-bit
    header[5] = 1  # little-endian
    struct.pack_into("<H", header, 18, e_machine)
    return bytes(header)


def _macho_header(cpu_type: int) -> bytes:
    header = bytearray(20)
    struct.pack_into("<I", header, 0, 0xFEEDFACF)  # MH_MAGIC_64
    struct.pack_into("<I", header, 4, cpu_type)
    return bytes(header)


def _pe_binary(machine: int) -> bytes:
    pe_offset = 0x80
    dos_header = bytearray(pe_offset + 6)
    dos_header[0:2] = b"MZ"
    struct.pack_into("<I", dos_header, 0x3C, pe_offset)
    dos_header[pe_offset : pe_offset + 4] = b"PE\0\0"
    struct.pack_into("<H", dos_header, pe_offset + 4, machine)
    return bytes(dos_header)


@pytest.mark.parametrize(
    ("header", "expected"),
    [
        (_elf_header(0x3E), "x86_64"),  # EM_X86_64
        (_elf_header(0xB7), "aarch64"),  # EM_AARCH64
        (_macho_header(0x01000007), "x86_64"),  # CPU_TYPE_X86_64
        (_macho_header(0x0100000C), "aarch64"),  # CPU_TYPE_ARM64
        (_pe_binary(0x8664), "x86_64"),  # IMAGE_FILE_MACHINE_AMD64
        (_pe_binary(0xAA64), "aarch64"),  # IMAGE_FILE_MACHINE_ARM64
        (b"not a binary format at all!", None),
    ],
    ids=["elf-x86_64", "elf-aarch64", "macho-x86_64", "macho-aarch64", "pe-x86_64", "pe-aarch64", "unrecognized"],
)
def test_detect_binary_arch(tmp_path, header, expected):
    binary = tmp_path / "ida"
    binary.write_bytes(header)

    assert detect_binary_arch(binary) == expected


def test_clean_env_for_idat_keeps_path(tmp_path, monkeypatch):
    monkeypatch.setenv("PATH", str(tmp_path))
    monkeypatch.setenv("PYTHONHOME", "/some/python")

    env = _clean_env_for_idat()

    assert env["PATH"] == str(tmp_path)
    assert "PYTHONHOME" not in env


def test_run_ida_batch_script_reports_why_idapython_did_not_start(tmp_path, monkeypatch):
    def run_idat(cmd, **kwargs):
        log_path = next(arg[2:] for arg in cmd if arg.startswith("-L"))
        Path(log_path).write_text("Couldn't initialize IDAPython: No Python was found on PATH.\n", encoding="utf-8")
        return subprocess.CompletedProcess(cmd, 1, stdout="", stderr="FATAL ERROR: x.py: unknown file extension\n")

    monkeypatch.setattr("hcli.lib.ida.subprocess.run", run_idat)

    with pytest.raises(RuntimeError) as e:
        _run_ida_batch_script(tmp_path / "idat", "")

    assert str(e.value) == (
        "failed to invoke idat: Couldn't initialize IDAPython: No Python was found on PATH. "
        "FATAL ERROR: x.py: unknown file extension"
    )


def test_prepare_headless_ida_user_dir_copies_only_required_files(tmp_path):
    source_dir = tmp_path / "source"
    target_dir = tmp_path / "target"

    (source_dir / "cfg").mkdir(parents=True)
    (source_dir / "cfg" / "idapython.cfg").write_text("configured", encoding="utf-8")
    (source_dir / "plugins").mkdir()
    (source_dir / "plugins" / "bad_plugin.py").write_text("raise RuntimeError", encoding="utf-8")
    (source_dir / "mcp").mkdir()
    (source_dir / "mcp" / "state.json").write_text("{}", encoding="utf-8")
    (source_dir / "ida.reg").write_text("registry", encoding="utf-8")
    (source_dir / "ida-config.json").write_text("{}", encoding="utf-8")
    (source_dir / "idapythonrc.py").write_text("raise RuntimeError", encoding="utf-8")
    (source_dir / "license.hexlic").write_text("license", encoding="utf-8")

    _prepare_headless_ida_user_dir(source_dir, target_dir)

    assert (target_dir / "cfg" / "idapython.cfg").read_text(encoding="utf-8") == "configured"
    assert (target_dir / "ida.reg").read_text(encoding="utf-8") == "registry"
    assert (target_dir / "idapythonrc.py").read_text(encoding="utf-8") == "raise RuntimeError"
    assert (target_dir / "license.hexlic").read_text(encoding="utf-8") == "license"
    assert not (target_dir / "ida-config.json").exists()
    assert not (target_dir / "plugins").exists()
    assert not (target_dir / "mcp").exists()


@pytest.mark.parametrize(
    "filename",
    [
        "ida-pro_93_x64win.exe",
        "ida-pro_94_x64win.exe",
        "ida-essential_94_x64win.exe",
        "ida-home-riscv_94_x64win.exe",
    ],
)
def test_installer_args_disable_install_python_on_windows(filename):
    product = IdaProduct.from_installer_filename(filename)
    args = get_installer_args(Path("C:/IDA"), product, "windows")
    assert args[args.index("--install_python") + 1] == "0"


@pytest.mark.parametrize(
    "filename",
    [
        "ida-free-pc_92_x64win.exe",
        "ida-free-pc_93sp2_x64win.exe",
        "ida-free-pc_94_x64win.exe",
        "ida-free_95_x64win.exe",
    ],
)
def test_installer_args_omit_install_python_for_ida_free(filename):
    product = IdaProduct.from_installer_filename(filename)
    assert "--install_python" not in get_installer_args(Path("C:/IDA"), product, "windows")


@pytest.mark.parametrize("os_name", ["linux", "mac"])
def test_installer_args_omit_install_python_off_windows(os_name):
    product = IdaProduct.from_installer_filename("ida-pro_93_x64linux.run")
    args = get_installer_args(Path("/opt/ida"), product, os_name)
    assert args == ["--mode", "unattended", "--prefix", str(Path("/opt/ida"))]


def test_run_installer_reports_installer_output_on_failure():
    script = "import sys; print('Unknown option: --install_python'); sys.exit(1)"
    with pytest.raises(RuntimeError, match="Unknown option: --install_python"):
        run_installer([sys.executable, "-c", script])


def test_run_installer_accepts_success():
    run_installer([sys.executable, "-c", "pass"])


def test_install_ida_removes_install_dir_when_installer_fails(tmp_path):
    suffix = {"windows": "x64win.exe", "linux": "x64linux.run", "mac": "armmac.app.zip"}[get_os()]
    installer = tmp_path / f"ida-free-pc_94_{suffix}"
    installer.write_bytes(b"not an installer")
    install_dir = tmp_path / "ida"

    with pytest.raises((RuntimeError, OSError)):
        install_ida(installer, install_dir)

    assert not install_dir.exists()


@pytest.mark.skipif(get_os() != "linux", reason="Linux .run installer")
def test_install_ida_runs_non_executable_installer_without_modifying_it(tmp_path):
    # portal downloads have no execute bit, and the user may not be allowed to add one (#397)
    installer = tmp_path / "ida-free-pc_94_x64linux.run"
    installer.write_text('#!/bin/sh\nwhile [ "$1" != "--prefix" ]; do shift; done\ntouch "$2/ida"\n')
    installer.chmod(0o444)
    contents = installer.read_bytes()
    install_dir = tmp_path / "ida"

    install_ida(installer, install_dir)

    assert (install_dir / "ida").exists()
    assert installer.stat().st_mode & 0o777 == 0o444
    assert installer.read_bytes() == contents
    assert set(tmp_path.iterdir()) == {installer, install_dir}


def test_install_license_copies_file_into_target(tmp_path):
    source_dir = tmp_path / "downloads"
    target_dir = tmp_path / "idausr"
    source_dir.mkdir()
    target_dir.mkdir()
    license_file = source_dir / "idapro_96-0000-0000-01.hexlic"
    license_file.write_text("license")

    install_license(license_file, target_dir)

    assert (target_dir / license_file.name).read_text() == "license"


def test_install_license_accepts_file_already_in_target(tmp_path):
    license_file = tmp_path / "idapro_96-0000-0000-01.hexlic"
    license_file.write_text("license")

    install_license(license_file, tmp_path)

    assert license_file.read_text() == "license"
