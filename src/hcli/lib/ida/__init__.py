"""IDA Pro utilities for installation and path management."""

import errno
import json
import logging
import ntpath
import os
import re
import shutil
import struct
import subprocess
import sys
import tempfile
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from functools import total_ordering
from pathlib import Path
from typing import Any, Literal, NamedTuple

import rich.console
from packaging.version import InvalidVersion, Version
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_serializer
from rich.markup import escape

from hcli.env import ENV
from hcli.lib.console import stderr_console
from hcli.lib.ida.running import (
    RUNNING_IDA_SOURCE,
    get_running_ida_install_dir,
    get_running_ida_platform,
    get_running_ida_user_dir,
    get_running_ida_version,
    is_running_in_ida,
)
from hcli.lib.ida.version import parse_version_from_ida_binary
from hcli.lib.util.io import NoSpaceError, check_free_space, get_hcli_display_command, get_os
from hcli.lib.venv import PARENT_PYTHON_ENV_VARS, get_path_without_hcli_environment, resolve_user_virtual_env

logger = logging.getLogger(__name__)


class _WindowsRegistryInstallation(NamedTuple):
    """IDA installation metadata from the Windows uninstall registry."""

    path: Path
    display_name: str
    display_version: str | None


@dataclass
@total_ordering
class IdaProduct:
    product: str
    major: int
    minor: int
    suffix: str | None = None

    @classmethod
    def from_installer_filename(cls, filename: str):
        """Parse IDA installer filename to extract version information.

        Args:
            filename: IDA installer filename (e.g., 'ida-pro_92_x64linux.run')

        Raises:
            ValueError: If filename format is not recognized
        """
        basename = filename
        for ext in [".app.zip", ".run", ".exe"]:
            if basename.endswith(ext):
                basename = basename[: -len(ext)]
                break

        # filename pattern: ida-{product}_{version}_{platform}
        match = re.match(r"^ida-([^_]+)_(\d{2})(sp\d+)?_", basename)
        if not match:
            raise ValueError(f"Unrecognized installer filename format: {filename}")

        product_part = match.group(1)  # like: pro, home-pc, essential
        version_major = int(match.group(2)[0])  # like: 9
        version_minor = int(match.group(2)[1])  # like: 1
        suffix = match.group(3) or None  # like: sp1

        product_mapping = {
            "pro": "IDA Professional",
            "classroom": "IDA Classroom",
            "essential": "IDA Essential",
            "free": "IDA Free",
            "home-arm": "IDA Home (ARM)",
            "home-mips": "IDA Home (MIPS)",
            "home-pc": "IDA Home (PC)",
            "home-ppc": "IDA Home (PPC)",
            "home-riscv": "IDA Home (RISC-V)",
            # Backwards-compatible aliases used by older portal assets.
            "classroom-free": "IDA Classroom",
            "free-pc": "IDA Free",
        }

        product = product_mapping.get(product_part, f"IDA {product_part.title()}")
        return cls(product, version_major, version_minor, suffix)

    def __str__(self):
        base = f"{self.product} {self.major}.{self.minor}"
        return f"{base}{self.suffix}" if self.suffix else base

    def __lt__(self, other):
        if not isinstance(other, IdaProduct):
            return NotImplemented
        return (self.product, self.major, self.minor, self.suffix or "") < (
            other.product,
            other.major,
            other.minor,
            other.suffix or "",
        )


def get_ida_user_dir() -> Path:
    """Get the IDA Pro user directory.

    Precedence: $HCLI_IDAUSR, then the running IDA process (when hcli runs
    inside IDA), then the first entry of $IDAUSR, then the platform default.
    """
    if ENV.HCLI_IDAUSR is not None:
        return Path(ENV.HCLI_IDAUSR)

    if is_running_in_ida():
        return get_running_ida_user_dir()

    if ENV.IDAUSR is not None:
        return Path(ENV.IDAUSR.split(os.pathsep)[0])

    os_ = get_os()
    if os_ == "windows":
        appdata = os.environ.get("APPDATA")
        if not appdata:
            raise ValueError("Failed to determine %APPDATA% location: environment variable not set")

        return Path(appdata) / "Hex-Rays" / "IDA Pro"
    elif os_ in ("linux", "mac"):
        home = os.environ.get("HOME")
        if not home:
            raise ValueError("Failed to determine home directory: environment variable not set")
        return Path(home) / ".idapro"
    else:
        raise ValueError(f"Unsupported operating system: {os_}")


def get_user_home_dir() -> Path:
    """Get the user home directory."""
    os_ = get_os()
    if os_ == "windows":
        appdata = os.environ.get("APPDATA")
        if not appdata:
            raise ValueError("Failed to determine %APPDATA% location: environment variable not set")

        return Path(appdata)
    elif os_ in ("linux", "mac"):
        home = os.environ.get("HOME")
        if not home:
            raise ValueError("Failed to determine home directory: environment variable not set")
        return Path(home)
    else:
        raise ValueError(f"Unsupported operating system: {os_}")


def get_default_ida_install_directory(ver: IdaProduct) -> Path:
    """Get the default installation directory for IDA Pro."""

    # like "IDA Professional 9.1sp1"
    app_directory_name = str(ver)

    os_ = get_os()
    if os_ == "windows":
        return Path(os.environ.get("ProgramFiles", r"C:\Program Files")) / app_directory_name
    elif os_ == "linux":
        # workaround for #99: idat from IDA 9.2 on Linux fails to start if the path contains a space.
        # so we avoid using the path component "IDA Professional 9.2" and instead use "IDA-Professional-9.2"
        # which is ugly but works.
        #
        # idat is only used to discover the path to IDA's Python interpreter (when pip
        # dependencies need to be installed). Version and platform are detected statically.
        #
        # see also the warnings in commands/ida/install.py.
        #
        # this is confirmed to be fixed in IDA 9.3 for Linux
        if ver.major == 9 and ver.minor == 2 and " " in app_directory_name:
            # "IDA Professional 9.2" -> "IDA-Professional-9.2"
            sanitized_name = app_directory_name.replace(" ", "-")
            logger.info(
                f"Sanitized installation directory name for IDA 9.2 on Linux: '{app_directory_name}' -> '{sanitized_name}'"
            )
            app_directory_name = sanitized_name

        return get_user_home_dir() / ".local" / "share" / "applications" / app_directory_name
    elif os_ == "mac":
        return Path("/Applications/") / f"{app_directory_name}.app"
    else:
        raise ValueError(f"Unsupported operating system: {os_}")


def _normalize_install_dir(ida_dir: Path) -> Path:
    """Normalize an IDA install directory to the bundle root on macOS.

    The ida-config.json ``ida-install-dir`` may contain either the ``.app``
    bundle path or the inner ``Contents/MacOS`` path (IDA itself writes the
    latter).  Every consumer expects the bundle root, so strip the suffix.
    """
    if get_os() == "mac" and ida_dir.name == "MacOS" and ida_dir.parent.name == "Contents":
        return ida_dir.parent.parent
    return ida_dir


def get_ida_path(ida_dir: Path) -> Path:
    """Get the IDA application path from the installation directory."""
    if get_os() == "mac":
        ida_dir = _normalize_install_dir(ida_dir)
        return Path(ida_dir) / "Contents" / "MacOS"
    else:
        return Path(ida_dir)


def get_ida_binary_path(ida_dir: Path, suffix: str = "") -> Path:
    """Get the IDA binary path."""
    if get_os() == "windows":
        return Path(get_ida_path(ida_dir)) / f"ida{suffix}.exe"
    else:
        return Path(get_ida_path(ida_dir)) / f"ida{suffix}"


# Edition names as they appear on disk, per the IDA installer (../ida/ida/build/ida.xml).
# Windows install directories and macOS app bundles use ``IDA ${ida_edition} ${version}``;
# Linux install directories use ``ida-${edition}-${version}``.
_IDA_INSTALLER_EDITIONS: dict[str, str] = {
    "pro": "Professional",
    "classroom": "Classroom",
    "essential": "Essential",
    "free": "Free",
    "home-arm": "Home (ARM)",
    "home-mips": "Home (MIPS)",
    "home-pc": "Home (PC)",
    "home-ppc": "Home (PPC)",
    "home-riscv": "Home (RISC-V)",
}

_IDA_VERSION_RE = r"\d+\.\d+(?:sp\d+)?"
_IDA_DISPLAY_DIR_NAME_RE = re.compile(
    r"^IDA (?:" + "|".join(re.escape(e) for e in _IDA_INSTALLER_EDITIONS.values()) + rf") {_IDA_VERSION_RE}$",
)
_IDA_LINUX_DIR_NAME_RE = re.compile(
    r"^ida-(?:" + "|".join(re.escape(e) for e in _IDA_INSTALLER_EDITIONS) + rf")-{_IDA_VERSION_RE}$",
)
# hcli <= 0.12 installed Linux IDA under display-style directory names below
# ~/.local/share/applications; IDA 9.2 used a space-free variant as a workaround.
_IDA_LEGACY_LINUX_DIR_NAME_RE = re.compile(
    r"^IDA[- ](?:"
    + "|".join(re.escape(e).replace(r"\ ", r"[- ]") for e in _IDA_INSTALLER_EDITIONS.values())
    + rf")[- ]{_IDA_VERSION_RE}$",
)


def _is_ida_install_dir_name(name: str) -> bool:
    """Match installer-produced install dir / app-bundle names."""
    name = name.removesuffix(".app")
    return bool(
        _IDA_DISPLAY_DIR_NAME_RE.match(name)
        or _IDA_LINUX_DIR_NAME_RE.match(name)
        or _IDA_LEGACY_LINUX_DIR_NAME_RE.match(name)
    )


def is_idalib_capable_installation(ida_dir: Path) -> bool:
    """Whether an IDA installation has idalib available.

    Raises:
        ValueError: on an unsupported operating system.
    """
    os_ = get_os()
    if os_ == "windows":
        filename = "idalib.dll"
    elif os_ == "linux":
        filename = "libidalib.so"
    elif os_ == "mac":
        filename = "libidalib.dylib"
    else:
        raise ValueError(f"Unsupported operating system: {os_}")
    return (get_ida_path(ida_dir) / filename).exists()


def _dedupe_paths(paths: list[Path]) -> list[Path]:
    """Deduplicate by resolved path, preserving first-seen order."""
    seen: set[Path] = set()
    ret: list[Path] = []
    for p in paths:
        try:
            key = p.resolve()
        except OSError:
            key = p
        if key in seen:
            continue
        seen.add(key)
        ret.append(p)
    return ret


def _find_windows_registry_installations() -> list[_WindowsRegistryInstallation]:
    r"""Read IDA installation metadata from the Add/Remove Programs registry under HKLM.

    The installer writes a key per install under
    ``HKLM\Software\Microsoft\Windows\CurrentVersion\Uninstall\IDA <edition> <version>``.
    """
    try:
        import winreg as _winreg  # type: ignore[import-not-found]
    except ImportError:
        return []

    winreg: Any = _winreg
    ret: list[_WindowsRegistryInstallation] = []
    uninstall_path = r"Software\Microsoft\Windows\CurrentVersion\Uninstall"
    try:
        root = winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, uninstall_path, 0, winreg.KEY_READ)
    except OSError:
        return ret

    try:
        i = 0
        while True:
            try:
                subkey_name = winreg.EnumKey(root, i)
            except OSError:
                break
            i += 1
            try:
                with winreg.OpenKey(root, subkey_name, 0, winreg.KEY_READ) as subkey:
                    try:
                        display_name, _ = winreg.QueryValueEx(subkey, "DisplayName")
                    except OSError:
                        continue
                    if not isinstance(display_name, str) or not _is_ida_install_dir_name(display_name):
                        continue
                    try:
                        install_location, _ = winreg.QueryValueEx(subkey, "InstallLocation")
                    except OSError:
                        continue
                    if not install_location:
                        continue
                    display_version = None
                    try:
                        raw_display_version, _ = winreg.QueryValueEx(subkey, "DisplayVersion")
                    except OSError:
                        pass
                    else:
                        if isinstance(raw_display_version, str):
                            display_version = raw_display_version
                    path = Path(install_location)
                    if is_ida_dir(path):
                        ret.append(_WindowsRegistryInstallation(path, display_name, display_version))
            except OSError:
                continue
    finally:
        winreg.CloseKey(root)
    return ret


def _find_windows_installs_from_registry() -> list[Path]:
    """Read InstallLocation from the Add/Remove Programs registry under HKLM."""
    return [installation.path for installation in _find_windows_registry_installations()]


def find_standard_windows_installations() -> list[Path]:
    """Find standard IDA installations on Windows."""
    ret: list[Path] = list(_find_windows_installs_from_registry())

    base_directory = Path(os.environ.get("ProgramFiles", r"C:\Program Files"))
    if base_directory.exists():
        for entry in base_directory.iterdir():
            if not entry.is_dir():
                continue
            if not _is_ida_install_dir_name(entry.name):
                continue
            if not is_ida_dir(entry):
                continue
            ret.append(entry)

    return _dedupe_paths(ret)


def _find_linux_installs_from_desktop_files() -> list[Path]:
    """Parse ``com.hex_rays.IDA.*.desktop`` shortcut files to recover install dirs.

    The installer writes a desktop entry whose ``Exec=`` points at ``<installdir>/ida``,
    so the parent of that path is the install directory regardless of where the user
    chose to install.
    """
    ret: list[Path] = []

    search_dirs: list[Path] = []
    xdg = os.environ.get("XDG_DATA_HOME")
    if xdg:
        search_dirs.append(Path(xdg) / "applications")
    search_dirs.extend((get_user_home_dir() / ".local" / "share" / "applications", Path("/usr/share/applications")))

    for app_dir in search_dirs:
        if not app_dir.exists():
            continue
        for desktop in app_dir.glob("com.hex_rays.IDA.*.desktop"):
            try:
                text = desktop.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            for line in text.splitlines():
                if not line.startswith("Exec="):
                    continue
                # Exec= can include arguments; the binary is the first whitespace-separated token.
                exec_value = line[len("Exec=") :].strip()
                if not exec_value:
                    break
                exec_path = Path(exec_value.split()[0])
                install_dir = exec_path.parent
                if is_ida_dir(install_dir):
                    ret.append(install_dir)
                break
    return ret


def _find_ida_installs_in_directory(base: Path) -> list[Path]:
    """Find direct child directories whose names match IDA installer naming."""
    ret: list[Path] = []
    try:
        entries = list(base.iterdir()) if base.exists() else []
    except OSError:
        return ret

    for entry in entries:
        if not entry.is_dir():
            continue
        if not _is_ida_install_dir_name(entry.name):
            continue
        if not is_ida_dir(entry):
            continue
        ret.append(entry)
    return ret


def find_standard_linux_installations() -> list[Path]:
    """Find standard IDA installations on Linux."""
    ret: list[Path] = list(_find_linux_installs_from_desktop_files())

    # ida.xml's Linux default is ${platform_install_prefix}/ida-${edition}-${version}.
    # Depending on whether the installer runs per-user or as root, common prefixes
    # are the user's home directory or system locations like /opt. Also retain the
    # legacy hcli prefix used before we matched installer naming.
    for base in (
        get_user_home_dir(),
        Path("/opt"),
        Path("/usr/local"),
        get_user_home_dir() / ".local" / "share" / "applications",
    ):
        ret.extend(_find_ida_installs_in_directory(base))

    return _dedupe_paths(ret)


def _find_mac_installs_from_spotlight() -> list[Path]:
    """Use Spotlight to locate IDA app bundles by CFBundleIdentifier.

    All editions share ``com.hexrays.ida`` (per ui/ida/qt/Info.plist.ida in ci-ida).
    """
    if not shutil.which("mdfind"):
        return []
    try:
        result = subprocess.run(
            ["mdfind", "kMDItemCFBundleIdentifier == 'com.hexrays.ida'"],
            capture_output=True,
            text=True,
            check=False,
            timeout=10,
        )
    except (OSError, subprocess.TimeoutExpired):
        return []
    if result.returncode != 0:
        return []

    ret: list[Path] = []
    for line in result.stdout.splitlines():
        line = line.strip()
        if not line:
            continue
        path = Path(line)
        if not _is_ida_install_dir_name(path.name):
            continue
        if not is_ida_dir(path):
            continue
        ret.append(path)
    return ret


def find_standard_mac_installations() -> list[Path]:
    """Find standard IDA installations on macOS."""
    ret: list[Path] = list(_find_mac_installs_from_spotlight())

    for base in (Path("/Applications"), get_user_home_dir() / "Applications"):
        if not base.exists():
            continue
        for entry in base.iterdir():
            if not entry.is_dir():
                continue
            if not _is_ida_install_dir_name(entry.name):
                continue
            if not is_ida_dir(entry):
                continue
            ret.append(entry)

    return _dedupe_paths(ret)


def find_standard_installations() -> list[Path]:
    """Find standard IDA installations."""
    ret: list[Path] = []

    try:
        ret.append(find_current_ida_install_directory())
    except MissingCurrentInstallationDirectory:
        pass

    os_ = get_os()
    if os_ == "windows":
        ret.extend(find_standard_windows_installations())
    elif os_ == "linux":
        ret.extend(find_standard_linux_installations())
    elif os_ == "mac":
        ret.extend(find_standard_mac_installations())
    else:
        raise ValueError(f"Unsupported operating system: {os_}")

    return _dedupe_paths(ret)


def is_ida_dir(ida_dir: Path) -> bool:
    """Check if a directory contains a valid IDA installation."""
    binary_path = Path(get_ida_binary_path(ida_dir))
    return binary_path.exists()


def install_license(license_path: Path, target_path: Path) -> None:
    """Install a license file to an IDA directory."""
    target_file = target_path / license_path.name
    if target_file.exists() and target_file.samefile(license_path):
        # shutil.copy2 fails with a sharing violation on Windows when source and destination are the same file.
        logger.debug("license already installed: %s", target_file)
        return
    shutil.copy2(license_path, target_file)


def get_license_dir(ida_dir: Path) -> Path:
    """Get the license directory for an IDA installation."""
    return get_ida_path(ida_dir)


def accept_eula(install_dir: Path) -> None:
    # Accept the EULA (to be persistent across runs - you need to mount $HOME/.idapro as a volume)
    old_idadir = os.environ.get("IDADIR")
    os.environ["IDADIR"] = str(install_dir)
    try:
        try:
            # force this to be imported first and not reordered by ruff
            import idapro
            import ida_pro  # isort: skip
            import ida_registry  # isort: skip
        except Exception:
            raise RuntimeError("idalib not available")

        if hasattr(idapro, "accept_eula"):  # IDA 9.6+
            if not idapro.accept_eula():
                raise RuntimeError("EULA text (license.txt) not found in IDA install directory")
        else:
            ida_registry.reg_write_int("EULA 90" if ida_pro.IDA_SDK_VERSION < 950 else "EULA 95", 1)
        logger.info("EULA accepted")
    finally:
        if old_idadir is None:
            os.environ.pop("IDADIR", None)
        else:
            os.environ["IDADIR"] = old_idadir


def install_ida(installer: Path, install_dir: Path):
    r"""
    Install IDA Pro from an installer.

    Args:
      installer: path to the installer downloaded from the Hex-Rays portal.
      install_dir: path to the installation directory, which should not already exist.

    Raises:
      ValueError: the installer filename does not follow the Hex-Rays naming scheme.

    Installation directory should look like:
      - %Program Files%\IDA Professional 9.1\
      - /Applications/IDA Professional 9.1.app/
      - /opt/ida-9.1/
      - /tmp/ida-9.1/
      - ...
    """
    if install_dir.exists():
        raise FileExistsError(
            f"Installation directory already exists: {install_dir}\n"
            f"Please remove the existing directory first or choose a different location."
        )

    logger.info(f"Installing IDA in {install_dir}")

    installer_size = installer.stat().st_size
    check_free_space(install_dir.parent, installer_size * 3)

    product = IdaProduct.from_installer_filename(installer.name)

    install_dir.mkdir(parents=True, exist_ok=False)

    try:
        current_os = get_os()
        if current_os == "mac":
            _install_ida_mac(installer, install_dir, product)
        elif current_os == "linux":
            _install_ida_unix(installer, install_dir, product)
        elif current_os == "windows":
            _install_ida_windows(installer, install_dir, product)
        else:
            raise ValueError(f"unsupported OS: {current_os}")

        _validate_installed_ida(install_dir)
    except Exception as e:
        logger.error(f"Installation failed: {e}")
        # a leftover directory makes the next `hcli ida install` report "already exists" instead of installing
        shutil.rmtree(install_dir, ignore_errors=True)
        raise


def _validate_installed_ida(install_dir: Path) -> None:
    contents = list(install_dir.iterdir())
    logger.debug("installed contents: %s", contents)
    if not len(contents):
        raise RuntimeError("installation failed: installation directory contents not created")

    if not is_ida_dir(install_dir):
        raise RuntimeError(f"installation failed: {get_ida_binary_path(install_dir).name} not created")


def _install_ida_mac(installer: Path, prefix: Path, product: IdaProduct) -> None:
    """Install IDA on macOS."""
    if not shutil.which("unzip"):
        raise RuntimeError("unzip is required to install IDA on macOS")

    with (
        tempfile.TemporaryDirectory(prefix="hcli_") as temp_unpack_dir,
        tempfile.TemporaryDirectory(prefix="hcli_") as temp_install_dir,
    ):
        logger.info(f"Unpacking installer to {temp_unpack_dir}...")

        # Unpack the installer
        process = subprocess.run(
            ["unzip", "-qq", str(installer), "-d", temp_unpack_dir], capture_output=True, check=False
        )

        if process.returncode != 0:
            raise RuntimeError("Failed to unpack installer")

        entries = list(Path(temp_unpack_dir).iterdir())
        if len(entries) != 1:
            raise ValueError(f"unexpected contents of zip archive: {len(entries)} root directories")

        # typically this is the app name, like `ida-pro_90_armmac.app`
        # however the directory name might not be precisely the same as the zip archive filename
        # such as in SP releases.
        app_name = entries[0]

        installer_path = None
        for platform in ("osx-arm64", "osx-x86_64"):
            candidate_path = Path(temp_unpack_dir) / app_name / "Contents" / "MacOS" / platform
            if candidate_path.exists():
                installer_path = candidate_path
                break

        if not installer_path:
            raise RuntimeError("Installer executable not found")

        logger.info(f"Running installer {app_name}...")
        temp_install_path = Path(temp_install_dir)
        args = get_installer_args(temp_install_path, product, "mac")

        run_installer([str(installer_path)] + args)

        # Find installed folder and copy to prefix
        installed_folders = list(temp_install_path.iterdir())

        if not installed_folders:
            raise RuntimeError("No installation found after running installer")

        install_folder = installed_folders[0]
        _copy_dir(install_folder, prefix)


def _install_ida_unix(installer: Path, prefix: Path, product: IdaProduct) -> None:
    """Install IDA on Unix/Linux."""
    args = get_installer_args(prefix, product, "linux")

    home_dir = get_user_home_dir()
    share_dir = Path(home_dir) / ".local" / "share" / "applications"
    share_dir.mkdir(parents=True, exist_ok=True)

    # Portal downloads arrive without the execute bit, and the user may not be able to add it
    # (read-only mount, file owned by someone else), so run a private executable copy instead.
    # The copy goes next to the install directory, which is writable and must allow execution anyway.
    with tempfile.TemporaryDirectory(prefix="hcli_", dir=prefix.parent) as temp_dir:
        installer_copy = Path(temp_dir) / installer.name
        shutil.copyfile(installer, installer_copy)
        installer_copy.chmod(0o700)

        run_installer([str(installer_copy)] + args)


def _install_ida_windows(installer: Path, prefix: Path, product: IdaProduct) -> None:
    """Install IDA on Windows."""
    args = get_installer_args(prefix, product, "windows")

    run_installer(["cmd", "/c", str(installer)] + args)


def run_installer(command: list[str]) -> None:
    """Run an IDA installer to completion.

    Raises:
      RuntimeError: the installer exits with a non-zero status. The message
        contains the installer output, such as "Unknown option: ...".
    """
    process = subprocess.run(command, capture_output=True, check=False)
    if process.returncode != 0:
        output = (process.stdout + process.stderr).decode(errors="replace").strip()
        raise RuntimeError(f"Installer execution failed: {output}" if output else "Installer execution failed")


def get_installer_args(prefix: Path, product: IdaProduct, os_name: str) -> list[str]:
    """Get the command line for an unattended run of the IDA installer.

    On Windows, hcli passes `--install_python 0` so the installer does not
    install its bundled Python. The IDA Free installers do not have this
    option and fail with "Unknown option: --install_python", so hcli does
    not pass it to them.
    """
    args = ["--mode", "unattended"]

    if os_name == "windows" and product.product != "IDA Free":
        args.extend(["--install_python", "0"])

    if prefix:
        args.extend(["--prefix", str(prefix)])

    return args


def _copy_dir(src_path: Path, dest_path: Path) -> None:
    """Copy directory recursively."""
    if not src_path.exists():
        return

    dest_path.mkdir(parents=True, exist_ok=True)

    for item in src_path.rglob("*"):
        relative_path = item.relative_to(src_path)
        dest_item = dest_path / relative_path

        if item.is_dir():
            dest_item.mkdir(parents=True, exist_ok=True)
        elif item.is_file():
            dest_item.parent.mkdir(parents=True, exist_ok=True)
            try:
                shutil.copy2(item, dest_item)
            except OSError as e:
                if e.errno == errno.ENOSPC:
                    if dest_item.exists():
                        dest_item.unlink()
                    raise NoSpaceError(dest_path) from e
                raise


# extra="allow" on every model in the ida-config.json tree: the file is IDA's
# own, so keys hcli does not model must survive a read -> mutate -> write
# round-trip. pydantic's default extra="ignore" would silently drop them on
# every writer (plugin config set/delete, ida switch, the repo migration).


class PathsConfig(BaseModel):
    model_config = ConfigDict(serialize_by_alias=True, extra="allow")  # type: ignore

    # like: "/Applications/IDA Professional 9.1.app" (macOS)
    # Note: IDA itself may write the inner "Contents/MacOS" path here;
    # callers normalize via _normalize_install_dir().
    installation_directory: Path | None = Field(alias="ida-install-dir", default=None)

    @field_validator("installation_directory", mode="before")
    @classmethod
    def _blank_is_unset(cls, value: Any) -> Any:
        """Treat an empty or whitespace-only value as unset.

        IDA writes `"ida-install-dir": ""` when it creates the file.
        Path("") is Path("."), and we don't want that to select the working directory.
        """
        if isinstance(value, str) and not value.strip():
            return None
        return value


# The single-repository setting written by hcli <= 0.22, kept only so the
# migration can recognise and replace it.
LEGACY_PLUGIN_REPOSITORY_URL = (
    "https://raw.githubusercontent.com/HexRaysSA/plugin-repository/refs/heads/v1/plugin-repository.json"
)

# The two repositories hcli ships. Reserved: always present, always these URLs,
# so a config file cannot repoint "hexrays" at a host of its own choosing and
# harvest the credentials that name attracts.
COMMUNITY_REPO_NAME = "community"
HEXRAYS_REPO_NAME = "hexrays"
RESERVED_PLUGIN_REPOSITORIES = {
    COMMUNITY_REPO_NAME: "https://community.plugins.hex-rays.com/plugin-repository.json",
    HEXRAYS_REPO_NAME: "https://hexrays.plugins.hex-rays.com/plugin-repository.json",
}

# Repository names appear as a "repo/" prefix on plugin references, so they must
# not collide with the plugin-name grammar or need quoting. The character class
# is shared with the reference parser, which peels that prefix.
PLUGIN_REPOSITORY_NAME_CHARS = "a-z0-9-"
PLUGIN_REPOSITORY_NAME_RE = re.compile(rf"^[{PLUGIN_REPOSITORY_NAME_CHARS}]+$")


def get_plugin_repository_sort_key(name: str) -> tuple[bool, str]:
    """Order repositories alphabetically, with `community` last.

    Every listing that spans repositories follows this order, so a plugin
    group appears in the same place in `search`, `status`, and `repo list`.
    """
    return (name == COMMUNITY_REPO_NAME, name)


class PluginRepositoryConfig(BaseModel):
    model_config = ConfigDict(serialize_by_alias=True, extra="allow")  # type: ignore

    url: str = Field(default="")


class SettingsConfig(BaseModel):
    model_config = ConfigDict(serialize_by_alias=True, extra="allow")  # type: ignore

    # The pre-0.23 single-repository setting. Retained on the model so the
    # migration can read it; removed from the file once migrated.
    plugin_repository: PluginRepositoryConfig | None = Field(alias="plugin-repository", default=None)

    plugin_repositories: dict[str, PluginRepositoryConfig] = Field(alias="plugin-repositories", default_factory=dict)

    # Names the repository that resolves references carrying no "repo/" prefix.
    # A sibling key rather than a member of the map, so a repository may
    # legitimately be called "default".
    default_plugin_repository: str | None = Field(alias="default-plugin-repository", default=None)

    @model_serializer(mode="wrap")
    def _drop_retired_keys(self, handler):
        """Omit the retired single-repository key instead of writing it as null.

        plugin_repository is Optional only so the migration can read it. Once
        it holds nothing it should leave the file entirely, rather than linger
        as a dead `"plugin-repository": null` in IDA's own config. Keeping this
        on the model means set_ida_config stays a generic writer that knows
        nothing about individual settings.
        """
        doc = handler(self)
        if doc.get("plugin-repository") is None:
            doc.pop("plugin-repository", None)
        return doc


class PluginConfig(BaseModel):
    model_config = ConfigDict(extra="allow")  # type: ignore

    # `ida-plugin.json` `.plugin.settings` describes the schema for these settings.
    settings: dict[str, str | bool] = Field(default_factory=dict)


# describes contents of IDAUSR/ida-config.json
class IDAConfigJson(BaseModel):
    """IDA configuration $IDAUSR/ida-config.json"""

    model_config = ConfigDict(serialize_by_alias=True, extra="allow")  # type: ignore

    version: Literal[1] | None = Field(alias="Version", default=1)
    paths: PathsConfig = Field(alias="Paths", default_factory=PathsConfig)
    settings: SettingsConfig = Field(alias="Settings", default_factory=SettingsConfig)
    # from plugin name to config.
    # NOTE: keyed by bare plugin name for now. Two plugins with the same bare
    # name but different repository URLs will share the same settings entry;
    # revisiting this is out of scope for the initial collision fix.
    plugins: dict[str, PluginConfig] = Field(alias="Plugins", default_factory=dict)


def get_ida_config_path() -> Path:
    idausr = get_ida_user_dir()

    return Path(idausr) / "ida-config.json"


def get_ida_config() -> IDAConfigJson:
    ida_config_path = get_ida_config_path()
    if not ida_config_path.exists():
        logger.debug("using default ida-config.json contents")
        return IDAConfigJson()

    return IDAConfigJson.model_validate_json(ida_config_path.read_text(encoding="utf-8"))


def set_ida_config(config: IDAConfigJson):
    ida_config_path = get_ida_config_path()
    if not ida_config_path.exists():
        logger.debug("creating $IDAUSR directory")
        ida_config_path.parent.mkdir(parents=True, exist_ok=True)

    _ = ida_config_path.write_text(config.model_dump_json(), encoding="utf-8")


@dataclass(frozen=True)
class PluginRepository:
    """A named plugin repository: where to look, and what to call it."""

    name: str
    url: str
    reserved: bool


def _migrate_plugin_repositories(config: IDAConfigJson) -> bool:
    """Bring a pre-0.23 single-repository config up to the named-repository map.

    Returns True when the config was changed and should be written back.

    One-shot by construction: the legacy ``plugin-repository`` key is removed by
    the rewrite, so this cannot re-trigger and needs no marker. A user who had
    customised that URL keeps it -- as a repository named "custom" that becomes
    the default -- because it is far more likely to be a repository of their own
    than a mirror of ours, and pointing the default at it is what preserves
    their unprefixed installs.
    """
    settings = config.settings
    if settings.plugin_repositories:
        return False

    legacy = settings.plugin_repository
    if legacy is None:
        # Nothing to migrate: a fresh install with no config file, or a config
        # that never carried the setting. The reserved repositories are
        # synthesized on read, so there is no reason to create or rewrite the
        # file -- a read-only command must not announce a change it had no
        # cause to make.
        return False

    legacy_url = legacy.url
    customised = bool(legacy_url) and legacy_url != LEGACY_PLUGIN_REPOSITORY_URL

    repos = {name: PluginRepositoryConfig(url=url) for name, url in RESERVED_PLUGIN_REPOSITORIES.items()}
    default = COMMUNITY_REPO_NAME

    if customised:
        name = "custom"
        suffix = 2
        while name in repos:
            name = f"custom-{suffix}"
            suffix += 1
        repos[name] = PluginRepositoryConfig(url=legacy_url)
        default = name

    settings.plugin_repositories = repos
    settings.default_plugin_repository = default
    settings.plugin_repository = None
    return True


def get_plugin_repositories(config: IDAConfigJson | None = None) -> dict[str, PluginRepository]:
    """The configured plugin repositories, keyed by name, in display order.

    Migrates a pre-0.23 config on first read. Reserved repositories are present
    by default (the migration creates them) but can be removed via ``repo remove``.
    Their URLs cannot be repointed: if an entry exists under a reserved name with
    a different URL, the shipped URL wins.
    """
    if config is None:
        config = get_ida_config()

    if _migrate_plugin_repositories(config):
        logger.info("migrating ida-config.json to named plugin repositories")
        try:
            set_ida_config(config)
        except OSError as e:
            # A read-only $IDAUSR must not break every plugin command; the new
            # layout still applies in memory for this process. Deliberately
            # quiet: the migration is retried on the next command, and
            # announcing a change that did not happen -- every time -- is worse
            # than saying nothing.
            logger.warning("could not persist plugin repository migration to %s: %s", get_ida_config_path(), e)
        else:
            stderr_console.print(
                f"[yellow]Note:[/yellow] {get_ida_config_path()} was updated to the new named plugin repository layout."
            )

    repos: dict[str, PluginRepository] = {}
    for name, entry in config.settings.plugin_repositories.items():
        if name in RESERVED_PLUGIN_REPOSITORIES:
            continue
        if not PLUGIN_REPOSITORY_NAME_RE.match(name):
            # escape(): the pattern contains a character class, which Rich
            # would otherwise consume as markup and print as "^+$".
            stderr_console.print(
                f"[yellow]Warning:[/yellow] ignoring plugin repository {name!r}: "
                f"names must match {escape(PLUGIN_REPOSITORY_NAME_RE.pattern)}"
            )
            continue
        if not entry.url:
            stderr_console.print(f"[yellow]Warning:[/yellow] ignoring plugin repository {name!r}: no url")
            continue
        repos[name] = PluginRepository(name=name, url=entry.url, reserved=False)

    explicitly_configured = (
        bool(config.settings.plugin_repositories) or config.settings.default_plugin_repository is not None
    )
    for name, url in RESERVED_PLUGIN_REPOSITORIES.items():
        configured = config.settings.plugin_repositories.get(name)
        if explicitly_configured and configured is None:
            continue
        if configured is not None and configured.url and configured.url != url:
            stderr_console.print(
                f"[yellow]Warning:[/yellow] ignoring the url configured for reserved plugin repository "
                f"{name!r}; it always resolves to {url}"
            )
        repos[name] = PluginRepository(name=name, url=url, reserved=True)

    return {name: repos[name] for name in sorted(repos, key=get_plugin_repository_sort_key)}


def get_default_plugin_repository_name(config: IDAConfigJson | None = None) -> str:
    """The repository resolving references that carry no ``repo/`` prefix."""
    if config is None:
        config = get_ida_config()
    return config.settings.default_plugin_repository or COMMUNITY_REPO_NAME


class MissingCurrentInstallationDirectory(ValueError):
    def __init__(self, msg):
        super().__init__(f"failed to determine current IDA installation directory: {msg}")


class FailedToDetectIDAVersion(RuntimeError):
    def __init__(self, msg: str | None = None):
        if msg:
            super().__init__(f"failed to determine current IDA version: {msg}")
        else:
            super().__init__("failed to determine current IDA version")


@dataclass(frozen=True)
class ResolvedInstallDir:
    """An IDA installation directory together with what selected it."""

    path: Path
    # human-readable description of what selected this directory,
    # like "$IDADIR" or the path to ida-config.json
    source: str


def find_hcli_default_ida_instance() -> tuple[str, Path] | None:
    """Return hcli's selected default IDA instance (name, path), if configured and valid."""
    from hcli.lib.config import config_store

    default_instance = config_store.get_string("ida.default", "")
    instances: dict[str, str] = config_store.get_object("ida.instances", {}) or {}
    if not default_instance or default_instance not in instances:
        return None

    install_dir = _normalize_install_dir(Path(instances[default_instance]))
    if not install_dir.exists():
        logger.warning("configured hcli default IDA installation does not exist: %s", install_dir)
        return None
    if not is_ida_dir(install_dir):
        logger.warning("configured hcli default IDA installation is invalid: %s", install_dir)
        return None
    return default_instance, install_dir


def resolve_current_ida_install_directory() -> ResolvedInstallDir:
    """Find the current IDA installation directory and what selected it.

    Precedence: $HCLI_CURRENT_IDA_INSTALL_DIR, then the running IDA process
    (when hcli runs inside IDA), then $IDADIR, then hcli's default instance
    (`hcli ida set-default`), then $IDAUSR/ida-config.json.

    Raises:
        MissingCurrentInstallationDirectory: when nothing configures a directory.
    """
    if ENV.HCLI_CURRENT_IDA_INSTALL_DIR is not None:
        return ResolvedInstallDir(
            _normalize_install_dir(Path(ENV.HCLI_CURRENT_IDA_INSTALL_DIR)), "$HCLI_CURRENT_IDA_INSTALL_DIR"
        )

    if is_running_in_ida():
        return ResolvedInstallDir(_normalize_install_dir(get_running_ida_install_dir()), RUNNING_IDA_SOURCE)

    if ENV.IDADIR is not None:
        return ResolvedInstallDir(_normalize_install_dir(Path(ENV.IDADIR)), "$IDADIR")

    hcli_default = find_hcli_default_ida_instance()
    if hcli_default is not None:
        name, install_dir = hcli_default
        logger.debug("current IDA installation from hcli default: %s", install_dir)
        return ResolvedInstallDir(install_dir, f"hcli default instance '{name}'")

    config = get_ida_config()
    if config.paths.installation_directory is None:
        raise MissingCurrentInstallationDirectory("directory doesn't exist")

    # A relative path would resolve against the working directory, so whatever
    # directory hcli runs in could supply the IDA binaries it executes.
    if not config.paths.installation_directory.is_absolute():
        raise MissingCurrentInstallationDirectory("ida-config.json invalid: ida-install-dir is not an absolute path")

    install_dir = _normalize_install_dir(config.paths.installation_directory)

    if not install_dir.exists():
        raise MissingCurrentInstallationDirectory("ida-config.json invalid: ida-install-dir doesn't exist")

    logger.debug("current IDA installation from ida-config.json: %s", install_dir)
    return ResolvedInstallDir(install_dir, str(get_ida_config_path()))


def find_current_ida_install_directory() -> Path:
    """Raises:
    MissingCurrentInstallationDirectory: when nothing configures a directory.
    """
    return resolve_current_ida_install_directory().path


def explain_missing_current_installation_directory(console: rich.console.Console):
    console.print("[red]Error[/red]: failed to find the current IDA Pro installation directory.")
    console.print("")
    console.print("You can configure this in two ways:")
    console.print("")
    console.print("1. set the default value in $IDAUSR/ida-config.json, which you can do via:")
    console.print("")
    console.print(f"     [grey69]{get_hcli_display_command()} ida set-default /path/to/IDA/installation/[/grey69]")
    console.print("")
    console.print("2. provide the HCLI_CURRENT_IDA_INSTALL_DIR environment variable, like:")
    console.print("")
    console.print("     [grey69]export HCLI_CURRENT_IDA_INSTALL_DIR=/path/to/IDA/installation/[/grey69] # Linux, or")
    console.print(
        '     [grey69]export HCLI_CURRENT_IDA_INSTALL_DIR="/Applications/IDA Professional 9.2.app/"[/grey69] # macOS, or'
    )
    console.print(
        '     [grey69]set HCLI_CURRENT_IDA_INSTALL_DIR="C:\\Program Files\\IDA Professional 9.2"[/grey69]  # Windows'
    )
    console.print("")


def explain_failed_to_detect_ida_version(console: rich.console.Console):
    console.print("[red]Error[/red]: failed to determine current IDA version.")
    console.print("")
    console.print("hcli needs to run IDA to detect its version, but this failed.")
    console.print("")
    console.print("You can work around this by explicitly setting the version:")
    console.print("")
    console.print("1. set the HCLI_CURRENT_IDA_VERSION environment variable:")
    console.print("")
    console.print("     [grey69]export HCLI_CURRENT_IDA_VERSION=9.2[/grey69]")
    console.print("")
    console.print("2. also ensure IDA installation directory is configured:")
    console.print("")
    console.print(f"     [grey69]{get_hcli_display_command()} ida set-default /path/to/IDA/installation/[/grey69]")
    console.print("")
    console.print("   or via environment variable:")
    console.print("")
    console.print("     [grey69]export HCLI_CURRENT_IDA_INSTALL_DIR=/path/to/IDA/installation/[/grey69]")
    console.print("")


def find_current_ida_executable(suffix: str = "") -> Path:
    install_directory = find_current_ida_install_directory()
    return get_ida_binary_path(install_directory, suffix)


def find_current_idat_executable() -> Path:
    return find_current_ida_executable("t")


def _prepare_headless_ida_user_dir(source_dir: Path, target_dir: Path) -> None:
    """Copy the minimal IDAUSR state needed for headless idat invocations.

    For Python detection we need the Python selection state and startup context from
    ``ida.reg``, optional ``cfg/idapython.cfg``, optional ``idapythonrc.py``, plus the
    license files required for IDA to start. We intentionally omit ``plugins/`` and
    other user content so third-party plugins cannot interfere with ``idat``.
    """
    target_dir.mkdir(parents=True, exist_ok=True)

    idapython_cfg = source_dir / "cfg" / "idapython.cfg"
    if idapython_cfg.is_file():
        (target_dir / "cfg").mkdir(parents=True, exist_ok=True)
        shutil.copy2(idapython_cfg, target_dir / "cfg" / "idapython.cfg")

    ida_reg = source_dir / "ida.reg"
    if ida_reg.is_file():
        shutil.copy2(ida_reg, target_dir / "ida.reg")

    idapythonrc = source_dir / "idapythonrc.py"
    if idapythonrc.is_file():
        shutil.copy2(idapythonrc, target_dir / "idapythonrc.py")

    for license_file in source_dir.glob("*.hexlic"):
        if license_file.is_file():
            shutil.copy2(license_file, target_dir / license_file.name)


def _log_idat_env(env: dict[str, str] | None) -> None:
    """Log the curated set of env vars that affect idat's Python environment.

    When idat's value differs from hcli's own, both are logged, so a variable
    removed for idat still shows up as present in hcli's process.
    """
    keys = (
        "IDAUSR",
        "IDADIR",
        "IDA_IS_INTERACTIVE",
        "IDAPYTHON_VENV_EXECUTABLE",
        "VIRTUAL_ENV",
        "CONDA_PREFIX",
        "PYENV_VERSION",
        "PYTHONHOME",
        "PYTHONPATH",
        "PYTHONEXECUTABLE",
        "PYTHONNOUSERSITE",
        "PYTHONUSERBASE",
        "PYTHONSTARTUP",
        "PYTHONUTF8",
        "PYTHONIOENCODING",
        "PATH",
    )

    effective = env if env is not None else os.environ

    for key in keys:
        value = effective.get(key)
        parent = os.environ.get(key)
        line = f"idat env: {key}={value if value is not None else '<not set>'}"
        if parent != value:
            line += f" (hcli: {parent if parent is not None else '<not set>'})"
        logger.debug(line)


def _run_ida_batch_script(idat_path: Path, src: str, env: dict[str, str] | None = None) -> dict:
    with tempfile.TemporaryDirectory() as temp_dir:
        temp_path = Path(temp_dir)

        script_path = temp_path / "idat-script.py"
        log_path = temp_path / "ida.log"

        script_path.write_text(src, encoding="utf-8")

        # invoke like:
        #
        #     idat -a -A -c -t -L"/absolute/path/to/ida.log" -S"/absolute/path/to/idat-script.py"
        #
        # -a disable auto analysis
        # -A autuonomous, no dialogs
        # -c delete old database
        # -t create an empty database
        # -L"/absolute/path/to/ida.log"
        # -S"/absolute/path/to/script.py"
        cmd = [
            str(idat_path),
            "-a",  # disable auto analysis
            "-A",  # autonomous, no dialogs
            "-c",  # delete old database
            "-t",  # create an empty database
            f"-L{log_path.absolute()!s}",
            f"-S{script_path.absolute()!s}",
        ]

        # Log before invoking so the environment is captured even if idat hangs.
        logger.debug(f"idat command: {' '.join(cmd)}")
        _log_idat_env(env)

        result = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=False,
            env=env,
        )
        logger.debug(f"idat exit code: {result.returncode}")
        if result.stdout:
            logger.debug(f"idat stdout: {result.stdout}")
        if result.stderr:
            logger.debug(f"idat stderr: {result.stderr}")

        if not log_path.exists():
            raise RuntimeError(f"failed to invoke idat: log file was not created: {log_path}")

        log_text = log_path.read_text(encoding="utf-8", errors="replace")
        for line in log_text.splitlines():
            if not line.startswith("__hcli__:"):
                continue

            return json.loads(line[len("__hcli__:") :])

        logger.debug(f"idat log: {log_text}")

        log_lines = log_text.splitlines()
        # IDAPython reports why it did not start in the first lines of the log.
        idapython_lines = [line for line in log_lines[:-20] if "IDAPython" in line]
        log_excerpt = "\n".join(idapython_lines + log_lines[-20:])
        if log_excerpt:
            raise RuntimeError(f"failed to invoke idat: could not find expected lines in log output:\n{log_excerpt}")

        raise RuntimeError("failed to invoke idat: could not find expected lines in log output")


def _clean_env_for_idat() -> dict[str, str]:
    # When HCLI runs under `uv run --with ida-hcli`, uv replaces `$VIRTUAL_ENV`
    #  with its own ephemeral virtual environment.
    # So, we try to resolve the *real* virtual environment, if possible.
    user_venv = resolve_user_virtual_env()

    env = os.environ.copy()
    for key in ("VIRTUAL_ENV", *PARENT_PYTHON_ENV_VARS):
        env.pop(key, None)

    # IDAPython 9.6 searches PATH for python3 when no Python is configured,
    # so idat must see the user's PATH, without the environment that runs HCLI.
    path = get_path_without_hcli_environment(env.pop("PATH", ""), Path(sys.prefix))
    if path:
        env["PATH"] = path

    if user_venv is not None:
        # we pass this along so idat can recognize the current virtualenv
        # if VIRTUAL_ENV is set, such as users that run HCLI and IDA with
        # a virtualenv activated.
        #
        # note that there can be false positives here:
        # if the user runs HCLI when a venv is activated,
        # but its not the venv that IDA would use,
        # then it may install plugin dependencies into it.
        #
        # we don't have a good way of differentiating IDA's venv from a random venv.
        env["VIRTUAL_ENV"] = str(user_venv)

    return env


def run_py_in_current_idapython(src: str) -> dict:
    idat_path = find_current_idat_executable()
    if not idat_path.exists():
        raise ValueError(f"can't find idat: {idat_path}")

    if get_os() == "linux" and "9.2" in str(idat_path.absolute()) and " " in str(idat_path.absolute()):
        logger.warning(
            "invoking idat on IDA 9.2/Linux with a space in the full path, you might encounter HCLI GitHub issue #99"
        )

    idausr = get_ida_user_dir()

    # First, try with the real IDAUSR so idapythonrc.py runs and activates any user venv.
    # IDA_IS_INTERACTIVE=1 is needed because most idapythonrc.py scripts guard venv
    # activation behind that flag.
    # If this fails (e.g. a broken plugin crashes idat on startup), fall back to a
    # minimal isolated IDAUSR that omits plugins and other user content.
    if idausr.exists() and idausr.is_dir():
        env = _clean_env_for_idat()
        env["IDAUSR"] = str(idausr)
        env["IDA_IS_INTERACTIVE"] = "1"
        try:
            return _run_ida_batch_script(idat_path, src, env=env)
        except RuntimeError:
            logger.debug("idat probe with real IDAUSR failed, retrying with isolated IDAUSR")

        with tempfile.TemporaryDirectory() as temp_dir:
            isolated_idausr = Path(temp_dir) / "idausr"
            _prepare_headless_ida_user_dir(idausr, isolated_idausr)

            env = _clean_env_for_idat()
            env["IDAUSR"] = str(isolated_idausr)
            return _run_ida_batch_script(idat_path, src, env=env)

    env = _clean_env_for_idat()
    env["IDAUSR"] = str(idausr)
    return _run_ida_batch_script(idat_path, src, env=env)


def detect_binary_arch(path: Path) -> str | None:
    """Detect the CPU architecture of a native binary by reading its header.

    Supports PE (Windows), ELF (Linux), and Mach-O (macOS) formats.
    Returns "x86_64" or "aarch64", or None if unrecognized.
    """
    with open(path, "rb") as f:
        header = f.read(64)

    if len(header) < 20:
        return None

    # ELF: magic = 0x7f 'E' 'L' 'F'
    if header[:4] == b"\x7fELF":
        e_machine = struct.unpack_from("<H", header, 18)[0]
        return {0x3E: "x86_64", 0xB7: "aarch64"}.get(e_machine)

    # PE: DOS MZ header
    if header[:2] == b"MZ" and len(header) >= 0x40:
        pe_offset = struct.unpack_from("<I", header, 0x3C)[0]
        with open(path, "rb") as f:
            f.seek(pe_offset)
            pe_header = f.read(6)
        if len(pe_header) >= 6 and pe_header[:4] == b"PE\0\0":
            machine = struct.unpack_from("<H", pe_header, 4)[0]
            return {0x8664: "x86_64", 0xAA64: "aarch64"}.get(machine)

    # Mach-O 64-bit
    magic = struct.unpack_from("<I", header, 0)[0]
    if magic == 0xFEEDFACF:  # little-endian
        cpu_type = struct.unpack_from("<I", header, 4)[0]
        return {0x01000007: "x86_64", 0x0100000C: "aarch64"}.get(cpu_type)
    elif magic == 0xCFFAEDFE:  # big-endian
        cpu_type = struct.unpack_from(">I", header, 4)[0]
        return {0x01000007: "x86_64", 0x0100000C: "aarch64"}.get(cpu_type)

    return None


def find_current_ida_platform() -> str:
    """find the platform associated with the current IDA installation

    Precedence: $HCLI_CURRENT_IDA_PLATFORM, then the running IDA process (when
    hcli runs inside IDA), then the architecture of the IDA binary.
    """
    if ENV.HCLI_CURRENT_IDA_PLATFORM is not None:
        return ENV.HCLI_CURRENT_IDA_PLATFORM

    if is_running_in_ida():
        return get_running_ida_platform()

    os_ = get_os()
    if os_ == "windows":
        ida_path = find_current_ida_executable()
        if not ida_path.exists():
            raise RuntimeError(f"failed to determine current IDA platform: can't find ida: {ida_path}")

        arch = detect_binary_arch(ida_path)
        if arch == "x86_64":
            return "windows-x86_64"
        elif arch == "aarch64":
            return "windows-aarch64"
        else:
            raise RuntimeError(f"failed to determine current IDA platform: unrecognized architecture in {ida_path}")
    elif os_ == "linux":
        ida_path = find_current_ida_executable()
        if not ida_path.exists():
            raise RuntimeError(f"failed to determine current IDA platform: can't find ida: {ida_path}")

        arch = detect_binary_arch(ida_path)
        if arch == "x86_64":
            return "linux-x86_64"
        elif arch == "aarch64":
            return "linux-aarch64"
        else:
            raise RuntimeError(f"failed to determine current IDA platform: unrecognized architecture in {ida_path}")
    elif os_ == "mac":
        ida_path = find_current_ida_executable()
        if not ida_path.exists():
            raise RuntimeError(f"failed to determine current IDA platform: can't find ida: {ida_path}")

        arch = detect_binary_arch(ida_path)
        if arch == "x86_64":
            return "macos-x86_64"
        elif arch == "aarch64":
            return "macos-aarch64"
        else:
            raise RuntimeError(f"failed to determine current IDA platform: unrecognized architecture in {ida_path}")
    else:
        raise ValueError(f"Unsupported OS: {os_}")


def parse_version_from_ida_pro_py(ida_dir: Path) -> str | None:
    """Parse the IDA version from the python/ida_pro.py SDK version docstring.

    The SWIG-generated ida_pro.py always contains a docstring like:
        IDA SDK v9.2.
    This is present in all IDA editions that include IDAPython
    (Pro, Essential, Home, Classroom).
    """
    ida_pro_path = get_ida_path(ida_dir) / "python" / "ida_pro.py"
    if not ida_pro_path.exists():
        return None

    try:
        content = ida_pro_path.read_text(encoding="utf-8")
    except OSError:
        return None

    m = re.search(r"IDA SDK v(\d+\.\d+)", content)
    if m:
        return m.group(1)
    return None


def parse_version_from_dir_name(ida_dir: Path) -> str | None:
    """Parse the IDA version from the installation directory name.

    Handles standard names like:
        "IDA Professional 9.2"
        "IDA-Professional-9.2"
        "IDA Professional 9.2.app"
    """
    name = ida_dir.name
    name = name.removesuffix(".app")
    m = re.search(r"(\d+\.\d+)", name)
    if m:
        return m.group(1)
    return None


def _windows_path_key(path: Path) -> str:
    """Normalize a path for Windows registry comparisons."""
    return ntpath.normcase(ntpath.normpath(str(path)))


def _find_windows_registry_installation(ida_dir: Path) -> _WindowsRegistryInstallation | None:
    """Find the Windows registry metadata for an IDA installation path."""
    target = _windows_path_key(ida_dir)
    for installation in _find_windows_registry_installations():
        if _windows_path_key(installation.path) == target:
            return installation
    return None


def parse_version_from_windows_registry(ida_dir: Path) -> str | None:
    """Parse the IDA version for an installation from the Windows uninstall registry."""
    installation = _find_windows_registry_installation(ida_dir)
    if installation is None:
        return None

    version = parse_version_from_dir_name(Path(installation.display_name))
    if version:
        return version

    if installation.display_version:
        m = re.search(r"(\d+\.\d+)", installation.display_version)
        if m:
            return m.group(1)
    return None


def parse_instance_version(name: str, ida_dir: Path) -> Version | None:
    """Parse an IDA instance version for ordering.

    Prefer Windows registry metadata when available, then the SDK version
    embedded in python/ida_pro.py, then the main IDA executable. Fall back to
    the installation path and configured instance name, so non-standard paths
    still work when the user names the instance with a version.
    """
    version_sources: tuple[Callable[[], str | None], ...] = (
        lambda: parse_version_from_windows_registry(ida_dir),
        lambda: parse_version_from_ida_pro_py(ida_dir),
        lambda: parse_version_from_ida_binary(get_ida_binary_path(ida_dir)),
        lambda: parse_version_from_dir_name(ida_dir),
        lambda: parse_version_from_dir_name(Path(name)),
    )

    for get_raw_version in version_sources:
        raw_version = get_raw_version()
        if raw_version is None:
            continue
        try:
            return Version(raw_version)
        except InvalidVersion:
            logger.debug("ignoring invalid IDA version %r for instance %s at %s", raw_version, name, ida_dir)
    return None


def select_default_ida_instance(instances: Iterable[tuple[str, Path]]) -> str | None:
    """Select the default IDA instance by highest parsed version.

    Instances without a parsed version sort below instances with a version. Name
    ordering is retained as a deterministic fallback and tie-breaker.
    """
    candidates = list(instances)
    if not candidates:
        return None

    def sort_key(instance: tuple[str, Path]) -> tuple[bool, Version, str]:
        name, ida_dir = instance
        version = parse_instance_version(name, ida_dir)
        return (version is not None, version or Version("0"), name)

    return max(candidates, key=sort_key)[0]


@dataclass(frozen=True)
class ResolvedIdaVersion:
    """An IDA version (like '9.1') together with where it was read from."""

    version: str
    source: str


def resolve_current_ida_version() -> ResolvedIdaVersion:
    """Find the version of the current IDA installation and where it was read from.

    Precedence: $HCLI_CURRENT_IDA_VERSION, then the running IDA kernel (when
    hcli runs inside IDA), then the Windows uninstall registry, then the
    python/ida_pro.py SDK docstring, then version metadata in the IDA binary,
    then the installation directory name.

    Raises:
        FailedToDetectIDAVersion: when no source yields a version.
        MissingCurrentInstallationDirectory: when no installation is configured.
    """
    if ENV.HCLI_CURRENT_IDA_VERSION is not None:
        return ResolvedIdaVersion(ENV.HCLI_CURRENT_IDA_VERSION, "$HCLI_CURRENT_IDA_VERSION")

    if is_running_in_ida():
        try:
            return ResolvedIdaVersion(get_running_ida_version(), RUNNING_IDA_SOURCE)
        except ValueError as e:
            raise FailedToDetectIDAVersion(str(e)) from e

    ida_dir = find_current_ida_install_directory()

    version = parse_version_from_windows_registry(ida_dir)
    if version:
        return ResolvedIdaVersion(version, "Windows registry")

    version = parse_version_from_ida_pro_py(ida_dir)
    if version:
        return ResolvedIdaVersion(version, "python/ida_pro.py SDK docstring")

    version = parse_version_from_ida_binary(get_ida_binary_path(ida_dir))
    if version:
        return ResolvedIdaVersion(version, "IDA binary version metadata")

    version = parse_version_from_dir_name(ida_dir)
    if version:
        return ResolvedIdaVersion(version, "installation directory name")

    raise FailedToDetectIDAVersion(
        "could not determine IDA version from python/ida_pro.py, the IDA executable, or the installation directory name"
    )


def find_current_ida_version() -> str:
    """find the version of the current IDA installation, like '9.1'

    Raises:
        FailedToDetectIDAVersion: when no source yields a version.
        MissingCurrentInstallationDirectory: when no installation is configured.
    """
    return resolve_current_ida_version().version


def generate_instance_name(path: Path) -> str:
    """Generate a reasonable instance name from installation metadata or path."""
    # Prefer the Windows registry display name because InstallLocation may be a
    # custom directory such as C:\IDA91 while DisplayName is "IDA Professional 9.1".
    registry_installation = _find_windows_registry_installation(path)
    name = registry_installation.display_name if registry_installation else path.name

    # Remove .app extension for macOS
    name = name.removesuffix(".app")

    # Convert to lowercase and replace spaces with dashes
    name = name.lower().replace(" ", "-")

    # Shorten common patterns
    name = name.replace("ida-professional", "ida-pro")
    name = name.replace("ida-home", "ida-home")
    return name.replace("ida-free", "ida-free")


def add_instance_to_config(name: str, path: Path) -> bool:
    """Add an IDA instance to the configuration.

    Returns:
        True if the instance was added, False if it already exists.
    """
    from hcli.lib.config import config_store

    # Get existing instances
    instances: dict[str, str] = config_store.get_object("ida.instances", {}) or {}

    if name in instances:
        return False  # Already exists

    # Store the resolved path as string for consistent normalization
    instances[name] = str(path.resolve())

    # Save back to config
    config_store.set_object("ida.instances", instances)

    return True
