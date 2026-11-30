from __future__ import annotations

import contextlib
import functools
import json
import logging
import os
import re
import shlex
import shutil
import subprocess
import tempfile
from collections.abc import Generator, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import NoReturn

from pydantic import BaseModel
from rich.markup import escape

from hcli.env import ENV
from hcli.lib.console import stderr_console as stderr_console
from hcli.lib.ida import run_py_in_current_idapython
from hcli.lib.ida.running import RUNNING_IDA_SOURCE, is_running_in_ida
from hcli.lib.util.io import get_hcli_display_command
from hcli.lib.venv import (
    PythonVersion,
    get_environment_for_python,
    get_python_exe_candidates,
    get_venv_root_from_python,
    get_virtual_env_version,
    probe_python_version,
    probe_python_version_info,
)

logger = logging.getLogger(__name__)


# Defines `get_python_info()`, which reports enough sys/env info about the
# running interpreter to detect the Python executable on the HCLI side.
# It is source text because it runs in two places: inside idat, as part of
# GET_PYTHON_INFO_PY, and in hcli's own process when hcli runs inside IDA.
# Keep it compatible with every Python version IDA may embed.
PYTHON_INFO_FUNCTION_PY = """
def get_python_info():
    import os
    import sys
    import sysconfig

    # PEP 668: distributors mark a Python installation as externally managed by
    # dropping this file next to the stdlib. pip refuses to install into such an
    # interpreter unless it's a venv, so check for it here rather than shelling
    # out to pip just to learn the same thing.
    try:
        stdlib = sysconfig.get_path("stdlib")
        externally_managed = bool(stdlib) and os.path.exists(os.path.join(stdlib, "EXTERNALLY-MANAGED"))
    except Exception:
        externally_managed = False

    return {
        "frozen": getattr(sys, "frozen", False),
        "prefix": sys.prefix,
        "base_prefix": sys.base_prefix,
        "executable": sys.executable,
        "virtual_env": os.environ.get("VIRTUAL_ENV"),
        "idapython_venv_executable": os.environ.get("IDAPYTHON_VENV_EXECUTABLE"),
        "version_major": sys.version_info.major,
        "version_minor": sys.version_info.minor,
        "externally_managed": externally_managed,
    }
"""


# Script run inside IDA's embedded Python via idat.
GET_PYTHON_INFO_PY = (
    PYTHON_INFO_FUNCTION_PY
    + """
import io
import json
import sys

# ensure UTF-8 output for unicode install paths
if hasattr(sys.stdout, "buffer"):
    sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding="utf-8")

print("__hcli__:" + json.dumps(get_python_info()))
sys.exit()
"""
)


class PythonNotFoundError(RuntimeError):
    """Could not detect IDA's Python executable."""


class IdatProbe(BaseModel):
    """What IDA's embedded Python reports about itself, via PYTHON_INFO_FUNCTION_PY.

    Collected by launching idat, or read from hcli's own process when hcli runs inside IDA.
    """

    frozen: bool = False
    prefix: str
    base_prefix: str
    executable: str | None = None
    virtual_env: str | None = None
    idapython_venv_executable: str | None = None
    version_major: int
    version_minor: int
    externally_managed: bool = False


def _normalize_path(path: str | None) -> str | None:
    if not path:
        return None
    return os.path.normcase(os.path.abspath(path))


def _is_windows_store_shim(path: str | None) -> bool:
    if path is None:
        return False
    lowered = path.lower()
    return "microsoft\\windowsapps" in lowered or "microsoft/windowsapps" in lowered


def _derive_python_exe(info: IdatProbe) -> Path:
    """Derive the Python executable path from IDA's embedded Python sys/env info.

    Prefers sys.prefix/sys.base_prefix, but falls back to a validated sys.executable
    when IDA launches a venv interpreter whose sys.prefix remains the base install.
    """
    if info.frozen:
        raise PythonNotFoundError("IDA is running as a frozen application, cannot detect Python executable")

    version = f"{info.version_major}.{info.version_minor}"
    sys_executable = info.executable
    sys_executable_venv = get_venv_root_from_python(sys_executable)
    requested_venv_executable = info.idapython_venv_executable
    requested_venv_root = get_venv_root_from_python(requested_venv_executable)
    virtual_env = info.virtual_env
    normalized_virtual_env = _normalize_path(virtual_env)

    # deduplicate while preserving order: prefix first, then base_prefix
    prefixes = list(dict.fromkeys([info.prefix, info.base_prefix]))
    prefix_candidates = [
        os.path.abspath(str(candidate))
        for prefix in prefixes
        if prefix
        for candidate in get_python_exe_candidates(Path(prefix), version)
    ]

    for candidate in prefix_candidates:
        logger.debug("candidate: %s (exists: %s)", candidate, os.path.exists(candidate))

    # The preferred path: sys.prefix/sys.base_prefix identify the interpreter layout.
    for candidate in prefix_candidates:
        if os.path.exists(candidate):
            candidate_venv = get_venv_root_from_python(candidate)
            if requested_venv_root and candidate_venv == requested_venv_root:
                return Path(candidate)
            if normalized_virtual_env and _normalize_path(str(candidate_venv)) == normalized_virtual_env:
                return Path(candidate)

    if info.prefix != info.base_prefix:
        for candidate in prefix_candidates:
            if os.path.exists(candidate):
                return Path(candidate)

    # macOS can report the base framework prefix even when IDA requested a venv.
    # In that case, accept sys.executable only when it can be validated as a real venv
    # interpreter, preferably the one IDA was explicitly told to use.
    if sys_executable and os.path.exists(sys_executable) and not _is_windows_store_shim(sys_executable):
        if requested_venv_root and sys_executable_venv == requested_venv_root:
            logger.debug("using sys.executable validated by IDAPYTHON_VENV_EXECUTABLE: %s", sys_executable)
            return Path(sys_executable)

        if normalized_virtual_env and _normalize_path(str(sys_executable_venv)) == normalized_virtual_env:
            logger.debug("using sys.executable validated by VIRTUAL_ENV: %s", sys_executable)
            return Path(sys_executable)

        if requested_venv_executable and _normalize_path(sys_executable) == _normalize_path(requested_venv_executable):
            logger.debug("using sys.executable matching IDAPYTHON_VENV_EXECUTABLE: %s", sys_executable)
            return Path(sys_executable)

    # On IDA 9.4+ macOS, sys.executable may be the idat binary itself rather than a
    # Python interpreter, so the sys.executable checks above cannot validate the venv.
    # When IDAPYTHON_VENV_EXECUTABLE points to an existing, valid venv python, trust it
    # directly before falling back to the base-framework interpreter.
    if (
        requested_venv_root
        and requested_venv_executable
        and os.path.exists(requested_venv_executable)
        and get_venv_root_from_python(requested_venv_executable) == requested_venv_root
    ):
        logger.debug("using IDAPYTHON_VENV_EXECUTABLE directly: %s", requested_venv_executable)
        return Path(requested_venv_executable)

    for candidate in prefix_candidates:
        if os.path.exists(candidate):
            return Path(candidate)

    raise PythonNotFoundError(
        "Could not detect IDA's Python executable.\n"
        f"Run '{get_hcli_display_command()} ida python create-environment' to create a virtual environment for IDA and "
        "set IDAPYTHON_VENV_EXECUTABLE. Or run idapyswitch to select a Python installation. Then try again.\n"
        f"sys.prefix: {info.prefix}\n"
        f"sys.base_prefix: {info.base_prefix}\n"
        f"sys.executable: {info.executable}\n"
        f"VIRTUAL_ENV: {info.virtual_env}\n"
        f"IDAPYTHON_VENV_EXECUTABLE: {info.idapython_venv_executable}\n"
        f"Tried: {prefix_candidates}"
    )


def get_running_python_info() -> IdatProbe:
    """Report on hcli's own interpreter, using the same code that runs inside idat.

    Inside IDA, hcli's interpreter is IDA's embedded Python.
    """
    namespace: dict = {}
    exec(PYTHON_INFO_FUNCTION_PY, namespace)
    return IdatProbe.model_validate(namespace["get_python_info"]())


@functools.cache
def probe_current_python_info() -> IdatProbe:
    """Run PYTHON_INFO_FUNCTION_PY inside IDA's embedded Python, once per process.

    Inside IDA, this reads hcli's own process.  Otherwise the probe launches
    IDA in batch mode via idat, which takes seconds, and its inputs (the IDA
    installation and process environment) don't change within a single HCLI
    invocation, so the result is cached.  Failures are not cached: an
    exception propagates and the next call retries.

    Raises:
        RuntimeError: if idat can't be run or emits no result.
        ValueError: if there's no current IDA installation, or it has no idat.
    """
    if is_running_in_ida():
        return get_running_python_info()
    return IdatProbe.model_validate(run_py_in_current_idapython(GET_PYTHON_INFO_PY))


@dataclass(frozen=True)
class ResolvedPython:
    """IDA's Python executable together with how it was found.

    `probe` is what IDA's embedded Python reported about itself; it's None when
    the executable came from an environment variable, because no probe is
    needed then.  Callers that want both (such as the version mismatch check)
    should use this instead of probing IDA a second time.
    """

    exe: Path
    # human-readable description of what selected this executable,
    # like "$HCLI_CURRENT_IDA_PYTHON_EXE" or "derived from idat probe"
    source: str
    probe: IdatProbe | None = None


def is_externally_managed(resolved: ResolvedPython) -> bool:
    """Whether installing into `resolved.exe` would be blocked by PEP 668.

    The EXTERNALLY-MANAGED marker is a property of the base installation, but
    pip (and this check) only honors it for the base interpreter itself: a
    venv built on top of a managed installation is exempt, since pip skips
    the check whenever sys.prefix != sys.base_prefix.
    """
    if resolved.probe is None or not resolved.probe.externally_managed:
        return False
    return get_venv_root_from_python(str(resolved.exe)) is None


# How an idapythonrc.py puts IDAPython in a virtualenv: the activate_this
# recipe, or site.addsitedir() plus a sys.prefix assignment.
_VENV_RC_MARKERS = ("sys.prefix", "addsitedir", "activate_this", "VIRTUAL_ENV")


def _may_run_in_virtualenv() -> bool:
    """Could IDAPython end up in a virtualenv that IDA's configuration does not name?

    idapythonrc.py runs inside IDA and can move sys.prefix, and IDA resolves a
    venv from $PATH at startup. Neither is visible in the registry, so when
    either is possible the interpreter has to be probed through idat.

    The rc file is matched on the calls that move the interpreter. Only running
    it would settle the question, and that is the probe this avoids, so an rc
    file that reaches the environment some other way gets the warning below.
    """
    from hcli.lib.ida import get_ida_user_dir

    try:
        rc = get_ida_user_dir() / "idapythonrc.py"
        if rc.is_file():
            if any(marker in rc.read_text(errors="replace") for marker in _VENV_RC_MARKERS):
                return True
            stderr_console.print(
                f"[yellow]warning[/yellow]: {rc} does not look like it selects a virtualenv,"
                " so IDA's configured Python is used. Set $IDAPYTHON_VENV_EXECUTABLE if it does."
            )
    except (ValueError, OSError):
        return True

    # $VIRTUAL_ENV_PROMPT is exported by the activate script. `uv run` and
    # `poetry run` put a venv on $PATH without it: that venv describes how HCLI
    # was started, not an environment IDA will be launched from.
    if not os.environ.get("VIRTUAL_ENV_PROMPT"):
        return False

    found = shutil.which("python")
    return bool(found and (Path(found).parent.parent / "pyvenv.cfg").is_file())


def resolve_current_python(*, use_configuration: bool = False) -> ResolvedPython:
    """Find IDA's Python executable, along with the probe info used to find it.

    Precedence: $HCLI_CURRENT_IDA_PYTHON_EXE, then derivation from hcli's own
    interpreter (when hcli runs inside IDA), then $IDAPYTHON_VENV_EXECUTABLE
    (when it exists on disk), then derivation from probing IDA's embedded
    Python via idat.

    Args:
        use_configuration: read IDA's configured libpython before probing. It
            is faster but yields no probe, so diagnostics leave it off.

    Raises:
        PythonNotFoundError: when the probe fails or no interpreter can be
            derived from it.
    """
    if ENV.HCLI_CURRENT_IDA_PYTHON_EXE is not None:
        return ResolvedPython(Path(ENV.HCLI_CURRENT_IDA_PYTHON_EXE), "$HCLI_CURRENT_IDA_PYTHON_EXE")

    if is_running_in_ida():
        info = get_running_python_info()
        logger.debug("IDA Python info from the running process: %s", info)
        return ResolvedPython(_derive_python_exe(info), RUNNING_IDA_SOURCE, info)

    venv_exe = ENV.IDAPYTHON_VENV_EXECUTABLE
    if venv_exe and Path(venv_exe).is_file():
        logger.debug("using $IDAPYTHON_VENV_EXECUTABLE: %s", venv_exe)
        return ResolvedPython(Path(venv_exe), "$IDAPYTHON_VENV_EXECUTABLE")

    # Reading IDA's configured libpython costs nothing; the idat probe below
    # launches IDA, which is slow and unavailable on editions without idat.
    # The registry names the base installation only, so anything that can put
    # IDAPython in a virtualenv has to be probed instead.
    from . import idapro

    if use_configuration and not _may_run_in_virtualenv():
        try:
            return ResolvedPython(idapro.find_python_executable(), f"IDA configuration ({idapro.REG_VALUE})")
        except PythonNotFoundError as e:
            logger.debug("reading IDA's Python configuration failed, falling back to idat: %s", e)

    try:
        info = probe_current_python_info()
    except (RuntimeError, ValueError) as e:
        # ValueError covers a missing installation directory and a missing idat
        # (IDA Free has none), which diagnostics like `doctor` must report too.
        raise PythonNotFoundError(
            f"failed to run idat to detect IDA's Python interpreter: {str(e).partition(chr(10))[0]}. "
            "If you know the interpreter path, set HCLI_CURRENT_IDA_PYTHON_EXE=/path/to/python and try again."
        ) from e

    logger.debug("IDA Python info: %s", info)
    return ResolvedPython(_derive_python_exe(info), "derived from idat probe", info)


def find_current_python_executable() -> Path:
    """find the python executable associated with the current IDA installation

    Raises:
        PythonNotFoundError: when the interpreter can't be detected.
    """
    return resolve_current_python().exe


def has_pip(python_exe: Path, timeout=10.0) -> bool:
    """Check if pip is available in the given Python executable."""
    try:
        process = subprocess.run(
            [str(python_exe), "-c", "import pip"],
            capture_output=True,
            timeout=timeout,
            check=False,
            env=get_environment_for_python(python_exe),
        )
        return process.returncode == 0
    except (subprocess.TimeoutExpired, FileNotFoundError, OSError):
        return False


# Creates a file in the interpreter's site-packages, which is where pip installs.
# Trying is the only reliable check: os.access() ignores Windows ACLs.
SITE_PACKAGES_WRITABLE_PY = """
import sysconfig, tempfile
path = sysconfig.get_paths()["purelib"]
try:
    with tempfile.TemporaryFile(dir=path):
        pass
except FileNotFoundError:
    print("missing")
except OSError:
    print("no")
else:
    print("yes")
"""


def is_site_packages_writable(python_exe: Path, timeout=10.0) -> bool | None:
    """Whether the current user can write to the site-packages directory of `python_exe`.

    Returns None when it can't be determined, for example when the directory does not exist.
    """
    try:
        process = subprocess.run(
            [str(python_exe), "-c", SITE_PACKAGES_WRITABLE_PY],
            capture_output=True,
            timeout=timeout,
            check=False,
            env=get_environment_for_python(python_exe),
        )
    except (subprocess.TimeoutExpired, FileNotFoundError, OSError):
        return None
    answer = process.stdout.decode("utf-8", errors="replace").strip()
    if process.returncode != 0 or answer not in ("yes", "no"):
        return None
    return answer == "yes"


class CantInstallPackagesError(ValueError): ...


@dataclass(frozen=True)
class PipOptions:
    index_url: str | None = None
    extra_index_urls: tuple[str, ...] = ()
    find_links: tuple[Path | str, ...] = ()
    offline: bool = False
    isolated: bool = False
    no_cache_dir: bool = False
    disable_pip_version_check: bool = False
    no_build_isolation: bool = False

    @property
    def has_custom_sources(self) -> bool:
        return self.index_url is not None or len(self.extra_index_urls) > 0 or len(self.find_links) > 0

    def build_args(self) -> list[str]:
        args: list[str] = []
        if self.isolated:
            args.append("--isolated")
        if self.disable_pip_version_check:
            args.append("--disable-pip-version-check")
        if self.no_cache_dir:
            args.append("--no-cache-dir")
        if self.offline:
            args.append("--no-index")
        if self.index_url:
            args.extend(["--index-url", self.index_url])
        for url in self.extra_index_urls:
            args.extend(["--extra-index-url", url])
        for link in self.find_links:
            args.extend(["--find-links", str(link)])
        if self.no_build_isolation:
            args.append("--no-build-isolation")
        return args


PIP_OPTIONS_DEFAULT = PipOptions()


def merge_bundle_pip_options(user_options: PipOptions, bundle_options: PipOptions) -> PipOptions:
    return PipOptions(
        index_url=user_options.index_url,
        extra_index_urls=user_options.extra_index_urls,
        find_links=bundle_options.find_links + user_options.find_links,
        offline=bundle_options.offline or user_options.offline,
        isolated=bundle_options.isolated or user_options.isolated,
        no_cache_dir=bundle_options.no_cache_dir or user_options.no_cache_dir,
        disable_pip_version_check=bundle_options.disable_pip_version_check or user_options.disable_pip_version_check,
        no_build_isolation=user_options.no_build_isolation,
    )


def _format_pip_error(stdout: bytes, stderr: bytes) -> str:
    stdout_text = stdout.decode("utf-8", errors="replace").strip()
    stderr_text = stderr.decode("utf-8", errors="replace").strip()

    parts = []
    if stdout_text:
        parts.append(stdout_text)
    if stderr_text:
        parts.append(stderr_text)

    return "\n".join(parts) if parts else stdout_text


def get_pip_error_summary(output: str) -> str:
    """Summarize the output of a failed pip install in one line.

    pip reports a failed wheel build with the build log of the package, so the
    summary names only the package. Otherwise it is pip's last `ERROR:` line,
    except for the line that only links to pip's help on dependency conflicts.
    """
    unbuilt = re.findall(r"Failed building wheel for (\S+)", output)
    if unbuilt:
        return f"pip could not build {', '.join(dict.fromkeys(unbuilt))}"

    errors = [
        line.strip().removeprefix("ERROR:").strip()
        for line in output.splitlines()
        if line.strip().startswith("ERROR:") and "ResolutionImpossible" not in line
    ]
    if errors:
        return f"pip failed: {errors[-1].rstrip('.')}"
    return "pip failed"


def _raise_for_pip_failure(stdout: bytes, stderr: bytes, python_exe: Path) -> NoReturn:
    logger.debug("can't install packages")
    logger.debug(stdout.decode("utf-8", errors="replace"))
    logger.debug(stderr.decode("utf-8", errors="replace"))
    error_text = _format_pip_error(stdout, stderr)
    _raise_for_known_pip_errors(error_text, python_exe)
    raise CantInstallPackagesError(f"{get_pip_error_summary(error_text)}. Set HCLI_DEBUG=1 to see the output of pip.")


def externally_managed_environment_message(python_exe: Path) -> str:
    return (
        f"{python_exe} is an externally managed Python (PEP 668), so pip refuses to install into it. "
        f"Point IDA to a virtual environment instead of the system or Homebrew Python: "
        f"run '{get_hcli_display_command()} ida python create-environment' to create one and configure IDA to use it. "
        f"Run '{get_hcli_display_command()} ida python doctor' to inspect the current setup."
    )


def _raise_for_known_pip_errors(error_text: str, python_exe: Path) -> None:
    if "externally-managed-environment" in error_text:
        raise CantInstallPackagesError(externally_managed_environment_message(python_exe))
    if "no such option: --dry-run" in error_text:
        raise CantInstallPackagesError(
            f"pip does not support --dry-run (requires pip 22.2 or later). "
            f"Please upgrade pip: {python_exe} -m pip install --upgrade pip"
        )


@contextlib.contextmanager
def _get_constraint_args(constraints: Sequence[str]) -> Generator[list[str], None, None]:
    if not constraints:
        yield []
        return
    with tempfile.TemporaryDirectory(prefix="hcli-pip-") as directory:
        path = Path(directory) / "constraints.txt"
        path.write_text("\n".join(constraints) + "\n", encoding="utf-8")
        yield ["--constraint", str(path)]


def _printable_command(command: Sequence[str]) -> str:
    """Render a command so the user can copy-paste it into their shell."""
    # IDA install paths routinely contain spaces, so quote rather than plain-join.
    if os.name == "nt":
        return subprocess.list2cmdline(command)
    return shlex.join(command)


def run_pip(
    python_exe: Path,
    args: Sequence[str],
    check: bool = True,
    timeout: float | None = None,
) -> subprocess.CompletedProcess[bytes]:
    """Run `python -m pip <args>` against the given interpreter, capturing output.

    The single place where pip is invoked: any subcommand goes through here so
    failures are reported and logged the same way, with the command line.

    Args:
        check: raise on a non-zero exit. Pass False when the caller treats a
            non-zero exit as data rather than an error.

    Raises:
        CantInstallPackagesError: if check is set and pip exits non-zero.
    """
    command = [str(python_exe), "-m", "pip", *args]
    logger.debug("running pip: %s", _printable_command(command))

    process = subprocess.run(
        command,
        capture_output=True,
        check=False,
        timeout=timeout,
        env=get_environment_for_python(python_exe),
    )
    if check and process.returncode != 0:
        _raise_for_pip_failure(process.stdout, process.stderr, python_exe)
    return process


def verify_pip_can_install_packages(
    python_exe: Path,
    packages: list[str],
    pip_options: PipOptions = PIP_OPTIONS_DEFAULT,
    constraints: Sequence[str] = (),
):
    """Check if the given Python packages (e.g., "foo>=v1.0,<3") can be installed.

    Constraints limit the versions pip may select, but pip does not install them.

    --no-deps keeps the dry-run to the named requirements: resolving each full
    tree is slow and fails on transitive conflicts the plugin does not control.

    Raises:
        CantInstallPackagesError: if pip dry-run fails.
    """
    with _get_constraint_args(constraints) as constraint_args:
        run_pip(
            python_exe,
            ["install", "--dry-run", "--no-deps"] + pip_options.build_args() + constraint_args + packages,
        )


def pip_install_packages(
    python_exe: Path,
    packages: list[str],
    pip_options: PipOptions = PIP_OPTIONS_DEFAULT,
    constraints: Sequence[str] = (),
):
    """Install the given Python packages (e.g., "foo>=v1.0,<3").

    Constraints limit the versions pip may select, but pip does not install them.

    Raises:
        CantInstallPackagesError: if pip install fails.
    """
    with _get_constraint_args(constraints) as constraint_args:
        run_pip(python_exe, ["install"] + pip_options.build_args() + constraint_args + packages)


def detect_current_python_version() -> PythonVersion:
    """Detect the version of the active IDA Python.

    Raises:
        PythonNotFoundError: if the interpreter can't be found or its version
            can't be probed. Never silently falls back to the HCLI
            interpreter's version, which may differ from IDA's Python.
    """
    logger.debug("detecting IDA Python executable...")
    python_exe = find_current_python_executable()
    logger.debug("found IDA Python executable: %s", python_exe)
    version = probe_python_version_info(python_exe)
    if version is None:
        raise PythonNotFoundError(f"failed to probe the version of IDA's Python interpreter: {python_exe}")
    logger.debug("detected Python version: %s", version)
    return version


@dataclass(frozen=True)
class PythonVersionMismatch:
    """A Python environment whose version disagrees with IDA's embedded Python.

    idapyswitch records which libpython IDA loads, and that library alone
    determines `sys.version_info` inside IDA.  Activating a virtualenv (via
    idapythonrc.py) doesn't change it: a venv only redirects `sys.path`.  So a
    venv built for a different major.minor version cannot supply working
    packages to IDA -- extension modules are ABI-incompatible, and even pure
    Python packages land in a `site-packages` directory that IDA's interpreter
    never looks at.  This is essentially always a misconfiguration.
    """

    # major.minor of IDA's embedded Python, as registered by idapyswitch
    ida_version: str
    # major.minor of the mismatched environment
    other_version: str
    # the mismatched environment: a virtualenv root or a Python executable
    other_path: Path
    # human-readable description of where `other_path` came from
    other_source: str


def find_python_version_mismatches(info: IdatProbe, python_exe: Path | None) -> list[PythonVersionMismatch]:
    """Find Python environments whose version disagrees with IDA's embedded Python.

    `info` is the result of running GET_PYTHON_INFO_PY inside IDA, which reports
    both `sys.version_info` and the virtualenv IDA activated for itself.

    `python_exe` is the interpreter HCLI would use to install plugin
    dependencies, or None when it couldn't be detected, in which case only the
    virtualenvs described by `info` are checked.

    Environments that can't be inspected are skipped, so this is best-effort:
    an empty result doesn't prove the environment is consistent.
    """
    ida_version = f"{info.version_major}.{info.version_minor}"
    mismatches: list[PythonVersionMismatch] = []

    # venv roots already reported, so a venv reached two different ways
    # (its $VIRTUAL_ENV and its interpreter) is only reported once
    seen_venvs: set[str] = set()

    candidate_venvs = [
        (info.virtual_env, "the virtualenv activated inside IDA ($VIRTUAL_ENV)"),
        (
            get_venv_root_from_python(info.idapython_venv_executable),
            "the virtualenv requested by $IDAPYTHON_VENV_EXECUTABLE",
        ),
    ]

    for venv, source in candidate_venvs:
        if not venv:
            continue

        normalized = _normalize_path(str(venv))
        if normalized is None or normalized in seen_venvs:
            continue
        seen_venvs.add(normalized)

        version = get_virtual_env_version(venv)
        if version is not None and version != ida_version:
            mismatches.append(
                PythonVersionMismatch(
                    ida_version=ida_version,
                    other_version=version,
                    other_path=Path(venv),
                    other_source=source,
                )
            )

    # The interpreter HCLI installs plugin dependencies with. When it's a venv
    # python, this usually restates a mismatch found above; when detection fell
    # back to a base interpreter, it can differ from IDA's Python on its own.
    if python_exe is None:
        return mismatches

    exe_venv = get_venv_root_from_python(str(python_exe))
    if exe_venv is None or _normalize_path(str(exe_venv)) not in seen_venvs:
        version = probe_python_version(python_exe)
        if version is not None and version != ida_version:
            mismatches.append(
                PythonVersionMismatch(
                    ida_version=ida_version,
                    other_version=version,
                    other_path=python_exe,
                    other_source="the interpreter HCLI would install plugin dependencies into",
                )
            )

    return mismatches


def format_python_version_mismatch_warning(mismatches: list[PythonVersionMismatch]) -> str:
    """Render mismatches as a rich-markup warning, or "" when there are none."""
    if not mismatches:
        return ""

    ida_version = mismatches[0].ida_version
    lines = [
        "[bold yellow]Warning:[/bold yellow] IDA's Python version does not match the active virtualenv.",
        f"  IDA's embedded Python is {ida_version}, which is what idapyswitch registered.",
    ]
    for mismatch in mismatches:
        lines.append(
            f"  - {escape(mismatch.other_source)} is Python {mismatch.other_version}:"
            f" {escape(str(mismatch.other_path))}"
        )

    lines.append(
        "This is almost certainly a misconfiguration: activating a virtualenv does not change"
        " the Python version IDA runs, so packages installed there won't be importable inside IDA."
    )

    other_versions = {mismatch.other_version for mismatch in mismatches}
    if len(other_versions) == 1:
        other_version = other_versions.pop()
        lines.append(
            f"To fix it, either run idapyswitch to point IDA at Python {other_version},"
            f" or recreate the virtualenv with Python {ida_version}."
        )
    else:
        lines.append(
            "To fix it, make these versions agree:"
            " run idapyswitch to point IDA at the virtualenv's Python,"
            " or recreate the virtualenv with IDA's Python."
        )

    return "\n".join(lines)


class ProbeError(RuntimeError):
    """Failed to run a probe script in IDA's Python environment."""


class ScriptNotFoundError(RuntimeError):
    """Could not find a console script in IDA's Python environment."""


# Script run by IDA's Python interpreter (not by idat).
# Locates the wrapper executable installed for a console script, like `speakeasy`.
#
# There is no API for this. Package metadata declares the entry point
# (`speakeasy = speakeasy.__main__:main`), which is a Python object reference, not a
# file: the wrapper is generated at install time and where it lands is up to the
# installer. see: https://discuss.python.org/t/can-i-retrieve-the-path-for-an-entry-point-using-importlib-metadata/79490
#
# So we resolve it in two steps:
#
#  1. the distribution's RECORD, via `Distribution.files`. This is the installer's own
#     list of the files it wrote, including generated scripts, which appear as paths
#     relative to site-packages, like `../../../bin/speakeasy`. It's authoritative:
#     the wrapper it names belongs to the same environment as the package we matched.
#     pip and uv both write RECORD, as does any wheel-spec-compliant installer.
#     (Debian strips it from apt-packaged distributions, but those interpreters are
#     externally managed, so we don't support installing into them anyway.)
#
#  2. otherwise, look for the file in the scripts directories, which is where the
#     wheel spec says installers should put it. This is only name matching, so it can
#     turn up a stale or unrelated script - hence it comes second.
#
# The wrapper's filename matches the entry point name by convention, not by rule.
# Windows installers generate a `name.exe` trampoline; older setuptools also left a
# `name-script.py` beside it.
GET_SCRIPT_INFO_PY = r"""
import io
import json
import os
import sys
import sysconfig

# ensure UTF-8 output for unicode install paths
if hasattr(sys.stdout, "buffer"):
    sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding="utf-8")

name = sys.argv[1]

if os.name == "nt":
    filenames = [name + ".exe", name + ".cmd", name + ".bat", name, name + "-script.py"]
else:
    filenames = [name]

# Scan distributions for the entry point, rather than using entry_points(name=...)
# or EntryPoint.dist, which need Python 3.10+. IDA may be using an older interpreter.
entry_point = None
record_candidates = []
try:
    from importlib.metadata import distributions

    for dist in distributions():
        try:
            eps = [
                ep
                for ep in dist.entry_points
                if ep.name == name and ep.group in ("console_scripts", "gui_scripts")
            ]
        except Exception:
            continue

        if not eps:
            continue

        entry_point = {
            "name": eps[0].name,
            "value": eps[0].value,
            "group": eps[0].group,
            "distribution": dist.metadata["Name"],
            "version": dist.version,
        }

        # `files` is None when the distribution has no RECORD
        for file in dist.files or []:
            if os.path.basename(str(file)) not in filenames:
                continue
            try:
                record_candidates.append(os.path.realpath(str(dist.locate_file(file))))
            except Exception:
                pass

        break
except Exception:
    pass

scripts_dirs = []


def add_dir(path):
    if path and path not in scripts_dirs:
        scripts_dirs.append(path)


# next to the interpreter: where a virtualenv keeps its scripts.
# don't resolve symlinks here: a virtualenv's python is usually a link to the base
# interpreter, and following it would lead out of the environment we're inspecting.
add_dir(os.path.dirname(os.path.abspath(sys.executable)))
add_dir(sysconfig.get_path("scripts"))
try:
    # where `pip install --user` puts scripts
    add_dir(sysconfig.get_path("scripts", sysconfig.get_preferred_scheme("user")))
except Exception:
    add_dir(sysconfig.get_path("scripts", "nt_user" if os.name == "nt" else "posix_user"))

candidates = record_candidates + [os.path.join(d, f) for d in scripts_dirs for f in filenames]

path = None
for candidate in candidates:
    if os.path.isfile(candidate):
        path = candidate
        break

print("__hcli__:" + json.dumps({
    "name": name,
    "path": path,
    "scripts_dirs": scripts_dirs,
    "record_candidates": record_candidates,
    "entry_point": entry_point,
}))
"""


# Script run by IDA's Python interpreter (not by idat).
# Invokes a console script by its entry point: import the module, call the attribute,
# exit with its return value. That is exactly what the wheel spec defines a console
# script to do, and what the generated wrapper contains, so this is behaviorally
# identical. Used when the wrapper itself can't be found on disk.
RUN_ENTRY_POINT_PY = r"""
import sys
from importlib.metadata import distributions

name = sys.argv[1]

for dist in distributions():
    try:
        eps = [
            ep
            for ep in dist.entry_points
            if ep.name == name and ep.group in ("console_scripts", "gui_scripts")
        ]
    except Exception:
        continue

    if eps:
        sys.argv = [name] + sys.argv[2:]
        sys.exit(eps[0].load()())

sys.exit("error: no console script named " + name)
"""


@dataclass(frozen=True)
class EntryPoint:
    """A console script entry point declared by an installed distribution."""

    name: str
    value: str
    group: str
    distribution: str | None
    version: str | None

    @classmethod
    def from_probe(cls, doc: dict) -> EntryPoint:
        return cls(
            name=doc["name"],
            value=doc["value"],
            group=doc["group"],
            distribution=doc.get("distribution"),
            version=doc.get("version"),
        )


@dataclass(frozen=True)
class ScriptInfo:
    """The result of looking for a console script in a Python environment.

    `path` is the wrapper executable, when one was found on disk.
    `entry_point` is the declaration found in package metadata, which may exist
    even when no wrapper was installed (or when it was installed elsewhere).
    """

    name: str
    path: Path | None
    scripts_dirs: tuple[Path, ...]
    entry_point: EntryPoint | None

    @classmethod
    def from_probe(cls, doc: dict) -> ScriptInfo:
        entry_point = doc.get("entry_point")
        return cls(
            name=doc["name"],
            path=Path(doc["path"]) if doc.get("path") else None,
            scripts_dirs=tuple(Path(p) for p in doc.get("scripts_dirs", ())),
            entry_point=EntryPoint.from_probe(entry_point) if entry_point else None,
        )


def _run_probe(python_exe: Path, src: str, args: Sequence[str]) -> dict:
    """Run a probe script with the given Python and parse its `__hcli__:` result line.

    Raises:
        ProbeError: if the interpreter can't be run, fails, or emits no result.
    """
    argv = [str(python_exe), "-c", src, *args]
    logger.debug("probing IDA Python environment: %s", argv)

    try:
        process = subprocess.run(
            argv,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=False,
            timeout=60.0,
            env=get_environment_for_python(python_exe),
        )
    except (OSError, subprocess.TimeoutExpired) as e:
        raise ProbeError(f"failed to run {python_exe}: {e}") from e

    if process.returncode != 0:
        raise ProbeError(f"{python_exe} exited with status {process.returncode}: {process.stderr.strip()}")

    for line in process.stdout.splitlines():
        if line.startswith("__hcli__:"):
            return json.loads(line[len("__hcli__:") :])

    raise ProbeError(f"no result from {python_exe}: {process.stdout.strip()}")


def get_script_info(python_exe: Path, name: str) -> ScriptInfo:
    """Look for the console script `name` in the given Python environment.

    Raises:
        ProbeError: if the environment can't be inspected.
    """
    doc = _run_probe(python_exe, GET_SCRIPT_INFO_PY, [name])
    logger.debug("script probe: %s", doc)
    return ScriptInfo.from_probe(doc)


def render_script_not_found(info: ScriptInfo) -> str:
    """Explain why a console script couldn't be resolved to a path."""
    searched = "\n".join(f"  {d}" for d in info.scripts_dirs)

    if info.entry_point:
        distribution = " ".join(filter(None, [info.entry_point.distribution or "?", info.entry_point.version]))
        return (
            f"script '{info.name}' is declared by {distribution} ({info.entry_point.value}), "
            f"but no program for it was installed.\n"
            f"Searched that distribution's file list and:\n{searched}\n"
            f"Try reinstalling {info.entry_point.distribution or distribution}."
        )

    return f"script '{info.name}' is not installed. Searched:\n{searched}"


def run_in_python_environment(python_exe: Path, argv: Sequence[str]) -> int:
    """Run a command in the given Python environment, connected to this terminal.

    Returns the exit status of the command.

    Raises:
        OSError: if the command can't be executed.
    """
    logger.debug("running: %s", list(argv))

    try:
        process = subprocess.run(list(argv), check=False, env=get_environment_for_python(python_exe))
    except KeyboardInterrupt:
        # the child received SIGINT too, and has already exited.
        return 130

    return process.returncode


def run_script(python_exe: Path, name: str, args: Sequence[str] = ()) -> int:
    """Run the console script `name` in the given Python environment.

    Prefers the installed wrapper executable, so the script sees exactly what it
    would when invoked from the shell. Falls back to invoking the entry point
    directly when the wrapper isn't on disk, for example when an installer put it
    somewhere we don't know to look.

    Returns the exit status of the script.

    Raises:
        ProbeError: if the environment can't be inspected.
        ScriptNotFoundError: if no such script is installed.
    """
    info = get_script_info(python_exe, name)

    if info.path is not None:
        if os.access(info.path, os.X_OK):
            return run_in_python_environment(python_exe, [str(info.path), *args])
        # a wrapper without the executable bit is still a Python script we can run.
        return run_in_python_environment(python_exe, [str(python_exe), str(info.path), *args])

    if info.entry_point is not None:
        logger.debug("no wrapper for '%s', invoking entry point %s", name, info.entry_point.value)
        return run_in_python_environment(python_exe, [str(python_exe), "-c", RUN_ENTRY_POINT_PY, name, *args])

    raise ScriptNotFoundError(render_script_not_found(info))
