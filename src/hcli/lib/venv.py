from __future__ import annotations

import logging
import os
import platform
import subprocess
import sys
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path

logger = logging.getLogger(__name__)

# Prints the running interpreter's version as `major.minor.micro`.
PRINT_VERSION_PY = "import sys; print('.'.join(str(part) for part in sys.version_info[:3]))"


@dataclass(frozen=True)
class PythonVersion:
    """The version of a Python interpreter, e.g. 3.11.9."""

    major: int
    minor: int
    micro: int

    @classmethod
    def parse(cls, version: str) -> PythonVersion:
        major, minor, micro = (int(part) for part in version.strip().split("."))
        return cls(major, minor, micro)

    @property
    def major_minor(self) -> str:
        """The `major.minor` form used by pyvenv.cfg, idapyswitch, and bundle targets."""
        return f"{self.major}.{self.minor}"

    def __str__(self) -> str:
        return f"{self.major}.{self.minor}.{self.micro}"


def parse_pyvenv_cfg(path: Path) -> dict[str, str]:
    """
    Fetch key-value pairs from a pyvenv.cfg file, such as found in uv-created
    virtual environments.

    Keys are lowercased.  Returns an empty dict when the file can't be read.
    """
    result: dict[str, str] = {}
    try:
        for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
            if "=" in line:
                key, _, value = line.partition("=")
                result[key.strip().lower()] = value.strip()
    except OSError:
        pass
    return result


def _get_uv_cache_dirs() -> list[Path]:
    """
    compute the file system path to the cache directory used by uv,
    to store things like temporary virtual environments.
    """
    dirs: list[Path] = []

    uv_cache = os.environ.get("UV_CACHE_DIR")
    if uv_cache:
        dirs.append(Path(uv_cache).resolve())

    home = Path.home()
    system = platform.system()
    if system == "Darwin":
        dirs.extend((home / "Library" / "Caches" / "uv", home / ".cache" / "uv"))
    elif system == "Windows":
        local_app_data = os.environ.get("LOCALAPPDATA")
        if local_app_data:
            dirs.append(Path(local_app_data) / "uv" / "cache")
    else:
        xdg = os.environ.get("XDG_CACHE_HOME")
        if xdg:
            dirs.append(Path(xdg) / "uv")
        dirs.append(home / ".cache" / "uv")

    return dirs


def _is_under_uv_cache(path: Path) -> bool:
    """
    is the given path found under any uv cache directory,
    such as, "is the given virtual environment found in the cache directory?"
    """
    try:
        resolved = path.resolve()
    except OSError:
        return False

    for cache_dir in _get_uv_cache_dirs():
        try:
            resolved.relative_to(cache_dir.resolve())
            return True
        except ValueError:
            continue

    return False


_UV_INTERNAL_DIRS = frozenset({"archive-v0", "builds-v0"})


def _has_uv_internal_parent(path: Path) -> bool:
    """Check if any ancestor directory has a UV-internal name.

    UV organizes its cache into directories like ``archive-v0/`` and
    ``builds-v0/``.  These names are unique to UV's internal layout —
    no user would name their project directories this way.  This catches
    ephemeral environments regardless of where the cache root is
    (``~/.cache/uv/``, ``$TMPDIR``, ``--no-cache`` temp dirs, etc.).
    """
    return any(parent.name in _UV_INTERNAL_DIRS for parent in path.resolve().parents)


def is_uv_cache_virtual_env(virtual_env: str | Path) -> bool:
    """Detect if a virtual environment is a UV ephemeral cache/overlay environment.

    For example, if you run ``uv run --with ida-hcli hcli`` from a non-project
    directory, then uv may create a temporary virtual environment to run this
    command.  This routine detects if the given path is one of those cache
    environments.

    Three independent signals (any is sufficient):

      1. Path is under a known UV cache directory (``~/.cache/uv/``, etc.).
      2. Path has a UV-internal ancestor directory (``archive-v0/``,
         ``builds-v0/``).  Catches ``--no-cache`` and ``$TMPDIR`` layouts.
      3. pyvenv.cfg contains ``extends-environment`` — only written by
         ``uv run --with`` overlay environments (uv 0.7.9+).
    """
    path = Path(virtual_env)

    if _is_under_uv_cache(path):
        return True

    if _has_uv_internal_parent(path):
        return True

    cfg = parse_pyvenv_cfg(path / "pyvenv.cfg")
    return "extends-environment" in cfg


def get_python_exe_candidates(root: Path, version: str | None = None) -> list[Path]:
    """List the paths where a Python interpreter may live under an environment root.

    The root can be a virtualenv or an installation prefix (sys.prefix); both
    use the same layout.  `version` is a `major.minor` string that adds the
    version-suffixed name (like `bin/python3.12`) to the candidates on POSIX.
    """
    if platform.system() == "Windows":
        return [root / "Scripts" / "python.exe", root / "python.exe"]

    bindir = root / "bin"
    candidates = []
    if version:
        candidates.append(bindir / f"python{version}")
    candidates.extend([bindir / "python3", bindir / "python"])
    return candidates


def is_python_executable_name(path: str | None) -> bool:
    if path is None:
        return False
    return "python" in os.path.basename(path).lower()


def get_venv_root_from_python(path: str | None) -> Path | None:
    """The virtualenv that contains the given interpreter, or None when it isn't a venv interpreter."""
    if not path or not is_python_executable_name(path):
        return None

    exe = Path(path)
    if exe.parent.name not in ("bin", "Scripts"):
        return None

    venv_root = exe.parent.parent
    if (venv_root / "pyvenv.cfg").exists():
        return venv_root

    return None


# Variables that tell an interpreter where its stdlib, site-packages, or startup
# code live. They describe the parent process's Python, not the child's: inside
# IDA, PYTHONHOME is the prefix of the libpython IDA loaded, and a venv built on
# a different base Python then imports the wrong stdlib.
PARENT_PYTHON_ENV_VARS = ("PYTHONHOME", "PYTHONPATH", "PYTHONEXECUTABLE", "PYTHONSTARTUP")


def get_environment_for_python(python_exe: Path, environ: Mapping[str, str] | None = None) -> dict[str, str]:
    """Build the environment for a process run against the given Python.

    HCLI may itself run inside a virtualenv (or a uv cache overlay), or inside
    IDA, so the inherited VIRTUAL_ENV and PYTHON* variables describe HCLI's
    interpreter, not `python_exe`.  `environ` defaults to `os.environ`.
    """
    env = dict(os.environ if environ is None else environ)

    for key in PARENT_PYTHON_ENV_VARS:
        env.pop(key, None)

    venv_root = get_venv_root_from_python(str(python_exe))
    if venv_root:
        env["VIRTUAL_ENV"] = str(venv_root)
    else:
        env.pop("VIRTUAL_ENV", None)

    scripts_dir = str(python_exe.parent)
    path = env.get("PATH")
    env["PATH"] = f"{scripts_dir}{os.pathsep}{path}" if path else scripts_dir

    return env


def find_virtual_env_python(virtual_env: str | Path) -> Path | None:
    """Locate the Python interpreter inside a virtual environment.

    Returns None when the directory doesn't look like a virtual environment,
    or when its interpreter is missing (such as a venv whose base Python was
    uninstalled).
    """
    for candidate in get_python_exe_candidates(Path(virtual_env)):
        if candidate.is_file():
            return candidate

    return None


def probe_python_version_info(python_exe: Path) -> PythonVersion | None:
    """Probe the full version of a Python interpreter by running it.

    Returns None when the interpreter can't be run, so callers can treat this
    as best-effort.
    """
    try:
        result = subprocess.run(
            [str(python_exe), "-c", PRINT_VERSION_PY],
            capture_output=True,
            text=True,
            check=True,
            timeout=10.0,
            env=get_environment_for_python(python_exe),
        )
    except (subprocess.SubprocessError, OSError) as e:
        logger.debug("failed to probe version of %s: %s", python_exe, e)
        return None

    version = result.stdout.strip()
    if not version:
        return None
    return PythonVersion.parse(version)


def probe_python_version(python_exe: Path) -> str | None:
    """Probe the major.minor version of a Python interpreter by running it.

    Returns None when the interpreter can't be run, so callers can treat this
    as best-effort.
    """
    version = probe_python_version_info(python_exe)
    return version.major_minor if version is not None else None


def read_virtual_env_version(virtual_env: str | Path) -> str | None:
    """Read the `major.minor` Python version recorded in a venv's pyvenv.cfg.

    The stdlib `venv` module writes `version`, while uv writes `version_info`;
    both are handled.  Returns None when pyvenv.cfg is missing or records no
    usable version.

    This only reports what created the venv.  Prefer running the venv's
    interpreter when it's available, since a venv can be relocated or its base
    Python replaced after pyvenv.cfg was written.
    """
    cfg = parse_pyvenv_cfg(Path(virtual_env) / "pyvenv.cfg")
    raw = cfg.get("version") or cfg.get("version_info")
    if not raw:
        return None

    parts = raw.split(".")
    if len(parts) < 2:
        return None

    try:
        return f"{int(parts[0])}.{int(parts[1])}"
    except ValueError:
        return None


def get_virtual_env_version(virtual_env: str | Path) -> str | None:
    """Detect the major.minor Python version of a virtual environment.

    Runs the venv's own interpreter, which is authoritative, and falls back to
    the version recorded in pyvenv.cfg when the interpreter is missing or can't
    be run.  Returns None when neither is available.
    """
    python_exe = find_virtual_env_python(virtual_env)
    if python_exe is not None:
        version = probe_python_version(python_exe)
        if version:
            return version

    return read_virtual_env_version(virtual_env)


@dataclass(frozen=True)
class VenvCandidate:
    path: Path
    source: str


def find_candidate_virtual_envs() -> list[VenvCandidate]:
    """Scan PATH for virtual environments that are not the current process venv.

    When HCLI runs under `uv run --with ida-hcli`, uv replaces `$VIRTUAL_ENV`
     with its own ephemeral virtual environment.
    Based on our research, the user's real venv typically
     remains on `$PATH` (the `activate` script prepends its `bin/`).

    This function recovers those candidates.
    """
    excluded: set[Path] = set()
    excluded.add(Path(sys.prefix).resolve())

    seen: set[Path] = set()
    candidates: list[VenvCandidate] = []

    path_val = os.environ.get("PATH", "")
    for entry in path_val.split(os.pathsep):
        if not entry:
            continue

        entry_path = Path(entry)
        if entry_path.name not in ("bin", "Scripts"):
            continue

        venv_root = entry_path.parent
        cfg_path = venv_root / "pyvenv.cfg"
        if not cfg_path.is_file():
            continue

        try:
            resolved = venv_root.resolve()
        except OSError:
            continue

        if resolved in excluded:
            continue

        if resolved in seen:
            continue
        seen.add(resolved)

        candidates.append(VenvCandidate(path=venv_root, source="PATH"))

    return candidates


def get_path_without_hcli_environment(path: str, hcli_prefix: Path) -> str:
    """Remove the scripts directories of HCLI's own virtualenv and of uv cache environments from a PATH value.

    `uv run` and `uvx` put HCLI's environment first on PATH. A child process
    that searches PATH for `python3`, such as IDAPython 9.6 when no Python is
    configured, then finds HCLI's interpreter instead of the one that the
    child finds when the user starts it from a shell.
    """
    try:
        own_prefix = hcli_prefix.resolve()
    except OSError:
        own_prefix = hcli_prefix

    kept: list[str] = []
    for entry in path.split(os.pathsep):
        if not entry:
            continue

        entry_path = Path(entry)
        venv_root = entry_path.parent
        if entry_path.name in ("bin", "Scripts") and (venv_root / "pyvenv.cfg").is_file():
            try:
                resolved = venv_root.resolve()
            except OSError:
                resolved = venv_root
            if resolved == own_prefix or is_uv_cache_virtual_env(venv_root):
                continue

        kept.append(entry)

    return os.pathsep.join(kept)


def resolve_user_virtual_env() -> Path | None:
    """Resolve the user's activated virtual environment.

    If `$VIRTUAL_ENV` is set and is not a uv cache overlay, returns it
    directly.  If it *is* a uv cache overlay, scans `$PATH` for the
    first non-uv-cache candidate venv.  Returns None when no user venv
    can be identified.

    When HCLI runs under `uv run --with ida-hcli`, uv replaces `$VIRTUAL_ENV`
     with its own ephemeral virtual environment.
    Based on our research, the user's real venv typically
     remains on `$PATH` (the `activate` script prepends its `bin/`).
    """
    virtual_env = os.environ.get("VIRTUAL_ENV")
    if not virtual_env:
        return None

    if not is_uv_cache_virtual_env(virtual_env):
        hcli_prefix = os.path.normcase(os.path.abspath(sys.prefix))
        if os.path.normcase(os.path.abspath(virtual_env)) == hcli_prefix:
            return None
        return Path(virtual_env)

    for candidate in find_candidate_virtual_envs():
        if not is_uv_cache_virtual_env(candidate.path):
            return candidate.path

    return None
