# IDA's Python Environment

IDA runs plugins and scripts in an embedded Python interpreter. That interpreter can be a system Python, one you selected with `idapyswitch`, or a virtualenv you created for IDA. `hcli ida python` reaches that same environment from your shell. The packages you install there are the ones IDA imports.

## The recommended setup

HCLI expects IDA's Python to look like this:

- a virtual environment exists, by default at `$IDAUSR/venv`
- it has `pip`
- `IDAPYTHON_VENV_EXECUTABLE` points to that environment's interpreter
- its Python version (major.minor) matches the `libpython` that `idapyswitch` registered for IDA

`IDAPYTHON_VENV_EXECUTABLE` tells IDA which virtualenv to use, however you start IDA: from a terminal, from the Dock, or by opening a file. Other methods, such as `idapythonrc.py` or an activated shell, work only in some situations. HCLI then has to guess which environment IDA uses. Plugins installed into the wrong environment fail to import, with no clear cause.

`hcli ida python create-environment` builds this setup:

```bash
$ hcli ida python create-environment
Python version for the environment: 3.13 (via idat probe)
Creating virtual environment: uv venv --seed --python /opt/homebrew/bin/python3.13 /Users/user/.idapro/venv
Created /Users/user/.idapro/venv with Python 3.13 and pip.

To make IDA use this environment, IDAPYTHON_VENV_EXECUTABLE must be set
in your login session.
HCLI will:
  1. Create LaunchAgent so IDA launched from Finder/Dock inherits IDAPYTHON_VENV_EXECUTABLE
     ~/Library/LaunchAgents/com.hex-rays.idapython-venv-executable.plist
  2. Apply IDAPYTHON_VENV_EXECUTABLE to the current session (immediate, no logout needed)
  3. Add export to ~/.zprofile for terminal sessions

Apply these changes? [y/n] (y):
```

The command asks IDA, through `idat`, which Python version it runs. It then creates the venv with `uv venv --seed` when `uv` is installed. Otherwise it uses the standard library `venv` module and `ensurepip`. HCLI shows a plan of the changes it will make. In an interactive terminal it asks for confirmation; in scripts and CI it applies them automatically. Pass `--no-configure-env-var` to skip the configuration step entirely.

Options:

- `--no-configure-env-var` skips setting `IDAPYTHON_VENV_EXECUTABLE`. Only creates the virtual environment.
- `--no-reinstall-plugins` skips reinstalling Python dependencies for existing plugins.
- `--path` selects another location.
- `--python-version X.Y` gives the version when `idat` is not available.
- `--json` prints the result as JSON.

HCLI never deletes or modifies an existing directory. If `$IDAUSR/venv` is already a healthy venv with the correct version, the command reports that and exits with success. If it is a venv with another Python version, or an unrelated directory, the command exits non-zero. The message tells you what to remove, or where to point `--path`.

When plugins with Python dependencies are already installed, the command offers to reinstall those dependencies into the new environment. It lists each plugin and its dependencies, then asks for confirmation:

```
Created /Users/user/.idapro/venv with Python 3.13 and pip.

3 installed plugin(s) have 5 Python dependencies to install in the new environment:
  capa: flare-capa>=9.0
  binja-diff: requests, ssdeep>=3.0
  my-plugin: httpx, gidgethub[httpx]>4.0.0

Install these dependencies? [Y/n] (y):
  Installed dependencies for capa
  Installed dependencies for binja-diff
  Failed dependencies for my-plugin
```

When a plugin's dependencies cannot be installed, for example because they are not available on the public PyPI repository, the command prints a warning and continues. Reinstall those plugins from their original source (`hcli plugin install <name>`) to restore their dependencies. In non-interactive mode, the command installs dependencies automatically. `--no-reinstall-plugins` skips this step entirely; use it for offline setups or when you plan to reinstall plugins manually.

`hcli ida install --create-python-environment` runs the same step after it installs IDA. A new machine gets the recommended setup in one command.

### Platform-specific configuration

Shell profiles (`.zshrc`, `.bashrc`) only affect processes started from that shell. IDA launched from macOS Dock, Windows Start Menu, or a Linux desktop file does not inherit shell variables. HCLI uses platform-specific mechanisms to set `IDAPYTHON_VENV_EXECUTABLE` so it reaches IDA in all launch contexts:

**Windows** sets a user environment variable via the PowerShell .NET API. This covers both GUI launches (Start Menu, file association) and new terminal sessions. Restart IDA and any open terminals for the change to take effect.

**macOS** writes a LaunchAgent plist at `~/Library/LaunchAgents/com.hex-rays.idapython-venv-executable.plist` and runs `launchctl setenv` to apply it immediately. It also adds an export to the shell login profile (`~/.zprofile` for zsh, `~/.bash_profile` for bash) for terminal sessions. Log out and back in for the LaunchAgent to apply to all new apps.

**Linux** creates `~/.config/environment.d/50-hexrays-idapython-venv-executable.conf` for graphical desktop sessions (GNOME, KDE, and other systemd-based desktops). It also adds an export to the shell login profile (`~/.profile`, `~/.bash_profile`, or `~/.zprofile`) for terminal and SSH sessions. Log out and back in for the changes to take effect. On non-systemd systems, only the shell profile is written.

**GitHub Actions**: later steps of a job don't inherit any of the mechanisms above. When `GITHUB_ACTIONS` is `true`, HCLI also appends `IDAPYTHON_VENV_EXECUTABLE` to the `$GITHUB_ENV` file, so the later steps of the job use the virtualenv.

In Docker containers, the system Python is not writable (PEP 668 externally-managed), so you still need a venv. Use `--create-python-environment` when installing IDA and set `IDAPYTHON_VENV_EXECUTABLE` in the Dockerfile. See [Docker](../advanced/docker/README.md) for a working example.

### AI agent background services

If an AI agent uses a long-lived background process, it needs to receive `IDAPYTHON_VENV_EXECUTABLE` as well. For OpenCode, `hcli mcp install` offers to persist the configured interpreter in its managed service environment. If you install IDA MCP manually or change IDA's virtual environment later, run the following with the path to your IDA virtual environment's interpreter:

```bash
opencode service set env IDAPYTHON_VENV_EXECUTABLE /path/to/ida/venv/bin/python
```

Changing a [managed service environment variable](https://opencode.ai/docs/network/#service) stops the running OpenCode service, so finish active work before applying the change. The new environment is used the next time OpenCode starts its service.

## Checking the setup

`hcli ida python doctor` reports which IDA and which interpreter HCLI resolved. It names the setup it recognizes and lists each difference from the recommended setup, with a fix:

```bash
$ hcli ida python doctor
IDA installation
  directory: /Applications/IDA Professional 9.4.app (via /Users/user/.idapro/ida-config.json)
  version: 9.4
  user directory ($IDAUSR): /Users/user/.idapro

IDA's Python
  interpreter: /Users/user/.idapro/venv/bin/python3.13 (via derived from idat probe)
  interpreter version: 3.13
  IDA's embedded Python: 3.13
  virtual environment: /Users/user/.idapro/venv
  pip: available
  $IDAPYTHON_VENV_EXECUTABLE: not set

Setup: Virtualenv not configured for IDA
  ...

Warnings (1)
  * $IDAPYTHON_VENV_EXECUTABLE is not set (no-venv-exe-var)
      ...
      Fix:
        export IDAPYTHON_VENV_EXECUTABLE="/Users/user/.idapro/venv/bin/python"
```

Errors are conditions where installing packages fails, or puts them where IDA cannot see them: no `pip`, a site-packages directory that you cannot write to, an externally managed system Python (PEP 668), a temporary `uv run` environment, a version mismatch between the venv and IDA's `libpython`, or `IDAPYTHON_VENV_EXECUTABLE` pointing to a file that does not exist. Warnings are setups that work today but are fragile, such as a global Python without a virtual environment, a venv that `IDAPYTHON_VENV_EXECUTABLE` does not select, or a venv activated from `idapythonrc.py`. A global Python works while you can write to it, but plugin dependencies installed there mix with the packages of other programs, and an upgrade of that Python can remove or break them. `doctor` exits non-zero when there are errors. `--json` prints the same report as JSON.

`hcli plugin install` runs this check before it installs Python dependencies. Errors stop the install and print the findings. Warnings only print, and the install continues. The `ida python exec`, `run-script`, and `find-script` commands only print warnings, because you use them to repair the environment. `hcli ida install` without `--create-python-environment` runs the check after it installs IDA and prints the findings, so you learn that IDA uses a global Python before you install plugins. To skip the check, pass `--no-python-environment-check` to the `plugin` or `ida python` group, for example `hcli plugin --no-python-environment-check install <name>`.

When the environment is not what you expect, `hcli ida python explain-environment` shows each step of the detection, from the selected IDA installation to the interpreter it settled on.

## Working in the environment

Everything after `hcli ida python exec` goes to the interpreter:

```bash
$ hcli ida python exec -c "import sys; print(sys.executable)"
/Users/user/.idapro/venv/bin/python

$ hcli ida python exec -m pip --version
pip 25.2 from /Users/user/.idapro/venv/lib/python3.13/site-packages/pip (python 3.13)

$ hcli ida python exec -m pip install requests
```

With no arguments you get an interactive interpreter. HCLI exits with the status the interpreter returned. Arguments reach the interpreter unchanged, including ones HCLI understands elsewhere, so `hcli ida python exec -m pip --help` describes pip. The exception is a leading `--help`, which describes the HCLI command. Write `hcli ida python exec -- --help` for the interpreter's help.

Packages often install command-line programs, such as `capa` from `flare-capa`. These go to the environment's scripts directory, which usually is not on your `PATH`:

```bash
$ hcli ida python find-script capa
/Users/user/.idapro/venv/bin/capa

$ hcli ida python run-script capa --version
capa 9.3.1
```

`find-script` writes only the path to stdout, so you can pass it to other tools. It exits non-zero when nothing is installed under that name. `run-script` forwards the remaining arguments to the program and exits with its status.
