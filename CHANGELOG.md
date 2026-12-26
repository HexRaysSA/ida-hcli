# Changelog

## unreleased

### Added
- Run `hcli plugin search` to see the downloads of each community plugin in the last 30 days
- Select the plugin from a list when `hcli plugin install` or `hcli plugin bundle create` gets a plugin name that matches plugins from more than one host
- Run `hcli plugin search NAME` to see each plugin with that name when the name matches plugins from more than one host
- Run the install command that hcli prints for a plugin dependency whose name matches plugins from more than one host
- Run `hcli mcp install` to install IDA MCP for OpenCode when PATH has the `opencode-cli` command of the OpenCode desktop app and no `opencode` command

### Changed
- Run `hcli plugin search KEYWORD` to see name matches first, then the most downloaded plugins
- Run `hcli plugin lint` to get the `name@host` form of each bare plugin dependency, also for plugins on GitHub
- `hcli plugin lint` fails when a bare plugin dependency matches plugins from more than one host
- Answer "Overwrite existing file?" in `hcli share list` before it replaces a local file
- Save a shared or downloaded file whose name starts with a dot as `_<name>`

### Fixed
- `hcli share get` and `hcli share list` save the requested share, also when another share has the same name and size
- Keep the existing local file when a download fails
- `hcli plugin install` from a URL, `.zip` file, or directory no longer fails with "ambiguous plugin reference" when a repository lists another plugin with the same name
- `hcli plugin search NAME` shows one plugin when more than one repository lists it with the same host
- When hcli cannot run `idat` to detect IDA's Python interpreter, the error shows the fatal error that `idat` reported, such as a missing license, instead of "could not find expected lines in log output"
- hcli prints an error trace only for an unexpected error, and prints it once instead of twice. Set `HCLI_DEBUG=1` to see the trace of any error
- `hcli plugin list` and `hcli plugin status` list the installed plugins when hcli finds no IDA installation, such as when `ida-install-dir` in `ida-config.json` no longer exists. They print a warning and skip the upgrade check
- When `ida-install-dir` in `ida-config.json` does not exist, the error gives this reason and the path

## [0.30.0] - 2026-12-15

### Added
- Run `hcli mcp install` to install IDA MCP for OpenCode
- Answer "Log in now?" when a command finds an expired login, and the command continues after the login

### Fixed
- `hcli ida install` on Windows installs IDA under `C:\Program Files` from a terminal without administrator rights: Windows asks for them when the installer starts. Before, hcli stopped with `[WinError 5] Access is denied`
- `hcli update` on a standalone installation no longer prints a second update notice after the update or when hcli is already current
- `hcli share get` saves a shared file only inside the target directory, also when the file name from the portal contains `..`, a path separator, or a drive letter. hcli also confines file names from download URLs, the download cache, GitHub release assets, and the hcli self-update to their directories
- The hcli standalone binary shows the update notice on each run while a newer release is available. Before, it showed the notice only on the run that checked for a new release, at most once in 24 hours

### Changed
- Run `hcli ida set-default PATH` to select the IDA installation that hcli and idalib use
- Run `hcli ida install --set-default` to select the new installation for every IDA edition
- Keep using hcli after the access token expires, without a new login
- Run `hcli logout` to also end the login session on the Hex-Rays server

### Deprecated
- Use `hcli ida set-default PATH` in place of `hcli ida switch`
- Stop using `hcli ida list`, `hcli ida add`, and `hcli ida remove`

### Removed
- Remove `ida.instances` and `ida.default` from the hcli config
- Remove the `ida://ke/...` links
- Remove the `HCLI_KE_*` environment variables

## [0.29.3] - 2026-12-10

### Added
- `hcli packs lumina push --from PATH` pushes Lumina pack files already on disk, such as the folder `hcli packs lumina get -o` writes, to a private Lumina server. It needs no hcli login and no portal access, so it works on an isolated network
- The `hcli packs` help texts have examples, and `hcli packs lumina sync --help` explains where sync records what was pushed and when that record is wrong. The FLIRT pack commands are hidden until FLIRT packs are published, and `hcli packs doctor` no longer checks them
- `hcli packs lumina get` and `push` without PACKS report a usage error that says `'*'` selects every pack, before any login check

## [0.29.2] - 2026-12-08

### Fixed
- hcli sends your API key only to the Hex-Rays API. Before, when a request such as a download by `hcli download`, `hcli share get`, or `hcli share list` was redirected to another host, such as the storage that serves the file, the `x-api-key` header went along with it, also on the request that checks whether a cached download is still current. Bearer tokens from `hcli login` were not affected

## [0.29.1] - 2026-12-04

### Fixed
- `hcli plugin lint` reports a plugin archive whose entry names use backslashes as path separators, which Windows PowerShell 5.1 `Compress-Archive` writes. hcli on Windows installs such an archive, but hcli on Linux and macOS and the plugin repository indexer do not find its plugin files. Before, lint on Linux and macOS reported only a missing entry point, and lint on Windows passed (#480)
- `hcli plugin lint`, `hcli plugin install`, and `hcli plugin bundle create` show the file name in the error for a missing native entry point. Before, the error showed a Python tuple of a format string and the name (#479)
- On Linux and macOS, hcli writes `config.json`, which holds your account token, with mode 0600 and creates its config directory with mode 0700, so other local users cannot read the token. Before, both got their permissions from the umask, typically 0644 and 0755. The next time it runs, hcli removes the group and other permissions of an existing config directory and `config.json`. hcli also writes the config through a temporary file, so a crash during a write no longer leaves a truncated config (#473)
- `hcli plugin install`, `hcli plugin upgrade`, and `hcli plugin bundle create` reject a plugin with a `pythonDependencies` entry that is not a PEP 508 requirement, in the list or in the `inline` PEP 723 block, and `hcli plugin lint` reports it. Before, pip took an entry that starts with `-`, such as `--target=/some/dir` or `--index-url=...`, as an option. hcli also passes `--` before the package list to pip (#474)

## [0.29.0] - 2026-11-23

### Added
- `hcli cache clear` deletes hcli's cache of downloaded files: IDA installers and other downloads, Lumina and FLIRT packs, and plugin repository data. It shows the size of each part and asks for confirmation. `--yes` skips the question, `--dry-run` shows the sizes and deletes nothing, and `--json` prints the result as JSON (#462)

### Fixed
- On Linux with `XDG_CACHE_HOME` set, hcli stores its cache in `$XDG_CACHE_HOME/hex-rays/hcli`, as documented. Before, hcli wrote `downloads/`, `packs/`, `candidate_repos.json`, and plugin repository directories (`<owner>/<repo>/`) directly into `$XDG_CACHE_HOME`, and an empty `XDG_CACHE_HOME` put them in the current directory. hcli does not move or delete these old entries. You can delete them

### Changed
- `plugin.idaVersions` in `ida-plugin.json` is a version spec string such as `">=9.0"`. hcli matches the spec against the running IDA version, so a spec without an upper bound also matches IDA releases that hcli does not know yet. A list of versions is deprecated. hcli converts it to the equivalent spec, and `hcli plugin lint` recommends that spec. `hcli plugin search` and the error for an incompatible IDA version show the spec
- hcli stores plugin repository data (GitHub source archives, release assets, release metadata, and `candidate_repos.json`) in the `plugins/` folder of the cache directory, next to `downloads/` and `packs/`. Before, these entries were directly in the cache directory. hcli does not move the old `<owner>/<repo>/` folders and `candidate_repos.json`. hcli downloads the data again when it needs it, and you can delete the old entries

## [0.28.0] - 2026-11-10

### Fixed
- `hcli plugin install` and `hcli plugin upgrade` keep the execute permission of files that the plugin archive marks as executable, on Linux and macOS. Before, every extracted file lost it, so a plugin that runs a bundled program or script failed with a permission error. hcli applies only the execute bit from the archive, limited by your umask, and never setuid, setgid, or world-writable bits. Reinstall or upgrade a plugin to fix the permissions of a plugin that is already installed
- `hcli update` for an install from PyPI gets the newest release from PyPI and, when hcli is not current, offers to run the upgrade command for the tool that installed hcli: `uv tool upgrade ida-hcli`, `pipx upgrade ida-hcli`, or `python -m pip install --upgrade ida-hcli` with the Python that runs hcli. `--auto-install` runs the command without a prompt. Before, it did not contact PyPI and printed `uv tool upgrade` and `pip install --upgrade` for all installs
- `hcli ida list` quotes instance names in the suggested `ida switch` command, so names containing spaces are passed as one argument, and displays Rich markup in the hint literally

## [0.27.3] - 2026-10-29

### Added
- `hcli ida install --license-id` installs the IDA 9.0 format of the license file (`idapro_v90_<license-id>.hexlic`) instead of the current one when the installer is for IDA before 9.3 and the license has that format. IDA before 9.3 rejects a license file that lists an add-on it does not know (#429)
- `hcli license get --include-legacy-license` also downloads the IDA 9.0 format of a license file (#429)

## [0.27.2] - 2026-10-27

### Fixed
- `hcli ida install --accept-eula` and `hcli ida accept-eula` accept the updated EULA of IDA 9.5. IDA 9.5 checks the registry key `EULA 95`, and hcli wrote only `EULA 90` to `EULA 94`, so IDA 9.5 refused to run headless with `License not yet accepted, cannot run in batch mode`

## [0.27.1] - 2026-10-23

### Fixed
- `hcli license get` and `hcli ida install --license-id` no longer download the IDA 9.0 format of a license file (`idapro_v90_<license-id>.hexlic`). With both files installed, IDA could load the 9.0 file and miss add-ons that only the current file lists. Download the 9.0 format from the customer portal if you need it
- `hcli plugin install` and `hcli plugin upgrade` from a plugin bundle install Python dependencies only from the bundle wheelhouse, also without `--offline`. Before, pip asked the online index first, and on a machine with no network an install took about 15 minutes. `--repo` and `hcli plugin repo add` accept the directory that extracting a bundle gives, and `--offline` works with a named repository that is a plugin bundle

## [0.27.0] - 2026-10-23

### Added
- `hcli ida install` without `--create-python-environment` checks IDA's Python environment after it installs IDA, and warns when IDA uses a global Python or another setup that `hcli ida python doctor` reports
- `hcli ida python doctor`, `hcli plugin install`, and `hcli plugin upgrade` report an error when the current user cannot write to the site-packages directory of IDA's Python

### Fixed
- `hcli plugin install` and `hcli plugin upgrade` show a pip failure as one line, such as `pip could not build pminit`, instead of all of the pip output. Set `HCLI_DEBUG=1` to see the pip output. An optional dependency that is not installed is shown as `Optional dependency not installed`. When the plugin has dependencies, the last line starts with `Success:` and gives the number of dependencies that are not installed
- In a GitHub Actions job, `hcli ida python create-environment` and `hcli ida install --create-python-environment` add `IDAPYTHON_VENV_EXECUTABLE` to `$GITHUB_ENV`, so the later steps of the job use the new virtualenv. Before, the variable reached only login sessions, which the later steps do not inherit, and IDA used whichever Python it found on the runner

### Changed
- A global Python without a virtual environment is a warning, not an error, in `hcli ida python doctor`, `hcli plugin install`, and `hcli plugin upgrade`, as long as the current user can write to its site-packages directory. `hcli plugin install` installs plugin dependencies there and prints the warning

## [0.26.4] - 2026-10-22

### Fixed
- `hcli plugin install` and `hcli plugin upgrade` no longer fail when an installed plugin has a Python dependency that is missing from IDA's Python environment and that pip cannot install. pip gets the Python dependencies of the installed plugins as constraints, so it keeps the versions they need, but does not install them. hcli prints a warning for a dependency with extras, because pip does not accept extras in constraints (#422)
- `hcli plugin bundle create` no longer requires an IDA installation when a bundled plugin has Python dependencies. It requires uv instead, and downloads the wheels of each target cell with pip on a Python of the cell's version, so dependencies behind Python version markers, such as `tomli; python_version < "3.11"`, are included for the cells that need them (#392)
- `hcli ida install --dry-run` lists the `ida-config.json` update and EULA acceptance as conditional on the installation including idalib, lists setting the hcli default IDA instance, and numbers its actions consecutively (#399)
- When input is not a terminal, `hcli license install FILE IDA_DIR` creates a missing `IDA_DIR` instead of ending at an unanswerable prompt with `Aborted.`, and `hcli license install FILE` without `IDA_DIR` exits with an error that asks for it (#393)
- An empty, whitespace-only, or relative `ida-install-dir` in `ida-config.json` no longer selects the working directory as the IDA installation, which let a directory's contents supply the IDA executable that HCLI ran (#400)
- When HCLI runs inside IDA, as a library of a plugin or an idalib script, it reads the IDA version, installation directory, user directory, platform, and Python interpreter from the running process, and does not launch `idat` to probe them
- HCLI removes `PYTHONHOME`, `PYTHONPATH`, `PYTHONEXECUTABLE`, and `PYTHONSTARTUP` from the environment of the Python interpreters it starts, so pip and version probes work when HCLI runs inside IDA
- HCLI reads `HCLI_CURRENT_IDA_*`, `HCLI_IDAUSR`, `IDAUSR`, `IDADIR`, and `IDAPYTHON_VENV_EXECUTABLE` each time it needs them, so a host process can set them after HCLI was imported
- `hcli ida install` installs IDA Free on Windows. hcli does not pass `--install_python 0` to the IDA Free installers, because they do not support this option
- `hcli ida install` no longer writes the installer's debug trace to `debug.log` in the current directory, which replaced any existing file of that name (#401)
- `hcli ida install` exits with status 1 when the install directory already exists and does not contain IDA, instead of reporting the skipped installation as a success (#398)
- `hcli ida install` on Linux runs a `.run` installer that has no execute bit and that the user cannot change, for example on a read-only mount or owned by another user, and no longer changes the mode of the installer file (#397)
- When the IDA installer fails, `hcli ida install` shows the installer output and removes the install directory, so that the next `hcli ida install` does not stop with "Directory already exists"
- When no plugin version can install, `hcli plugin install`, `hcli plugin upgrade`, and `hcli plugin bundle create` name the versions rejected for the same reason together, newest first, for example `a 2.0.0 and 24 older versions do not support IDA 9.0` (#377)
- `hcli plugin install` of an installed suite reports that the plugin is already installed, instead of reporting each component as a collision with the suite

## [0.26.3] - 2026-10-05

### Added
- `hcli plugin bundle create` accepts bare and range plugin specs, and resolves them and unpinned plugin dependencies to the newest version for each target platform
- `hcli plugin install`, `hcli plugin upgrade`, plugin dependency installation, and `hcli plugin bundle create` skip plugin versions whose `requiresPython` excludes the target Python version, and select the newest version that is compatible. When IDA's Python cannot be detected, `hcli plugin install` and `hcli plugin upgrade` skip only the versions that declare `requiresPython`
- `hcli plugin bundle create` selects, for each target cell, the newest plugin version whose required plugin dependencies can also be resolved for that cell, and goes back to older versions when two plugins pin different versions of one dependency
- `hcli plugin bundle create` accepts a `repo/` prefix on a plugin spec to select the plugin from a configured plugin repository. The spec and its dependencies resolve across all configured repositories
- `hcli plugin install` selects, for the current IDA installation, the newest version of the plugin whose required plugin dependencies can also be resolved, and goes back to older versions of the plugin or of a dependency when a newer one cannot be satisfied
- `hcli plugin upgrade` selects the newest version newer than the installed one whose required plugin dependencies can also be resolved. When no newer version can be installed and the installed version matches the requested version, it reports that the plugin is up to date and prints why each newer version was rejected. Otherwise the upgrade fails
- Add `hcli extension` as an alias for `hcli plugin`, so `hcli extension install <plugin>` uses the plugin manager

### Fixed
- Check `requiresPython` of a plugin dependency before installing its Python packages
- `hcli plugin install` and `hcli plugin upgrade` resolve the plugin and all of its plugin dependencies before they write any file, and fail without writing when a required plugin dependency cannot be resolved
- `hcli plugin install` installs the plugin dependencies of the components of a plugin
- `hcli plugin install` fetches plugin dependencies from a plugin bundle that is a configured plugin repository
- `hcli plugin bundle create` skips an optional plugin dependency whose own required dependencies cannot be resolved, with a warning, instead of failing the bundle
- `hcli plugin bundle create` skips an optional plugin dependency for a target cell when pip cannot download its Python dependencies for that cell, with a warning, instead of failing the bundle
- `hcli plugin upgrade` fetches the plugin and its dependencies from a plugin bundle that is a configured plugin repository
- `hcli plugin upgrade` does not probe IDA's Python when the repository has no version newer than the installed one
- `hcli plugin bundle create`, `hcli plugin install`, and `hcli plugin upgrade` fail when a plugin dependency name without `@host` matches plugins from more than one host, in any version that can install on the target, instead of treating the dependency as missing
- Plugin dependency installation selects a dependency on the name of an installed plugin only from the host of the installed plugin, and fails when the dependency names a different `@host`, instead of replacing the installed plugin with a plugin from another host
- `hcli plugin bundle create` fails with an error when a local plugin requires a plugin dependency and no plugin repository is available, instead of leaving the dependency out
- `hcli plugin bundle create` fails when a local plugin's `requiresPython` excludes a target cell
- `hcli plugin bundle create` fails with the cause when a local plugin archive is not valid, for example when its entry point file is missing, instead of bundling an archive that the bundle index leaves out
- `hcli plugin bundle create` fails when a plugin dependency pins a version that a local plugin in the bundle does not have, instead of building a bundle that cannot install the dependent plugin
- `hcli plugin bundle create` treats a plugin with the same name and host in two configured repositories as one plugin, instead of reporting it as ambiguous
- Resolve plugin dependencies with an `@host` suffix, or with a name in a different letter case, during `hcli plugin bundle create`
- `hcli plugin bundle create` resolves plugins, plugin dependencies, and Python dependencies separately for each target cell, so a wheelhouse only contains the wheels of the plugins resolved for its cell
- Ask only for plugin settings without a value in `ida-config.json` during `hcli plugin install` (#371)
- Store plugin setting values that equal the default, from install prompts, `--config`, and `hcli plugin config <plugin> setup`, so a stored value can be set back to the default and a reinstall does not ask again (#371)

### Changed
- Move the hcli extension commands from `hcli extension create` and `hcli extension list` to `hcli hcli-extensions create` and `hcli hcli-extensions list`

## [0.26.1] - 2026-09-29

### Fixed
- Spell suggested follow-up commands the way hcli was launched (e.g. `uvx ida-hcli ...` under uvx, or the full path when a different `hcli` is first on PATH) instead of a bare `hcli`, which could be missing or an older install (#360)
- Register the `ida://` protocol handler against the running hcli rather than whichever `hcli` comes first on PATH, and via `uvx ida-hcli` when running from uvx's ephemeral cache
- Under uvx, point update notices and `hcli update` at `uvx ida-hcli@latest` instead of `hcli update` / `uv tool upgrade`

## [0.26.0] - 2026-09-24

### Added
- Support an optional `requiresPython` field in `ida-plugin.json` and check it against IDA's Python environment before installation

## [0.25.0] - 2026-09-22

### Added
- `dependencies` field in `ida-plugin.json` for declaring companion plugins. Declared dependencies are resolved across all configured repositories and installed as independent top-level plugins during `install` and `upgrade`. Use `name@host` to pin a dependency to a specific repository. On uninstall, HCLI lists dependency plugins and offers to remove them (`--yes` to confirm automatically)
- Recursive plugin dependency installation: dependencies that declare their own dependencies are resolved transitively

## [0.24.0] - 2026-09-14

### Added
- Add `--allowed-editions` to `hcli asset put` to gate an asset by licence edition, addon code, or `any_edition`
- Named plugin repositories with two defaults: `community` (public, anonymous) and `hexrays` (private, requires login with an active IDA license). Custom repositories can be added with `hcli plugin repo add`
- `hcli plugin repo list | add | remove | set-default` commands for managing repositories
- `repo/name` syntax for installing plugins from a specific repository, e.g. `hcli plugin install hexrays/some-plugin`

### Changed
- Community plugins are fetched from the Hex-Rays portal (`community.plugins.hex-rays.com`)
- `hcli plugin search` spans all configured repositories and reports any it could not reach

## [0.21.0] - 2026-09-03

### Added
- Add GitHub Copilot CLI support to `hcli mcp install`

## [0.19.1] - 2026-08-11

### Fixed
- Pass every argument through to the program in `ida python exec` and `ida python run-script`, so `hcli ida python exec -m pip --help` describes pip (#287)

## [0.19.0] - 2026-08-05

### Added
- Warn when IDA's Python version (registered by idapyswitch) doesn't match the active virtualenv, in `explain-environment` and before installing plugin dependencies
- Honor `$IDAPYTHON_VENV_EXECUTABLE` for plugin dependency management

### Changed
- Log the Python-relevant environment variables (`VIRTUAL_ENV`, `PYTHONHOME`, `PATH`, ...) passed to `idat` at debug level

## [0.17.6] - 2026-05-07

### Fixed
- Use an isolated minimal IDAUSR for idat-based Python detection, while preserving `idapythonrc.py`, to avoid headless startup crashes from user plugins

## [0.16.0] - 2026-02-15

### Fixed
- Update uv.lock for better Python 3.14 support
- Update ida-config.json by default on install
- Explicitly use encoding="utf-8" everywhere and set PYTHONUTF8=1 for subprocesses
- Better algorithm to detect python executable from idat
- Use ida executable in find_current_ida_platform
- Remove idat invocations for version and platform detection
- Validate all plugin paths before extracting any

## [0.15.13] - 2026-01-27

### Fixed
- Path traversal vulnerability in ZIP extraction (SUPPORT-7539)
- Plugin path normalization on Windows in settings
- Detect current plugin by code path in settings

### Changed
- Migrate parse_plugin_version from deprecated `partial=True` to `Version.coerce()`

## [0.15.12] - 2026-01-25

### Fixed
- Fix crash when sorting plugin versions
- Fix empty repo detection during sync

## [0.15.11] - 2026-01-22

### Fixed
- Fix 403 error when downloading licenses with presigned S3 URLs

## [0.15.10] - 2026-01-15

- fix bug paging through GitHub search results #140 @splitline

## [0.15.9] - 2026-01-15

- accept more mimetypes for plugin ZIP archives

## [0.15.8] - 2026-01-13

- Add CHANGELOG.md covering releases since 0.14.1 (12bf8da)
- Add GitHub URL support for plugin install (#138, 55b7e64)

## [0.15.7] - 2026-01-13

### Fixed
- Plugin dependency installation status message nesting

## [0.15.6] - 2026-01-13

### Fixed
- Improved error message when IDA version detection fails

## [0.15.5] - 2026-01-13

### Changed
- Plugin settings now accept `prompt=False` to hide settings with a default value

## [0.15.4] - 2026-01-12

### Fixed
- Handle insufficient disk space errors gracefully
- Better disk status checking for new paths

## [0.15.3] - 2026-01-09

### Changed
- Plugin repositories (GitHub) now accept `content_type=raw` for assets

## [0.15.2] - 2026-01-09

### Added
- Allowed editions field to license data

## [0.15.1] - 2026-01-08

### Added
- `accept-eula` command

## [0.15.0] - 2026-01-06

### Fixed
- Python detection timeout increased for pip
- ZIP paths handled correctly on Windows
- Better detection of `python.exe` on Windows
- Subcommand help docstring formatting

### Changed
- Update notification now shows `hcli update` instead of `uv tool upgrade`

## [0.14.4] - 2026-01-02

### Added
- Repository name normalization

### Fixed
- GitHub URL comparison is now case-insensitive

## [0.14.3] - 2025-12-26

### Added
- `get_bucket` functionality

### Fixed
- Warning for IDA 9.2/Linux paths with spaces

## [0.14.2] - 2025-11-26

### Fixed
- Better resolution of current plugin in settings

## [0.14.1] - 2025-11-26

### Added
- Support for `$IDADIR` environment variable

### Fixed
- Incorrect OS references
- Additional GitHub rate limiting edge cases

## [0.12.6] - 2025-10-23

### Added
- Plugin API for settings management

### Fixed
- Network error messaging improvements
- Removed test binary from distribution

## [0.12.5] - 2025-10-16

### Added
- `--yes` flag for auto-confirmation on IDA installation
- Enhanced plugin linting features

### Changed
- Improved plugin installation workflow

## [0.12.4] - 2025-10-03

### Changed
- Project now published under MIT License
