## Plugin Packaging and Format

A Plugin Archive is a ZIP archive that contains an IDA plugin and its associated `ida-plugin.json` metadata file.
The metadata file should be found in the root directory of the plugin within the archive.

For example:

```
plugin.zip
├── ida-plugin.json
└── plugin.py
```

Or for a native plugin:

```
plugin.zip
├── ida-plugin.json
├── plugin.so
├── plugin.dylib
└── plugin.dll
```

### ida-plugin.json

The [`ida-plugin.json` file](https://docs.hex-rays.com/developer/publishing-plugins/how-tos/plugin-publishing) is the marker for an IDA Pro plugin.
A typical `ida-plugin.json` file might look like this:

```json
{
  "$schema": "https://hcli.docs.hex-rays.com/schemas/ida-plugin.json",
  "IDAMetadataDescriptorVersion": 1,
  "plugin": {
    "name": "oplog",
    "entryPoint": "oplog_entry.py",
    "version": "0.1.2",
    "idaVersions": ">=9.1",
    "description": "oplog is an IDA Pro plugin that records operations during analysis.",
    "license": "Apache 2.0",
    "categories": [
      "ui-ux-and-visualization"
    ],
    "requiresPython": ">=3.11",
    "pythonDependencies": ["pydantic>=2"],
    "urls": {
      "repository": "https://github.com/williballenthin/idawilli"
    },
    "authors": [{
      "name": "Willi Ballenthin",
      "email": "wballenthin@hex-rays.com"
    }],
    "keywords": [
      "activity-tracking",
      "workflow-analysis",
      "reverse-engineering-methodology",
      "ai-training-data",
      "analysis-visualization"
    ]
  }
}
```

And a minimal `ida-plugin.json` could look like this:

```json
{
  "$schema": "https://hcli.docs.hex-rays.com/schemas/ida-plugin.json",
  "IDAMetadataDescriptorVersion": 1,
  "plugin": {
    "name": "oplog",
    "entryPoint": "oplog_entry.py",
    "version": "0.1.2",
    "urls": {
      "repository": "https://github.com/williballenthin/idawilli"
    },
    "authors": [{
      "name": "Willi Ballenthin",
      "email": "wballenthin@hex-rays.com"
    }]
  }
}
```

In addition to the primary fields described initially on the [Hex-Rays docs](https://docs.hex-rays.com/developer/publishing-plugins/how-tos/plugin-publishing), **HCLI compatibility added new, required fields** in `ida-plugin.json`:

  - `version`: the version of the plugin archive
  - `urls.repository`: the repository that publishes the plugin
  - `authors` (or `maintainers`): name and/or email. Social media handles are ok!

And there are new optional fields:

  - `.plugin.requiresPython` is an optional [PEP 440](https://peps.python.org/pep-0440/) version specifier, such as `">=3.11"`. When HCLI selects a version to install, upgrade, or bundle, it skips versions whose `requiresPython` excludes the target Python version, so an older compatible version can install instead. HCLI also checks the active IDA Python environment before installing and stops with guidance if it is incompatible. When HCLI installs from a plugin repository that is not a plugin bundle, it detects IDA's Python version only when a candidate version declares `requiresPython`.
  - `.plugin.pythonDependencies` is a list of packages on PyPI that will be installed. Each entry must be a [PEP 508](https://peps.python.org/pep-0508/) requirement, such as `"pydantic>=2"`. HCLI rejects a plugin with an entry that is not, such as `--index-url=...`
  - `.plugin.keywords` is a list of terms to help users searching for plugins
  - `.plugin.idaVersions` is recommended. It is a version spec string such as `">=9.0"`. Comma-separated clauses must all match, so `">=9.0,<10"` excludes IDA 10 and later, and `">=9.0,!=9.3"` excludes IDA 9.3. An open upper bound such as `">=9.0"` also matches IDA releases that come after the plugin is published, so the plugin stays installable without a new release. HCLI does not distinguish service packs: `"==9.0"` also matches IDA 9.0 SP1. When the field is omitted, the plugin claims support for all IDA versions, which is almost always incorrect. A list of versions such as `["9.0", "9.1"]` is deprecated; HCLI converts it to the equivalent spec (`">=9.0,<=9.1"`) and `hcli plugin lint` prints that spec.
  - `.plugin.platforms` is recommended, defaults to all platforms. The possible values are: `windows-x86_64`, `windows-aarch64`, `linux-x86_64`, `linux-aarch64`, `macos-x86_64`, and `macos-aarch64`.
  - `.plugin.license` for the code license of your project
  - `.plugin.settings` is a list of descriptors of settings
  - `.plugin.configTemplates` lists config files that HCLI copies into `$IDAUSR/cfg`, where the user can edit them; see [Config Templates](#config-templates)
  - `.plugin.dependencies` declares companion plugins to install alongside this one; entries can be strings (`"dep-a"`) or objects (`{"plugin": "dep-a", "required": false}`) to mark optional dependencies
  - `.plugin.components` declares tightly-coupled sub-plugins bundled inside the same archive (e.g., `["helper-a", "helper-b"]`)

If there's a problem with the `ida-plugin.json` file, then the plugin is invalid and won't work with the repo.
Unfortunately even things like trailing commas will break strict JSON parsers like the one used by HCLI.
So, you can use `hcli plugin lint /path/to/plugin[.zip]` to check for problems and suggestions.

!!! tip "Editor validation with JSON Schema"

    HCLI publishes a JSON Schema for `ida-plugin.json` at
    [`https://hcli.docs.hex-rays.com/schemas/ida-plugin.json`](https://hcli.docs.hex-rays.com/schemas/ida-plugin.json).

    Reference it from the top of your `ida-plugin.json` to get inline validation,
    autocompletion, and hover documentation in editors like VSCode:

    ```json
    {
      "$schema": "https://hcli.docs.hex-rays.com/schemas/ida-plugin.json",
      "IDAMetadataDescriptorVersion": 1,
      "plugin": { ... }
    }
    ```

    The schema is generated from the same Pydantic models HCLI uses to validate
    plugins, so editor warnings match what `hcli plugin lint` will report.


### Shared Settings

HCLI is aware of settings that plugins declare in `ida-plugin.json` and prompts users for their value
during installation. The answers, including answers equal to the default, are written into `ida-config.json`.
A setting that already has a value there is not prompted again when the plugin is reinstalled or upgraded;
use `hcli plugin config <plugin> setup` to change it. The settings can be queried at plugin runtime
using the [ida-settings](https://pypi.org/project/ida-settings/) (v3) Python package:

```py
import ida_settings

api_key = ida_settings.get_current_plugin_setting("openai_key")
```

Plugin authors are encouraged to adopt this configuration system, as it provides a centralized way to manage edits from both the CLI and (eventually) the GUI, users don't have to manually edit source code/config files,
and the data can be easily exported/imported.

!!! note "Coming Soon"

      The associated IDA plugin `ida-settings-editor` that lets users configure plugin settings within IDA is not yet available. We plan to introduce it in a future release.

#### Setting Fields

Each setting in the `settings` array supports the following fields:

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `key` | string | yes | Unique code-level identifier (e.g., `"api_key"`) |
| `type` | string | yes | Either `"string"` or `"boolean"` |
| `required` | boolean | yes | Whether the setting must be provided |
| `default` | string/boolean | no | Default value when not configured |
| `name` | string | yes | Human-readable name (e.g., `"OpenAI API key"`) |
| `documentation` | string | no | Human-readable explanation |
| `validation_pattern` | string | no | Regex pattern for string validation |
| `choices` | array | no | List of acceptable string values |
| `prompt` | boolean | no | Whether to prompt during installation (default: `true`) |

Setting `"prompt": false` is useful for advanced or niche settings that have sensible defaults and shouldn't clutter the installation experience. These settings can still be configured later via `hcli plugin config`.

Example settings configuration:

```json
{
  "settings": [
    {
      "key": "api_key",
      "type": "string",
      "required": true,
      "name": "API Key",
      "documentation": "Your API key from https://example.com/keys"
    },
    {
      "key": "cache_size",
      "type": "string",
      "required": false,
      "default": "100",
      "name": "Cache Size",
      "documentation": "Maximum number of cached items",
      "prompt": false
    }
  ]
}
```


### Config Templates

IDA looks for user config files in `$IDAUSR/cfg` and not in plugin directories. `getsysfile(buf, n, file, CFG_SUBDIR)` searches each `$IDAUSR/cfg` and then `$IDADIR/cfg`, and returns the first match. `read_config_file(file)` reads every match and applies each file on top of the previous one. A file that the user edits inside `$IDAUSR/plugins/<name>/` is also lost at the next upgrade, because HCLI replaces the plugin directory.

Declare these files in `configTemplates`. HCLI copies each template from the plugin archive to its destination in `$IDAUSR/cfg`, where IDA finds it and the user can edit it:

```json
"configTemplates": [
  {"source": "defaults/deobfuscator.cfg", "destination": "$IDAUSR/cfg/deobfuscator.cfg"},
  {"source": "defaults/patterns.txt", "destination": "$IDAUSR/cfg/deobfuscator/patterns.txt"}
]
```

`source` is relative to the `ida-plugin.json` and must name a file in the archive. `destination` starts with the literal `$IDAUSR/cfg/`, followed by `<plugin>.<suffix>` for one file or `<plugin>/<path>` for a file in a subdirectory. `<plugin>` is the name of the plugin, in any case. A component can also use the name of its suite. HCLI replaces `$IDAUSR` with the IDA user directory and expands no other variable. The destination must be ASCII and use `/` as the separator. It must not contain `.`, `..`, empty components, or names and characters that Windows does not allow. `<plugin>.<suffix>` must not use the name of a file that IDA ships in `$IDADIR/cfg`, such as `ida` or `golang`, and `<plugin>/` must not be `ghidra_patterns/`, because IDA would read the copy instead of its own file. These rules stop a manifest from writing to IDA's own config files, such as `ida.cfg` and `hexrays.cfg`, to the files of other plugins, or to paths outside `$IDAUSR/cfg`. `hcli plugin lint` checks them.

HCLI finds user edits when it compares the copy with the template in the installed plugin directory. At install, HCLI writes each missing copy and keeps an existing file that differs. At upgrade, it writes each missing copy again, replaces a copy that the user did not edit, and keeps an edited copy. When the template of an edited copy changed, HCLI warns and gives the path of the new template. HCLI also deletes an unedited copy of a template that the new version no longer declares. At uninstall, HCLI deletes the copies that the user did not edit and keeps the others. HCLI does not touch a destination that is a symlink.

The copy is optional. Older versions of HCLI and manual installs do not create it, and the user can delete it. When the file is missing, the plugin must use its own defaults.

Both IDA functions accept a filename with a subdirectory, for example `getsysfile(buf, sizeof(buf), "deobfuscator/patterns.txt", CFG_SUBDIR)`. In a file under `cfg/<plugin>/`, `#include` is relative to that subdirectory. Use the template style that matches the function that the plugin calls:

- With `getsysfile`, the plugin reads only the user's copy, so the template is a complete file. After a user edits one line, the copy keeps the old values of all other lines at the next upgrade.
- With `read_config_file`, the plugin first sets its defaults, for example from values built into the binary or with `read_config` on a file in the plugin directory. Then it calls `read_config_file("deobfuscator")` to apply the user's copy on top. The template contains the defaults as comments, so the user removes the comment marker only from the lines to change. New defaults then apply to all other lines after an upgrade.


### Plugin Dependencies

A plugin can declare other plugins as loose dependencies via the `dependencies` field. Each entry is either a string (a plugin reference: bare name, name with version pin, or name with host URL) or an object with a `plugin` field and an optional `required` flag. String entries are required by default.

```json
{
  "plugin": {
    "dependencies": [
      "go-runtime-detector",
      "go-string-extractor==1.2.0",
      "helper@https://github.com/org/repo",
      {"plugin": "nice-to-have", "required": false}
    ]
  }
}
```

When a user installs or upgrades a plugin that declares dependencies, HCLI resolves each one across all configured repositories and installs it as an independent top-level plugin. The dependencies of the plugin's components count too. Dependencies are resolved recursively: if a dependency itself declares further dependencies, those are installed too. HCLI selects the newest version of each plugin that the current installation supports and whose required dependencies can also be resolved, so it can select an older version of the plugin or of a dependency. Dependencies that are already installed and satisfy the spec are skipped. If a pinned dependency is installed at a lower version, it is upgraded automatically; a higher installed version is not downgraded. A dependency on the name of an installed plugin resolves only from the host of the installed plugin.

HCLI resolves all dependencies before it writes any file. When a required dependency cannot be resolved, the install or upgrade fails and nothing changes. When an optional dependency (`"required": false`) cannot be resolved, or one of its own required dependencies cannot be resolved, HCLI logs the reason and skips it. HCLI then installs the plugin, and after it the dependencies, each one before the dependencies that need it. When a required dependency fails to install during a fresh install, HCLI stops and rolls back the parent plugin. During an upgrade the plugin files are already at the new version and cannot be cheaply reversed, so dependency failures are reported but do not roll back the upgrade. When an optional dependency fails to install, HCLI logs the failure and continues with the remaining dependencies.

If a bare dependency name matches plugins from different repository hosts, installation fails with an ambiguity error. The error gives an install command for each candidate. A user can install one of them first, because an installed plugin satisfies a dependency on its name. A bare name that is unique today stops working when a plugin with the same name comes from a different host, for example a fork. Use the `name@host` format (e.g. `helper@https://github.com/org/repo`) to pin a dependency to its source repository. `hcli plugin lint` looks up each bare dependency name in the configured plugin repositories, or in the repository given with `--repo`, and recommends its `name@host` form. When the name matches plugins from more than one host, the lint fails and lists the choices. When the lint does not find the name or cannot reach the repositories, the recommendation shows `name@<host>`.

Dependencies are not bundled inside the declaring plugin's archive. Each dependency is its own plugin with its own `ida-plugin.json` and its own archive in the repository.

### Plugin Suites (Components)

When several plugins are tightly coupled and must share a single lifecycle, a plugin can declare them as components via the `components` field. Unlike loose dependencies, components are bundled inside the same archive as the declaring plugin (the "suite root"). They are always installed and removed with the suite.

```json
{
  "plugin": {
    "name": "go-analysis-suite",
    "version": "2.0.0",
    "entryPoint": "go_suite.py",
    "components": ["go-runtime-detector", "go-string-extractor"],
    "urls": { "repository": "https://github.com/example/go-suite" },
    "authors": [{ "name": "Jane Doe" }]
  }
}
```

Each component is a subdirectory that contains its own `ida-plugin.json`. The directory name must match the component's `plugin.name`. Components can themselves declare further components, up to a nesting depth of 10.

```
go-analysis-suite.zip
└── go-analysis-suite/
    ├── ida-plugin.json          (name: go-analysis-suite, components: [...])
    ├── go_suite.py
    ├── go-runtime-detector/
    │   ├── ida-plugin.json      (name: go-runtime-detector)
    │   └── detector.py
    └── go-string-extractor/
        ├── ida-plugin.json      (name: go-string-extractor)
        └── extractor.py
```

HCLI installs the entire suite directory into `$IDAUSR/plugins/<suite-name>/`. Component subdirectories are extracted alongside the root plugin's files. Because `hcli plugin status` only scans one level deep, components are hidden from the top-level listing unless `--show-components` is passed.

Component names must not collide with any installed top-level plugin or with components of other installed suites. HCLI checks for collisions before installing. Uninstalling a component individually is not allowed; uninstall the suite root instead.

Version pins (`==`) and host qualifiers (`@`) are not valid in `components` entries since the components are always bundled in the same archive.

Components can declare their own `pythonDependencies`. When a suite is installed, HCLI collects dependencies from the root and every component at every nesting depth, then installs them together. The `hcli plugin dependencies install` command also covers component dependencies.

Components can declare their own `settings`. During install, HCLI prompts for (or accepts via `--config`) settings declared by any component. To pass a setting on the command line, prefix the key with the component or dependency name: `--config component-name.key=value` or `--config dependency-name.key=value`. Keys without a prefix target the root plugin.

Component settings are stored in `ida-config.json` keyed by the component's own name. At runtime inside IDA, `get_current_plugin()` returns the component name when called from component code, so `get_current_plugin_setting()` reads the correct section. After install, `hcli plugin config <component-name>` manages component settings.

### Source Archives and Binary Archives

For many pure-Python IDA plugins, source archives are often sufficient.
This means you don't have to create any GitHub Actions workflows; you just have to tag your releases in GitHub.

If you distribute your pure-Python IDA plugin via PyPI, [like IPyIDA does](https://github.com/eset/ipyida),
then the plugin directory in your source archive becomes very simple.
You can put the following content in a subdirectory of the project (preferred), or publish a separate repository for the metadata:


```
.
├── ida-plugin.json
└── entry_stub.py
```

With `ida-plugin.json`:

```json
{
  "$schema": "https://hcli.docs.hex-rays.com/schemas/ida-plugin.json",
  "IDAMetadataDescriptorVersion": 1,
  "plugin": {
    "name": "plugin1",
    "entryPoint": "entry_stub.py",
    "version": "1.0",
    "idaVersions": ">=9.0",
    "pythonDependencies": ["ida-plugin1==1.0"],
    "urls": {
      "repository": "https://github.com/foo/bar"
    },
    "authors": [{
      "email": "user@example.com"
    }]
  }
}
```

And the entry stub:


```py
from ida_plugin1.ida_plugin import PLUGIN_ENTRY
```

### "Fat" Binary Plugin Archives

Plugin archives can contain multiple compiled versions of a plugin, e.g., `foo-plugin.so` and `foo-plugin.dylib`.
In this case, the entry point must specify the bare path to the plugin, e.g., `foo-plugin`, and IDA will append the appropriate extension based on the platform.
You don't have to support all platforms. It's acceptable to publish multiple "thin" archives, one for each platform; however, "fat" archives are convenient.

The file extensions must be exactly:

  - `.dll` - Windows x86-64
  - `.so` - Linux 86-64
  - `_x86_64.dylib` - macOS x86_64 (not yet supported by IDA)
  - `_aarch64.dylib` - macOS aarch64 (not yet supported by IDA)
  - `.dylib` - macOS Universal Binary, only if Intel/ARM dylibs aren't present. (note: you must use this for macOS currently)

If your plugin runs a bundled program or script, set its execute bit before you create the archive.
On Linux and macOS, HCLI keeps the execute bit that the archive records.
`git archive`, and `zip` on Linux or macOS, record it.
Archives created on Windows don't, so their files install without execute permission.


Remember, plugin names must be unique within a plugin archive, which means:

Allowed:
```
root/
  plugin/
    ida-plugin.json (name: foo-plugin)
    foo-plugin.so
    foo-plugin.dylib
    foo-plugin.dll
```

Disallowed:
```
root/
  plugin-linux/
    ida-plugin.json (name: foo-plugin)
    foo-plugin.so
  plugin-windows/
    ida-plugin.json (name: foo-plugin)  <-- name collides!
    foo-plugin.dll
```

### (uncommon) Multi-Plugin Archives

Because the `ida-plugin.json` file marks the root of a plugin within the archive, an archive can contain multiple plugins:

```
plugins.zip
├── plugin1
│   ├── plugin1.py
│   └── ida-plugin.json
└── plugin2
    ├── plugin2.py
    └── ida-plugin.json
```

If one of the plugins declares the others as `components`, HCLI treats the archive as a plugin suite and installs from the root manifest (see [Plugin Suites](#plugin-suites-components)). If none of the manifests reference each other, the archive contains unrelated plugins, which is unusual but supported.

Plugin archives can also be collected into a [plugin bundle](./plugin-bundle-spec.md) for offline installation on air-gapped machines.

