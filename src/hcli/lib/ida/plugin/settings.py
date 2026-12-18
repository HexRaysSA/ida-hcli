from __future__ import annotations

import inspect
import logging
from pathlib import Path
from typing import TYPE_CHECKING

from hcli.lib.ida import PluginConfig, get_ida_config, set_ida_config
from hcli.lib.ida.plugin import ChoiceValueError, PluginSettingDescriptor

if TYPE_CHECKING:
    from hcli.lib.ida.plugin import IDAMetadataDescriptor

from hcli.lib.ida.plugin.install import (
    find_installed_plugin,
    get_metadata_from_plugin_directory,
    get_plugin_directory,
    get_plugins_directory,
)

logger = logging.getLogger(__name__)


def _find_installed_component(plugin_name: str) -> tuple[Path, str] | None:
    """Search installed suites for a component at any nesting depth.

    Returns (component_dir, canonical_name) or None. Matching is
    case-insensitive, consistent with top-level plugin lookup.
    """
    from hcli.lib.ida.plugin.components import walk_component_tree_from_directory
    from hcli.lib.ida.plugin.install import get_installed_plugin_records

    wanted = plugin_name.lower()
    for record in get_installed_plugin_records():
        if not record.metadata.plugin.components:
            continue
        try:
            tree = walk_component_tree_from_directory(record.path)
        except ValueError:
            continue
        for comp_path, comp_meta in tree:
            if comp_meta.plugin.name.lower() == wanted:
                return comp_path, comp_meta.plugin.name
    return None


def resolve_plugin_name(plugin_name: str) -> str:
    """Return the canonical name of the installed plugin matching ``plugin_name``.

    Looks up top-level plugins first, then falls back to installed suite
    components so that ``hcli plugin config component-name`` works.

    Raises:
        PluginNotInstalledError: when no matching installed plugin exists.
    """
    from hcli.lib.ida.plugin.exceptions import PluginNotInstalledError

    try:
        return find_installed_plugin(plugin_name).name
    except PluginNotInstalledError:
        pass

    result = _find_installed_component(plugin_name)
    if result is not None:
        return result[1]

    raise PluginNotInstalledError(plugin_name)


def resolve_plugin_directory(plugin_name: str) -> Path:
    """Resolve plugin directory for a top-level or component plugin.

    For nested components (depth >= 2), returns the actual on-disk path
    rather than assuming the component is a direct child of the suite root.
    """
    from hcli.lib.ida.plugin.exceptions import PluginNotInstalledError

    try:
        return get_plugin_directory(find_installed_plugin(plugin_name).name)
    except PluginNotInstalledError:
        pass

    result = _find_installed_component(plugin_name)
    if result is not None:
        return result[0]

    raise PluginNotInstalledError(plugin_name)


def parse_setting_value(descriptor: PluginSettingDescriptor, string_value: str) -> str | bool:
    """Parse a string value to the appropriate type based on the setting descriptor.

    Args:
        descriptor: the setting descriptor
        string_value: the string value to parse

    Returns:
        The parsed value (str or bool)
    """
    if descriptor.type == "boolean":
        if string_value.lower() == "true":
            return True
        elif string_value.lower() == "false":
            return False
        else:
            raise ValueError(f"mismatching settings types: expected boolean ('true' or 'false'), got '{string_value}'")
    elif descriptor.type == "string":
        return string_value
    else:
        raise ValueError(f"unsupported setting type: {descriptor.type}")


def _write_setting(
    plugin_name: str,
    key: str,
    value: str | bool,
    metadata: IDAMetadataDescriptor,
) -> None:
    """Validate and persist a single setting to ida-config.json."""
    descr = metadata.plugin.get_setting(key)

    if (descr.type == "string" and not isinstance(value, str)) or (
        descr.type == "boolean" and not isinstance(value, bool)
    ):
        raise ValueError(f"mismatching settings types: {plugin_name}: {key}: {descr.type} vs {type(value).__name__}")

    try:
        descr.validate_value(value)
    except ChoiceValueError as e:
        choices_str = ", ".join(e.choices)
        raise ValueError(
            f"failed to validate setting value: {plugin_name}: {key}: '{value}' (must be one of: {choices_str})"
        ) from e
    except ValueError as e:
        raise ValueError(f"failed to validate setting value: {plugin_name}: {key}: '{value}'") from e

    config = get_ida_config()
    if plugin_name not in config.plugins:
        plugin_config = PluginConfig()
    else:
        plugin_config = config.plugins[plugin_name]

    if plugin_config.settings.get(key) == value:
        return

    plugin_config.settings[key] = value
    config.plugins[plugin_name] = plugin_config
    set_ida_config(config)


def set_plugin_setting(plugin_name: str, key: str, value: str | bool):
    plugin_name = resolve_plugin_name(plugin_name)
    plugin_path = resolve_plugin_directory(plugin_name)
    metadata = get_metadata_from_plugin_directory(plugin_path)
    _write_setting(plugin_name, key, value, metadata)


def get_plugin_setting(plugin_name: str, key: str) -> str | bool:
    plugin_name = resolve_plugin_name(plugin_name)
    plugin_path = resolve_plugin_directory(plugin_name)
    metadata = get_metadata_from_plugin_directory(plugin_path)
    descr = metadata.plugin.get_setting(key)

    config = get_ida_config()
    if plugin_name not in config.plugins:
        if descr.default is not None:
            return descr.default
        else:
            raise KeyError(f"plugin setting not found: {plugin_name}: {key}")

    plugin_config = config.plugins[plugin_name]
    if key not in plugin_config.settings:
        if descr.default is not None:
            return descr.default
        else:
            raise KeyError(f"plugin setting not found: {plugin_name}: {key}")

    value = plugin_config.settings[key]
    try:
        descr.validate_value(value)
    except ChoiceValueError as e:
        choices_str = ", ".join(e.choices)
        raise ValueError(
            f"failed to validate existing setting value: {plugin_name}: {key}: '{value}' (must be one of: {choices_str})"
        ) from e
    except ValueError as e:
        raise ValueError(f"failed to validate existing setting value: {plugin_name}: {key}: '{value}'") from e

    return value


def del_plugin_setting(plugin_name: str, key: str):
    plugin_name = resolve_plugin_name(plugin_name)
    plugin_path = resolve_plugin_directory(plugin_name)
    metadata = get_metadata_from_plugin_directory(plugin_path)
    descr = metadata.plugin.get_setting(key)

    if descr.required and not descr.default:
        raise ValueError(f"cannot delete required setting without default: {plugin_name}: {key}")

    config = get_ida_config()
    if plugin_name not in config.plugins:
        raise KeyError(f"plugin setting not found: {plugin_name}: {key}")

    plugin_config = config.plugins[plugin_name]
    if key not in plugin_config.settings:
        raise KeyError(f"plugin setting not found: {plugin_name}: {key}")

    del plugin_config.settings[key]
    config.plugins[plugin_name] = plugin_config

    set_ida_config(config)


def has_plugin_setting(plugin_name: str, key: str) -> bool:
    """Check if a plugin setting is explicitly set.

    Args:
        plugin_name: the plugin name
        key: the setting key

    Returns: True if the setting is explicitly set, False otherwise
    """
    plugin_name = resolve_plugin_name(plugin_name)
    plugin_path = resolve_plugin_directory(plugin_name)
    metadata = get_metadata_from_plugin_directory(plugin_path)
    metadata.plugin.get_setting(key)

    config = get_ida_config()
    if plugin_name not in config.plugins:
        return False

    plugin_config = config.plugins[plugin_name]
    return key in plugin_config.settings


def set_setting_for_metadata(
    plugin_name: str,
    key: str,
    value: str | bool,
    metadata: IDAMetadataDescriptor,
):
    """Set a setting given pre-loaded metadata.

    Does not perform installed-plugin lookup. Used during install when the
    target may be a component not yet discoverable as a top-level plugin.
    """
    _write_setting(plugin_name, key, value, metadata)


def apply_resolved_settings(
    plugin_name: str,
    metadata: IDAMetadataDescriptor,
    settings: dict[str, str],
) -> bool:
    """Apply pre-resolved settings to IDA config without interactive prompts.

    Each value is parsed according to the setting descriptor's type, validated,
    and written. Values equal to the default are written too, so that they
    replace any stored value and a later install does not prompt for them
    again. Returns False on any validation failure.
    """
    for key, value_str in settings.items():
        try:
            descr = metadata.plugin.get_setting(key)
            parsed_value = parse_setting_value(descr, value_str)
            descr.validate_value(parsed_value)
            _write_setting(plugin_name, key, parsed_value, metadata)
        except (KeyError, ValueError):
            return False
    return True


def get_settings_to_prompt(
    settings: list[PluginSettingDescriptor],
    existing_values: dict[str, str | bool],
) -> list[PluginSettingDescriptor]:
    """Select the settings to ask about during install.

    Settings with ``prompt=False`` use their default. Settings with a stored
    value keep it; ``hcli plugin config <plugin> setup`` changes them.
    """
    return [s for s in settings if s.prompt and s.key not in existing_values]


def has_setting_in_config(plugin_name: str, key: str) -> bool:
    """Check if a setting value exists in ida-config.json.

    Does not validate against installed plugins or setting descriptors.
    """
    config = get_ida_config()
    if plugin_name not in config.plugins:
        return False
    return key in config.plugins[plugin_name].settings


def get_current_plugin() -> str:
    """Get the plugin name by walking the call stack.

    This must only be called from IDA Pro plugins, or it will raise RuntimeError.

    Returns:
        The plugin name extracted from the first plugin module found in the call stack.

    Raises:
        RuntimeError: If called from outside a plugin module (i.e., no frame on the
            call stack has a file path within $IDAUSR/plugins/).
    """
    # To determine the current plugin, we walk the call stack searching for
    # modules with file paths within the plugins directory ($IDAUSR/plugins/).
    # When found, we read the plugin's ida-plugin.json to get the canonical name.
    frame = inspect.currentframe()
    if frame is None:
        raise RuntimeError("failed to get current frame")

    try:
        # Compare against both the symlink-preserving and resolved forms of the
        # plugins directory. This lets editable installs that symlink the plugin
        # directory into $IDAUSR/plugins/ work: Python's frame `co_filename` is
        # whatever path was used to import (the symlink), while `Path.resolve()`
        # follows symlinks. We try every combination so either layout matches.
        plugins_path = get_plugins_directory()
        plugin_root_candidates = {plugins_path, plugins_path.resolve()}

        current_frame = frame.f_back
        while current_frame is not None:
            logger.debug("inspecting frame: %s", current_frame)
            module_filename = current_frame.f_code.co_filename
            module_path = Path(module_filename)
            module_path_candidates = (module_path, module_path.resolve())

            module_relative_path = None
            for mp in module_path_candidates:
                for pp in plugin_root_candidates:
                    try:
                        module_relative_path = mp.relative_to(pp)
                    except ValueError:
                        continue
                    break
                if module_relative_path is not None:
                    break

            if module_relative_path is None:
                current_frame = current_frame.f_back
                continue

            plugin_directory_name = module_relative_path.parts[0]
            plugin_directory = plugins_path / plugin_directory_name
            metadata = get_metadata_from_plugin_directory(plugin_directory)

            current_dir = plugin_directory
            current_name = metadata.plugin.name
            for part in module_relative_path.parts[1:]:
                candidate = current_dir / part
                candidate_manifest = candidate / "ida-plugin.json"
                if not candidate_manifest.exists():
                    break
                try:
                    sub_metadata = get_metadata_from_plugin_directory(candidate)
                except ValueError:
                    break
                current_dir = candidate
                current_name = sub_metadata.plugin.name

            logger.debug("found plugin by path: %s %s", module_filename, current_name)
            return current_name

        raise RuntimeError("get_current_plugin() must be called from within a plugin module")
    finally:
        del frame


def get_current_plugin_setting(key: str) -> str | bool:
    plugin = get_current_plugin()
    return get_plugin_setting(plugin, key)


def set_current_plugin_setting(key: str, value: str | bool):
    plugin = get_current_plugin()
    return set_plugin_setting(plugin, key, value)


def del_current_plugin_setting(key: str):
    plugin = get_current_plugin()
    return del_plugin_setting(plugin, key)


def has_current_plugin_setting(key: str) -> bool:
    plugin = get_current_plugin()
    return has_plugin_setting(plugin, key)


def list_current_plugin_settings() -> list[PluginSettingDescriptor]:
    """List all setting descriptors for the current plugin.

    This must only be called from IDA Pro plugins, or it will raise RuntimeError.

    Returns:
        List of PluginSettingDescriptor instances defined for the current plugin.
    """
    plugin = get_current_plugin()
    plugin_path = resolve_plugin_directory(plugin)
    metadata = get_metadata_from_plugin_directory(plugin_path)
    return metadata.plugin.settings
