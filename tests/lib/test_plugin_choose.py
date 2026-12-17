"""Tests for the entries of the chooser for an ambiguous plugin name."""

from __future__ import annotations

import io
import json
import zipfile

from hcli.commands.plugin._choose import PluginChoice, get_plugin_choices, render_plugin_choice
from hcli.lib.ida.plugin.reference import PluginReference
from hcli.lib.ida.plugin.repo import Plugin, PluginArchiveIndex


def _get_plugin(name: str, host: str, versions: dict[str, str]) -> Plugin:
    """Index one plugin with a description for each version."""
    index = PluginArchiveIndex()
    for version, description in versions.items():
        metadata = {
            "IDAMetadataDescriptorVersion": 1,
            "plugin": {
                "name": name,
                "version": version,
                "entryPoint": f"{name}.py",
                "description": description,
                "urls": {"repository": host},
                "authors": [{"name": "Test", "email": "test@example.com"}],
            },
        }
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as zf:
            zf.writestr(f"{name}/ida-plugin.json", json.dumps(metadata))
            zf.writestr(f"{name}/{name}.py", "# plugin")
        index.index_plugin_archive(buf.getvalue(), f"https://example.com/{host.rsplit('/', 2)[-2]}-{version}.zip")
    [plugin] = index.get_plugins()
    return plugin


def _ref(host: str, version_spec: str = "", repo: str | None = None) -> PluginReference:
    return PluginReference(name="shared", version_spec=version_spec, host=host, repo=repo)


def test_choices_list_default_repository_first_then_configured_order_then_host():
    hosts = {key: f"https://github.com/{key}/shared" for key in ("org-0", "org-a", "org-b", "org-c", "org-z")}
    plugins = [
        (_get_plugin("shared", hosts["org-c"], {"1.0.0": "c"}), "community"),
        (_get_plugin("shared", hosts["org-0"], {"1.0.0": "0"}), None),
        (_get_plugin("shared", hosts["org-b"], {"1.0.0": "b"}), "extra"),
        (_get_plugin("shared", hosts["org-a"], {"1.0.0": "a"}), "community"),
        (_get_plugin("shared", hosts["org-z"], {"1.0.0": "z"}), "main"),
    ]
    candidates = [_ref(host) for host in hosts.values()]

    choices = get_plugin_choices(candidates, plugins, default_repo="main", repositories=["community", "main", "extra"])

    assert [(choice.repo, choice.reference.host) for choice in choices] == [
        ("main", hosts["org-z"]),
        ("community", hosts["org-a"]),
        ("community", hosts["org-c"]),
        ("extra", hosts["org-b"]),
        (None, hosts["org-0"]),
    ]


def test_choice_for_a_plugin_in_two_repositories_uses_the_first_repository_and_the_newest_version():
    host = "https://github.com/org-a/shared"
    plugins = [
        (_get_plugin("shared", host, {"1.0.0": "old"}), "main"),
        (_get_plugin("shared", host, {"1.0.0": "old", "2.0.0": "new"}), "community"),
    ]

    choices = get_plugin_choices([_ref(host), _ref(host)], plugins, default_repo="main", repositories=["main"])

    assert choices == [PluginChoice(reference=_ref(host), repo="main", version="2.0.0", description="new")]


def test_choice_keeps_the_version_spec_and_repository_prefix_of_the_candidate():
    host = "https://github.com/org-a/shared"
    candidate = _ref(host, version_spec="==1.0.0", repo="community")

    [choice] = get_plugin_choices([candidate], [(_get_plugin("shared", host, {"1.0.0": "a"}), "community")])

    assert choice.reference == candidate


def test_choice_label_shows_repository_reference_version_and_a_short_description():
    host = "https://github.com/org-a/shared"
    description = "first line\nsecond line " + "x" * 200
    choice = PluginChoice(
        reference=_ref(host, version_spec="==2.0.0"), repo="main", version="2.0.0", description=description
    )

    label = render_plugin_choice(choice)

    assert "main" in label
    assert f"shared@{host}" in label
    assert "==2.0.0" not in label
    assert "2.0.0" in label
    assert "first line second line" in label
    assert "\n" not in label
    assert len(label) < len(f"shared@{host}") + 100
