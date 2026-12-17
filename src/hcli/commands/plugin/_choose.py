"""Choice between the plugins that an ambiguous plugin name matches."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass

import questionary

from hcli.lib.console import console
from hcli.lib.constants import cli
from hcli.lib.ida.plugin import parse_plugin_version
from hcli.lib.ida.plugin.reference import PluginReference, format_qualified_plugin_reference, normalize_plugin_host
from hcli.lib.ida.plugin.repo import BasePluginRepo, Plugin, get_latest_plugin_metadata
from hcli.lib.ida.plugin.repo.aggregate import AggregatePluginRepo
from hcli.lib.ida.plugin.resolve import AmbiguousRequirementError
from hcli.lib.util.io import get_hcli_display_command

from ._listing import format_install_reference

DESCRIPTION_WIDTH = 60


@dataclass(frozen=True)
class PluginChoice:
    """One plugin that an ambiguous name matches.

    Attributes:
        reference: the qualified reference, with the version spec and repository prefix of the candidate.
        repo: the configured repository that lists the plugin, or None when it is not known.
        version: the newest version of the plugin, or None when no repository lists it.
    """

    reference: PluginReference
    repo: str | None
    version: str | None
    description: str | None


def get_repo_rank(repo: str | None, default_repo: str | None, repositories: Sequence[str]) -> int:
    """The default repository first, then the configured repositories in order, then an unknown one."""
    if repo is not None and repo == default_repo:
        return 0
    if repo is not None and repo in repositories:
        return 1 + list(repositories).index(repo)
    return 1 + len(repositories)


def get_plugin_choices(
    candidates: Sequence[PluginReference],
    plugins: Sequence[tuple[Plugin, str | None]],
    default_repo: str | None = None,
    repositories: Sequence[str] = (),
) -> list[PluginChoice]:
    """Describe each candidate with the plugins that list it, in the order that the chooser shows them.

    Candidates with the same host are one choice. A plugin that several repositories list takes the
    repository that comes first in the order, and the newest version of all of them.

    Args:
        plugins: each plugin with the name of the configured repository that lists it.
    """
    choices: dict[str, PluginChoice] = {}
    for candidate in candidates:
        host = normalize_plugin_host(candidate.host or "")
        if host in choices:
            continue
        listings = [
            (plugin, repo)
            for plugin, repo in plugins
            if plugin.name.lower() == candidate.name.lower() and normalize_plugin_host(plugin.host) == host
        ]
        if not listings:
            choices[host] = PluginChoice(reference=candidate, repo=None, version=None, description=None)
            continue
        repo = min((repo for _, repo in listings), key=lambda r: get_repo_rank(r, default_repo, repositories))
        newest = max(
            (plugin for plugin, _ in listings),
            key=lambda p: max(parse_plugin_version(version) for version in p.versions),
        )
        metadata = get_latest_plugin_metadata(newest)
        choices[host] = PluginChoice(
            reference=candidate,
            repo=repo,
            version=metadata.plugin.version,
            description=metadata.plugin.description,
        )
    return sorted(
        choices.values(),
        key=lambda choice: (
            get_repo_rank(choice.repo, default_repo, repositories),
            normalize_plugin_host(choice.reference.host or ""),
        ),
    )


def get_repo_plugin_choices(
    candidates: Sequence[PluginReference], plugin_repo: BasePluginRepo, default_repo: str | None
) -> list[PluginChoice]:
    """Describe each candidate with the plugins that a repository lists, in the order that the chooser shows them.

    Only an `AggregatePluginRepo` knows the configured repository of each plugin. The choices of another
    repository have no repository and are sorted by host.
    """
    if isinstance(plugin_repo, AggregatePluginRepo):
        plugins = [(plugin, plugin_repo.repo_of(plugin)) for plugin in plugin_repo.get_plugins()]
        return get_plugin_choices(candidates, plugins, default_repo, list(plugin_repo.repositories))
    return get_plugin_choices(candidates, [(plugin, None) for plugin in plugin_repo.get_plugins()])


def render_plugin_choice(choice: PluginChoice) -> str:
    """One line for the chooser: repository, `name@host`, newest version, and the start of the description."""
    parts = []
    if choice.repo:
        parts.append(f"{choice.repo}:")
    parts.append(f"{choice.reference.name}@{choice.reference.host}")
    if choice.version:
        parts.append(choice.version)
    label = " ".join(parts)
    if choice.description:
        description = " ".join(choice.description.split())
        if len(description) > DESCRIPTION_WIDTH:
            description = description[: DESCRIPTION_WIDTH - 1].rstrip() + "…"
        label += f" - {description}"
    return label


def choose_plugin_reference(name: str, choices: Sequence[PluginChoice]) -> PluginReference:
    """Ask the user which plugin an ambiguous name means, and print the qualified reference of the answer.

    Raises:
        SystemExit: when the user cancels the prompt.
    """
    question = questionary.select(
        f"'{name}' matches {len(choices)} plugins. Which one?",
        choices=[questionary.Choice(title=render_plugin_choice(choice), value=choice.reference) for choice in choices],
        style=cli.SELECT_STYLE,
    )
    try:
        reference: PluginReference = question.unsafe_ask()
    except KeyboardInterrupt:
        console.print("\n[yellow]Operation cancelled.[/yellow]")
        raise SystemExit(0)
    console.print(f"using {format_qualified_plugin_reference(reference)}", highlight=False)
    return reference


def render_ambiguous_dependency_error(
    error: AmbiguousRequirementError, plugin_repo: BasePluginRepo, default_repo: str | None
) -> None:
    """Print the error and an install command for each candidate.

    An installed plugin satisfies a dependency on its name, so the user can install one candidate and try again.
    A candidate outside the default repository gets the `repo/` prefix, because `plugin install` looks for a
    name without a prefix only in the default repository.
    """
    candidates = [PluginReference(name=name, version_spec="", host=host) for name, host in error.candidates]
    console.print(f"[red]Error[/red]: {error}")
    console.print("To use one of them, install it first, then try again:")
    for choice in get_repo_plugin_choices(candidates, plugin_repo, default_repo):
        reference = format_install_reference(
            f"{choice.reference.name}@{choice.reference.host}", choice.repo, default_repo
        )
        console.print(f"  {get_hcli_display_command()} plugin install {reference}", highlight=False)
