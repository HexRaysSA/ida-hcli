"""Plugin search command."""

from __future__ import annotations

import itertools
import logging
from collections.abc import Callable, Mapping, Sequence
from typing import Any

import httpx
import rich.table
import rich_click as click
import semantic_version
from pydantic import BaseModel, Field, ValidationError

from hcli.env import ENV
from hcli.lib.console import console, print_json
from hcli.lib.ida import (
    COMMUNITY_REPO_NAME,
    FailedToDetectIDAVersion,
    MissingCurrentInstallationDirectory,
    explain_failed_to_detect_ida_version,
    explain_missing_current_installation_directory,
    find_current_ida_platform,
    find_current_ida_version,
)
from hcli.lib.ida.plugin import (
    ALL_IDA_VERSIONS_SPEC,
    ALL_PLATFORMS,
    IDAMetadataDescriptor,
    Platform,
    parse_plugin_version,
)
from hcli.lib.ida.plugin.download_stats import fetch_plugin_download_stats
from hcli.lib.ida.plugin.exceptions import AmbiguousPluginReferenceError
from hcli.lib.ida.plugin.install import InstalledPluginRecord, find_installed_plugin_in, get_installed_plugin_records
from hcli.lib.ida.plugin.reference import (
    PluginReference,
    format_qualified_plugin_reference,
    normalize_plugin_host,
    parse_plugin_reference,
)
from hcli.lib.ida.plugin.repo import (
    BasePluginRepo,
    Plugin,
    PluginArchiveLocation,
    get_latest_compatible_plugin_metadata,
    get_latest_plugin_metadata,
    get_plugin_by_name,
    is_compatible_plugin,
    is_compatible_plugin_version,
)
from hcli.lib.ida.plugin.repo.aggregate import AggregatePluginRepo
from hcli.lib.ida.plugin.repo.scoped import ScopedPluginRepo

from ._choose import get_plugin_choices, get_repo_rank
from ._listing import format_install_reference, get_repository_group_sort_key, render_plugin_label

logger = logging.getLogger(__name__)


class VersionEntry(BaseModel):
    version: str
    compatible: bool
    currently_installed: bool
    upgradable: bool


class DownloadLocationEntry(BaseModel):
    ida_versions: str
    platforms: str
    url: str


class PluginNameQueryResult(BaseModel):
    plugin: dict[str, Any]
    installed_version: str | None
    versions: list[VersionEntry]
    # Which configured repository served this plugin; see KeywordMatchEntry.repo.
    repo: str | None = None
    # The repository URL the query was qualified with, if any. Search queries
    # each plugin of a colliding bare name with its URL, and its install hint
    # needs it too. Not reported: the plugin metadata already carries its
    # repository URL.
    host: str | None = Field(default=None, exclude=True)


class PluginExactVersionQueryResult(BaseModel):
    plugin: dict[str, Any]
    download_locations: list[DownloadLocationEntry]
    repo: str | None = None
    host: str | None = Field(default=None, exclude=True)


class PluginVersionRangeQueryResult(BaseModel):
    plugin: dict[str, Any]
    installed_version: str | None
    versions: list[VersionEntry]
    repo: str | None = None
    host: str | None = Field(default=None, exclude=True)


class KeywordMatchEntry(BaseModel):
    name: str
    version: str
    repository: str | None
    # Which configured repository served this plugin. None under --repo, where
    # there is only one and naming it would be noise.
    repo: str | None = None
    compatible: bool
    installed: bool
    installed_version: str | None
    upgradable: bool
    # None when the count is not known, such as for a private plugin.
    recent_downloads: int | None = None


class KeywordQueryResult(BaseModel):
    query: str | None
    results: list[KeywordMatchEntry]
    # What to know about the repositories consulted: one unreachable, or one
    # that served plugins it is not entitled to. Additive: empty means the
    # results are the whole picture.
    repository_notes: list[str] = Field(default_factory=list)


def no_repo(plugin: Plugin) -> str | None:
    """repo_of for a single repository (--repo), where naming it would be noise."""
    return None


class AmbiguityErrorResult(BaseModel):
    error: str
    name: str
    candidates: list[str]


def does_plugin_match_query(query: str, plugin: Plugin) -> bool:
    if not query:
        return True

    query = query.lower()

    if query in plugin.name.lower():
        return True

    for locations in plugin.versions.values():
        for location in locations:
            md = location.metadata.plugin
            for category in md.categories:
                if query in category.lower():
                    return True

            for keyword in md.keywords:
                if query in keyword.lower():
                    return True

            if md.description and query in md.description.lower():
                return True

            for author in md.authors:
                if not author.name:
                    continue

                if query in author.name.lower():
                    return True

            for maintainer in md.maintainers:
                if not maintainer.name:
                    continue

                if query in maintainer.name.lower():
                    return True

    return False


def find_installed_matching(
    plugin: Plugin,
    installed_records: list[InstalledPluginRecord],
) -> InstalledPluginRecord | None:
    """Look up the installed record for this *specific* repository plugin.

    Matches on both bare name and normalized host so a same-name plugin from a
    different repository does not register as installed.
    """
    return find_installed_plugin_in(installed_records, plugin.name, host=plugin.host)


def collect_ambiguity_error(err: AmbiguousPluginReferenceError) -> AmbiguityErrorResult:
    return AmbiguityErrorResult(
        error="ambiguous plugin reference",
        name=err.name,
        candidates=[format_qualified_plugin_reference(ref) for ref in err.candidate_refs],
    )


def collect_plugin_metadata(metadata: IDAMetadataDescriptor) -> dict[str, Any]:
    metadata_dict = metadata.plugin.model_dump(mode="json")
    del metadata_dict["platforms"]
    metadata_dict["idaVersions"] = render_ida_versions(metadata_dict["idaVersions"])
    return metadata_dict


def render_plugin_metadata_text(plugin: dict[str, Any]) -> None:
    for key, value in sorted(plugin.items()):
        console.print(f"{key}: {value}")
    console.print()


def collect_version_entries(
    plugin: Plugin,
    versions: Sequence[str],
    current_version: str,
    current_platform: str,
    installed_records: list[InstalledPluginRecord],
) -> tuple[list[VersionEntry], str | None]:
    """Build per-version compatibility/install status entries for `plugin`.

    Returns (entries, installed_version), where installed_version is the
    version string currently installed, or None if this specific repository
    plugin (name+host) isn't installed.
    """
    installed_record = find_installed_matching(plugin, installed_records)
    existing_version = None
    if installed_record is not None:
        existing_version = parse_plugin_version(installed_record.version)

    entries: list[VersionEntry] = []
    for version in versions:
        locations = plugin.versions[version]
        metadata = locations[0].metadata
        is_compatible = is_compatible_plugin_version(locations, current_platform, current_version)

        currently_installed = False
        upgradable = False
        if installed_record is not None and existing_version is not None:
            if parse_plugin_version(metadata.plugin.version) == existing_version:
                currently_installed = True
            if parse_plugin_version(metadata.plugin.version) > existing_version and is_compatible:
                upgradable = True

        entries.append(
            VersionEntry(
                version=version,
                compatible=is_compatible,
                currently_installed=currently_installed,
                upgradable=upgradable,
            ),
        )

    return entries, (installed_record.version if installed_record is not None else None)


def render_plugin_versions_text(entries: list[VersionEntry], installed_version: str | None, title: str) -> None:
    table = rich.table.Table(show_header=False, box=None)
    table.add_column("version", style="default")
    table.add_column("status")

    for entry in entries:
        status = ""
        # An installed version takes precedence: never show "incompatible" for
        # an old/uninstalled version once something is installed, mirroring
        # what a user cares about (their own upgrade path, not every release).
        if installed_version is not None:
            if entry.currently_installed:
                status = "[green]currently installed[/green]"
            elif entry.upgradable:
                status = f"[yellow]upgradable[/yellow] from {installed_version}"
        elif not entry.compatible:
            status = "[grey69]incompatible[/grey69]"
        table.add_row(entry.version, status)

    console.print(title)
    console.print(table)


def render_install_hint(
    name: str,
    repo: str | None,
    default_repo: str | None,
    version_spec: str = "",
    host: str | None = None,
) -> None:
    """Show the exact install command.

    A plugin outside the default repository needs its "repo/" prefix, and one
    the user picked out by repository URL needs that "@host" suffix too.
    """
    reference = format_install_reference(name, repo, default_repo) + version_spec
    if host:
        reference += f"@{host}"
    console.print()
    console.print(f"[grey69]install with:[/grey69] hcli plugin install {reference}", highlight=False)


def get_matching_versions(plugin: Plugin, version_spec: str) -> list[str]:
    wanted_spec = semantic_version.SimpleSpec(version_spec)
    return [
        version
        for version, _ in sorted(plugin.versions.items(), key=lambda p: parse_plugin_version(p[0]), reverse=True)
        if parse_plugin_version(version) in wanted_spec
    ]


def get_all_versions_newest_first(plugin: Plugin) -> list[str]:
    return [
        version
        for version, _ in sorted(plugin.versions.items(), key=lambda p: parse_plugin_version(p[0]), reverse=True)
    ]


def collect_plugin_name_query_result(
    plugins: list[Plugin],
    ref: PluginReference,
    current_version: str,
    current_platform: str,
    installed_records: list[InstalledPluginRecord],
    repo_of: Callable[[Plugin], str | None] = no_repo,
) -> PluginNameQueryResult:
    plugin = get_plugin_by_name(plugins, ref.name, host=ref.host)
    entries, installed_version = collect_version_entries(
        plugin,
        get_all_versions_newest_first(plugin),
        current_version,
        current_platform,
        installed_records,
    )
    return PluginNameQueryResult(
        plugin=collect_plugin_metadata(get_latest_plugin_metadata(plugin)),
        installed_version=installed_version,
        versions=entries,
        repo=repo_of(plugin),
        host=ref.host,
    )


def render_versions_query_text(
    result: PluginNameQueryResult | PluginVersionRangeQueryResult,
    title: str,
    default_repo: str | None = None,
) -> None:
    render_plugin_metadata_text(result.plugin)
    render_plugin_versions_text(result.versions, result.installed_version, title)
    if any(entry.compatible for entry in result.versions):
        render_install_hint(result.plugin["name"], result.repo, default_repo, host=result.host)


def render_plugin_name_query_text(result: PluginNameQueryResult, default_repo: str | None = None) -> None:
    render_versions_query_text(result, "available versions:", default_repo)


def render_ida_versions(spec: str) -> str:
    if spec == ALL_IDA_VERSIONS_SPEC:
        return "all"
    return spec


def render_platforms(platforms: Sequence[Platform]) -> str:
    if frozenset(platforms) == ALL_PLATFORMS:
        return "all"

    return ", ".join(sorted(platforms))


def collect_download_locations(locations: list[PluginArchiveLocation]) -> list[DownloadLocationEntry]:
    return [
        DownloadLocationEntry(
            ida_versions=render_ida_versions(location.metadata.plugin.ida_version_spec),
            platforms=render_platforms(location.metadata.plugin.platforms),
            url=location.url,
        )
        for location in locations
    ]


def collect_plugin_exact_version_query_result(
    plugin: Plugin,
    version: str,
    repo: str | None = None,
    host: str | None = None,
) -> PluginExactVersionQueryResult:
    if version not in plugin.versions:
        raise KeyError(f"version {version} not found for plugin {plugin.name}")

    locations = plugin.versions[version]
    metadata = locations[0].metadata
    return PluginExactVersionQueryResult(
        plugin=collect_plugin_metadata(metadata),
        download_locations=collect_download_locations(locations),
        repo=repo,
        host=host,
    )


def render_plugin_exact_version_query_text(
    result: PluginExactVersionQueryResult,
    default_repo: str | None = None,
) -> None:
    render_plugin_metadata_text(result.plugin)

    table = rich.table.Table(show_header=False, box=None)
    table.add_column("IDA version spec", style="default")
    table.add_column("IDA platforms", style="default")
    table.add_column("URL")

    for location in result.download_locations:
        table.add_row(
            "IDA: " + location.ida_versions,
            "platforms: " + location.platforms,
            "URL: " + location.url,
        )

    console.print("download locations:")
    console.print(table)
    render_install_hint(
        result.plugin["name"],
        result.repo,
        default_repo,
        "==" + result.plugin["version"],
        host=result.host,
    )


def collect_plugin_version_range_query_result(
    plugin: Plugin,
    ref: PluginReference,
    current_version: str,
    current_platform: str,
    installed_records: list[InstalledPluginRecord],
    repo: str | None = None,
) -> PluginVersionRangeQueryResult:
    matching_versions = get_matching_versions(plugin, ref.version_spec)
    if not matching_versions:
        raise KeyError(f"no versions matching {ref.version_spec!r} found for plugin {plugin.name!r}")

    entries, installed_version = collect_version_entries(
        plugin,
        matching_versions,
        current_version,
        current_platform,
        installed_records,
    )
    return PluginVersionRangeQueryResult(
        plugin=collect_plugin_metadata(plugin.versions[matching_versions[0]][0].metadata),
        installed_version=installed_version,
        versions=entries,
        repo=repo,
        host=ref.host,
    )


def render_plugin_version_range_query_text(
    result: PluginVersionRangeQueryResult,
    default_repo: str | None = None,
) -> None:
    render_versions_query_text(result, "matching versions:", default_repo)


def collect_plugin_spec_query_result(
    plugins: list[Plugin],
    ref: PluginReference,
    current_version: str,
    current_platform: str,
    installed_records: list[InstalledPluginRecord],
    repo_of: Callable[[Plugin], str | None] = no_repo,
) -> PluginExactVersionQueryResult | PluginVersionRangeQueryResult:
    plugin = get_plugin_by_name(plugins, ref.name, host=ref.host)
    repo = repo_of(plugin)

    if ref.version_spec.startswith("=="):
        version = ref.version_spec[2:]
        if not version:
            raise ValueError(f"invalid plugin version: {ref.version_spec!r}")
        return collect_plugin_exact_version_query_result(plugin, version, repo=repo, host=ref.host)

    return collect_plugin_version_range_query_result(
        plugin,
        ref,
        current_version,
        current_platform,
        installed_records,
        repo=repo,
    )


def render_plugin_spec_query_text(
    result: PluginExactVersionQueryResult | PluginVersionRangeQueryResult,
    default_repo: str | None = None,
) -> None:
    if isinstance(result, PluginExactVersionQueryResult):
        render_plugin_exact_version_query_text(result, default_repo=default_repo)
    else:
        render_plugin_version_range_query_text(result, default_repo=default_repo)


def collect_plugin_query_result(
    plugins: list[Plugin],
    ref: PluginReference,
    current_version: str,
    current_platform: str,
    installed_records: list[InstalledPluginRecord],
    repo_of: Callable[[Plugin], str | None] = no_repo,
) -> PluginNameQueryResult | PluginExactVersionQueryResult | PluginVersionRangeQueryResult:
    if ref.version_spec:
        return collect_plugin_spec_query_result(
            plugins, ref, current_version, current_platform, installed_records, repo_of=repo_of
        )
    return collect_plugin_name_query_result(
        plugins, ref, current_version, current_platform, installed_records, repo_of=repo_of
    )


def render_plugin_query_text(
    result: PluginNameQueryResult | PluginExactVersionQueryResult | PluginVersionRangeQueryResult,
    default_repo: str | None = None,
) -> None:
    if isinstance(result, PluginNameQueryResult):
        render_plugin_name_query_text(result, default_repo=default_repo)
    else:
        render_plugin_spec_query_text(result, default_repo=default_repo)


def render_ambiguous_query_text(
    err: AmbiguousPluginReferenceError,
    plugins: list[Plugin],
    current_version: str,
    current_platform: str,
    installed_records: list[InstalledPluginRecord],
    repo_of: Callable[[Plugin], str | None],
    default_repo: str | None,
    repositories: Sequence[str],
) -> bool:
    """Show each plugin that an ambiguous name matches, under its qualified name, in the order of the chooser.

    A plugin without a version that matches the spec shows the reason instead.

    Returns:
        Whether at least one plugin has a matching version.
    """
    choices = get_plugin_choices(
        err.candidate_refs, [(plugin, repo_of(plugin)) for plugin in plugins], default_repo, repositories
    )
    console.print(f"plugin name '{err.name}' matches {len(choices)} plugins")
    found = False
    for ref in (choice.reference for choice in choices):
        console.print()
        console.print(f"[blue]{ref.name}@{ref.host}[/blue]", highlight=False)
        try:
            result = collect_plugin_query_result(
                plugins, ref, current_version, current_platform, installed_records, repo_of=repo_of
            )
        except KeyError as e:
            console.print(e.args[0])
            continue
        render_plugin_query_text(result, default_repo=default_repo)
        found = True
    return found


def get_merged_plugins(
    aggregate: AggregatePluginRepo, default_repo: str | None
) -> tuple[list[Plugin], Callable[[Plugin], str | None]]:
    """The plugins of all repositories with one entry for each name and host, and the repository of each entry.

    An entry that several repositories list takes the default repository, else the first of them in the configured
    order, as the chooser does.
    """
    repositories = list(aggregate.repositories)
    repos: dict[tuple[str, str], str | None] = {}
    for plugin in sorted(
        aggregate.get_plugins(), key=lambda p: get_repo_rank(aggregate.repo_of(p), default_repo, repositories)
    ):
        repos.setdefault((plugin.name.lower(), normalize_plugin_host(plugin.host)), aggregate.repo_of(plugin))
    return ScopedPluginRepo(aggregate).get_plugins(), lambda plugin: repos.get(
        (plugin.name.lower(), normalize_plugin_host(plugin.host))
    )


def get_recent_downloads(
    plugins: list[Plugin],
    repo_of: Callable[[Plugin], str | None],
    api_url: str = ENV.HCLI_API_URL,
) -> dict[tuple[str, str], int]:
    """The recent downloads of each community plugin by name and host, or nothing when the counts are not available."""
    community = [(plugin.name, plugin.host) for plugin in plugins if repo_of(plugin) == COMMUNITY_REPO_NAME]
    if not community:
        return {}

    try:
        stats = fetch_plugin_download_stats(api_url)
    except (httpx.HTTPError, httpx.InvalidURL, ValidationError) as e:
        logger.debug("no plugin download counts: %s", e)
        return {}

    # The server lists only plugins that have downloads.
    counts = {(entry.name, entry.host): entry.downloads_recent for entry in stats.plugins}
    return {identity: counts.get(identity, 0) for identity in community}


def collect_keyword_matches(
    plugins: list[Plugin],
    query: str,
    current_version: str,
    current_platform: str,
    installed_records: list[InstalledPluginRecord],
    repo_of: Callable[[Plugin], str | None] = no_repo,
    recent_downloads: Mapping[tuple[str, str], int] | None = None,
) -> list[KeywordMatchEntry]:
    """Collect the plugins that match `query`, grouped by repository.

    In each group, plugins whose name matches come first, then the most
    downloaded. Without a query, the order is alphabetical, because the start
    of the full list scrolls off the screen.
    """
    matches: list[KeywordMatchEntry] = []
    recent_downloads = recent_downloads or {}

    def get_sort_key(plugin: Plugin) -> tuple:
        group = get_repository_group_sort_key(repo_of(plugin))
        name = plugin.name.lower()
        if not query:
            return (group, name)
        return (group, query.lower() not in name, -recent_downloads.get((plugin.name, plugin.host), 0), name)

    for plugin in sorted(plugins, key=get_sort_key):
        if not does_plugin_match_query(query or "", plugin):
            continue

        latest_metadata = get_latest_plugin_metadata(plugin)
        repo = repo_of(plugin)

        if not is_compatible_plugin(plugin, current_platform, current_version):
            matches.append(
                KeywordMatchEntry(
                    name=latest_metadata.plugin.name,
                    version=latest_metadata.plugin.version,
                    repository=latest_metadata.plugin.urls.repository,
                    repo=repo,
                    compatible=False,
                    installed=False,
                    installed_version=None,
                    upgradable=False,
                    recent_downloads=recent_downloads.get((plugin.name, plugin.host)),
                ),
            )
            continue

        latest_compatible_metadata = get_latest_compatible_plugin_metadata(plugin, current_platform, current_version)
        installed_record = find_installed_matching(plugin, installed_records)
        installed_version = installed_record.version if installed_record is not None else None
        upgradable = installed_version is not None and parse_plugin_version(
            latest_compatible_metadata.plugin.version,
        ) > parse_plugin_version(installed_version)

        matches.append(
            KeywordMatchEntry(
                name=latest_metadata.plugin.name,
                version=latest_compatible_metadata.plugin.version,
                repository=latest_metadata.plugin.urls.repository,
                repo=repo,
                compatible=True,
                installed=installed_record is not None,
                installed_version=installed_version,
                upgradable=upgradable,
                recent_downloads=recent_downloads.get((plugin.name, plugin.host)),
            ),
        )

    return matches


def collect_keyword_query_result(
    plugins: list[Plugin],
    query: str,
    current_version: str,
    current_platform: str,
    installed_records: list[InstalledPluginRecord],
    repo_of: Callable[[Plugin], str | None] = no_repo,
    repository_notes: list[str] | None = None,
    recent_downloads: Mapping[tuple[str, str], int] | None = None,
) -> KeywordQueryResult:
    return KeywordQueryResult(
        query=query or None,
        results=collect_keyword_matches(
            plugins,
            query,
            current_version,
            current_platform,
            installed_records,
            repo_of=repo_of,
            recent_downloads=recent_downloads,
        ),
        repository_notes=repository_notes or [],
    )


def render_keyword_query_text(result: KeywordQueryResult, default_repo: str | None = None) -> None:
    matches = result.results

    if not matches:
        console.print("[grey69]No plugins found[/grey69]")
        return

    has_downloads = any(match.recent_downloads is not None for match in matches)
    table = rich.table.Table(show_header=has_downloads, header_style="grey69", box=None)
    table.add_column(style="blue")
    table.add_column(style="default")
    table.add_column()
    if has_downloads:
        table.add_column("downloads", style="grey69", justify="right", no_wrap=True)
    table.add_column(style="grey69")

    for i, (_, group) in enumerate(itertools.groupby(matches, key=lambda m: m.repo)):
        if i:
            table.add_row()

        for match in group:
            count = "" if match.recent_downloads is None else str(match.recent_downloads)
            downloads = [count] if has_downloads else []
            label = render_plugin_label(match.name, match.repo, default_repo)
            if not match.compatible:
                table.add_row(
                    f"[grey69]{label} (incompatible)[/grey69]",
                    f"[grey69]{match.version}[/grey69]",
                    "",
                    *downloads,
                    match.repository,
                )
                continue

            status = ""
            if match.upgradable:
                status = f"[yellow]upgradable[/yellow] from {match.installed_version}"
            elif match.installed:
                status = "installed"

            table.add_row(f"[blue]{label}[/blue]", match.version, status, *downloads, match.repository)

    console.print(table)


def _has_exact_name_match(plugins: list[Plugin], name: str) -> bool:
    wanted = name.lower()
    return any(p.name.lower() == wanted for p in plugins)


def resolve_query_reference(plugins: list[Plugin], query: str | None) -> PluginReference | None:
    """Parse `query` as a qualified plugin reference, or None to fall back to keyword search.

    A qualified query (with a host) is always an exact plugin query. An
    unqualified query is only an exact plugin query if it exactly matches a
    known bare name case-insensitively; otherwise it's a keyword/substring
    search. Parse failures (malformed version spec, etc.) also fall back to
    keyword search so unusual user input still works.
    """
    if not query:
        return None

    try:
        ref = parse_plugin_reference(query)
    except ValueError:
        return None

    if ref.host is None and not _has_exact_name_match(plugins, ref.name):
        return None

    return ref


def _dump_result(result: BaseModel) -> dict[str, Any]:
    return result.model_dump(mode="json")


@click.command()
@click.argument("query", required=False)
@click.option("--json", "json_output", is_flag=True, default=False, help="output machine-readable JSON")
@click.pass_context
def search_plugins(ctx, query: str | None = None, json_output: bool = False) -> None:
    """Search for plugins by name, keyword, category, or author."""
    try:
        current_platform = find_current_ida_platform()
        current_version = find_current_ida_version()

        if not json_output:
            console.print(f"[grey69]current platform:[/grey69] {current_platform}")
            console.print(f"[grey69]current version:[/grey69] {current_version}")
            console.print()

        plugin_repo: BasePluginRepo = ctx.obj["plugin_repo"]
        aggregate = ctx.obj.get("plugin_repos")
        default_repo = ctx.obj.get("default_plugin_repo")

        # Searching is a survey: it spans every configured repository, ignoring
        # the default, and reports the ones it could not reach rather than
        # failing on them.
        plugins: list[Plugin] = plugin_repo.get_plugins()
        repo_of = aggregate.repo_of if aggregate is not None else no_repo
        repository_notes = aggregate.notes() if aggregate is not None else []
        installed_records = get_installed_plugin_records()

        ref = resolve_query_reference(plugins, query)

        if ref is None:
            keyword_result = collect_keyword_query_result(
                plugins,
                query or "",
                current_version,
                current_platform,
                installed_records,
                repo_of=repo_of,
                repository_notes=repository_notes,
                recent_downloads=get_recent_downloads(plugins, repo_of),
            )
            if json_output:
                print_json(_dump_result(keyword_result))
            else:
                render_keyword_query_text(keyword_result, default_repo=default_repo)
            return

        if aggregate is not None:
            plugins, repo_of = get_merged_plugins(aggregate, default_repo)

        try:
            result = collect_plugin_query_result(
                plugins, ref, current_version, current_platform, installed_records, repo_of=repo_of
            )
            if json_output:
                print_json(_dump_result(result))
            else:
                render_plugin_query_text(result, default_repo=default_repo)

        except AmbiguousPluginReferenceError as e:
            # get_plugin_by_name does not know the user's version spec; attach
            # it here so candidate suggestions render name==1.2.3@repo.
            if ref.version_spec and not e.version_spec:
                e = AmbiguousPluginReferenceError(e.name, e.candidates, ref.version_spec)

            if json_output:
                print_json(_dump_result(collect_ambiguity_error(e)))
                ctx.exit(1)

            repositories = list(aggregate.repositories) if aggregate is not None else []
            if not render_ambiguous_query_text(
                e, plugins, current_version, current_platform, installed_records, repo_of, default_repo, repositories
            ):
                raise click.Abort()

        except (KeyError, ValueError) as e:
            if not json_output:
                raise
            print_json({"error": str(e)})
            ctx.exit(1)

    except MissingCurrentInstallationDirectory:
        explain_missing_current_installation_directory(console)
        raise click.Abort()

    except FailedToDetectIDAVersion:
        explain_failed_to_detect_ida_version(console)
        raise click.Abort()

    except click.Abort:
        raise

    except click.exceptions.Exit:
        raise

    except Exception as e:
        logger.debug("error: %s", e, exc_info=True)
        console.print(f"[red]Error[/red]: {e}")
        raise click.Abort()
