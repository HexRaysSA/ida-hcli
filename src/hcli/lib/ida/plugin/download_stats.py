"""Download counts of the plugins in the community repository."""

import httpx
from pydantic import BaseModel

from hcli import USER_AGENT

# Search waits for the counts, and works without them.
TIMEOUT_SECONDS = 3.0


class PluginDownloads(BaseModel):
    name: str
    host: str
    downloads_recent: int


class PluginDownloadStats(BaseModel):
    plugins: list[PluginDownloads]

    def get_recent_downloads(self, name: str, host: str) -> int:
        """Downloads in the last 30 days. The server lists only plugins that have downloads.

        Matches the exact name and host of the repository index, because the
        server also lists former names of a plugin that differ only in case.
        """
        for plugin in self.plugins:
            if (plugin.name, plugin.host) == (name, host):
                return plugin.downloads_recent
        return 0


def fetch_plugin_download_stats(api_url: str) -> PluginDownloadStats:
    """Fetch the public download counts, without credentials.

    Raises:
        httpx.InvalidURL: if `api_url` is malformed.
        httpx.HTTPError: if the server cannot be reached or reports an error.
        pydantic.ValidationError: if the response has an unexpected shape.
    """
    response = httpx.get(
        f"{api_url.rstrip('/')}/api/plugins/community/stats",
        headers={"User-Agent": USER_AGENT},
        timeout=TIMEOUT_SECONDS,
    )
    response.raise_for_status()
    return PluginDownloadStats.model_validate_json(response.content)
