import contextlib
import errno
import os
import shutil
import ssl
from collections.abc import AsyncGenerator
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import httpx
from rich.progress import (
    DownloadColumn,
    Progress,
    TimeRemainingColumn,
    TransferSpeedColumn,
)

from hcli import USER_AGENT
from hcli.env import ENV
from hcli.lib.auth import get_auth_service, get_credential_headers
from hcli.lib.console import console, stderr_console
from hcli.lib.util.cache import DOWNLOADS_CACHE_KEY, get_cache_directory
from hcli.lib.util.io import NoSpaceError, check_free_space, ensure_within_directory, safe_download_filename


class NotLoggedInError(Exception):
    """Raised when authentication is required but user is not logged in."""


class APIError(Exception):
    """Base API exception with HTTP context."""

    def __init__(self, message: str, status_code: int | None = None, response: httpx.Response | None = None):
        super().__init__(message)
        self.status_code = status_code
        self.response = response


class AuthenticationError(APIError):
    """401/403 authentication failures."""


class NotFoundError(APIError):
    """404 resource not found."""


class RateLimitError(APIError):
    """429 rate limit exceeded."""


class TLSVerificationError(Exception):
    """The server's TLS certificate could not be verified.

    Not an APIError: no response was received, so callers that treat APIError as
    "the server rejected the request" must not swallow it.
    """

    def __init__(self, host: str, cause: ssl.SSLCertVerificationError):
        if ENV.HCLI_USE_SYSTEM_CERTS:
            fix = "install its root certificate in the operating system certificate store, or set SSL_CERT_FILE to it"
        else:
            fix = "unset HCLI_USE_SYSTEM_CERTS to use the operating system certificate store, or set SSL_CERT_FILE"
        reason = getattr(cause, "verify_message", None) or cause
        super().__init__(
            f"Cannot verify the TLS certificate of {host}: {reason}.\n"
            f"If your network uses a proxy that inspects HTTPS traffic, {fix}."
        )
        self.host = host


# Headers that carry hcli credentials (see hcli.lib.auth.get_credential_headers).
_CREDENTIAL_HEADERS = ("x-api-key", "authorization")


class _AsyncClient(httpx.AsyncClient):
    """httpx client that keeps credentials on its base_url origin and raises TLSVerificationError.

    httpx strips Authorization on a cross-origin redirect but forwards any other
    header, so an x-api-key would follow a redirect to whatever host it names,
    such as presigned storage. Request hooks run on every redirect hop, so this
    one removes credentials from any request that leaves the API origin, whether
    the URL came from a redirect or from a server response.
    """

    def __init__(self, **kwargs: Any):
        super().__init__(**kwargs)
        self.event_hooks["request"].append(self._drop_credentials_off_origin)

    async def _drop_credentials_off_origin(self, request: httpx.Request) -> None:
        url, api = request.url, self.base_url
        if (url.scheme, url.host, url.port) != (api.scheme, api.host, api.port):
            for name in _CREDENTIAL_HEADERS:
                request.headers.pop(name, None)

    async def send(self, request: httpx.Request, **kwargs: Any) -> httpx.Response:
        try:
            return await super().send(request, **kwargs)
        except httpx.ConnectError as e:
            # httpx.ConnectError <- httpcore.ConnectError <- ssl.SSLCertVerificationError;
            # httpcore links the ssl error only as __context__, not __cause__.
            cause: BaseException | None = e
            while cause is not None and not isinstance(cause, ssl.SSLCertVerificationError):
                cause = cause.__cause__ or cause.__context__
            if cause is None:
                raise
            raise TLSVerificationError(request.url.host, cause) from e


class APIClient:
    """HTTP client with automatic authentication header injection."""

    def __init__(self):
        self.client = _AsyncClient(
            base_url=ENV.HCLI_API_URL,
            timeout=httpx.Timeout(60.0, write=None),  # No timeout for uploads
            headers={"User-Agent": USER_AGENT},
        )

    async def __aenter__(self):
        return self

    async def __aexit__(self, exc_type, exc_val, exc_tb):
        await self.client.aclose()

    def _get_headers(self, auth: bool = True) -> dict[str, str]:
        """Get headers with authentication if required."""
        headers = {"Content-Type": "application/json", "Accept": "application/json"}

        if auth:
            if not get_auth_service().is_logged_in():
                raise NotLoggedInError("Authentication required but user is not logged in")
            headers.update(get_credential_headers())

        return headers

    async def _handle_response(self, response: httpx.Response) -> httpx.Response:
        """Handle response with proper error context."""
        if response.status_code == 401:
            raise AuthenticationError("Authentication failed", response.status_code, response)
        elif response.status_code == 403:
            raise AuthenticationError("Access forbidden", response.status_code, response)
        elif response.status_code == 404:
            raise NotFoundError("Resource not found", response.status_code, response)
        elif response.status_code == 429:
            raise RateLimitError("Rate limit exceeded", response.status_code, response)
        elif response.status_code >= 400:
            error_msg = f"API request failed: {response.status_code}"
            try:
                error_data = response.json()
                if "message" in error_data:
                    error_msg = error_data["message"]
            except Exception:
                pass
            raise APIError(error_msg, response.status_code, response)

        return response

    async def get_json(self, url: str, auth: bool = True) -> Any:
        """GET request returning JSON."""
        headers = self._get_headers(auth)
        response = await self.client.get(url, headers=headers)
        await self._handle_response(response)
        return response.json()

    async def post_json(self, url: str, data: Any, auth: bool = True) -> Any:
        """POST request with JSON body."""
        headers = self._get_headers(auth)
        response = await self.client.post(url, json=data, headers=headers)
        await self._handle_response(response)
        return response.json()

    async def delete_json(self, url: str, auth: bool = True) -> Any:
        """DELETE request returning JSON."""
        headers = self._get_headers(auth)
        response = await self.client.delete(url, headers=headers)
        await self._handle_response(response)
        return response.json()

    async def put_file(self, url: str, file_path: str | Path):
        """Upload file via PUT request with progress bar."""
        file_path = Path(file_path)

        # Determine content type
        if file_path.suffix == ".zip":
            content_type = "application/zip"
        elif file_path.suffix == ".json":
            content_type = "application/json"
        else:
            content_type = "application/octet-stream"

        file_size = os.path.getsize(file_path)

        with (
            open(file_path, "rb") as f,  # ruff: ignore[blocking-open-call-in-async-function]
            Progress(
                "[progress.description]{task.description}",
                "[progress.percentage]{task.percentage:>3.0f}%",
                DownloadColumn(),
                TransferSpeedColumn(),
                TimeRemainingColumn(),
                console=stderr_console,
            ) as progress,
        ):
            task = progress.add_task(f"Uploading {file_path}", total=file_size)

            async def file_stream():
                while chunk := f.read(8192):
                    yield chunk
                    progress.update(task, advance=len(chunk))

            headers = {
                "Content-Type": content_type,
                "Content-Length": str(file_size),
            }

            response = await self.client.put(
                url,
                content=file_stream(),
                headers=headers,
                follow_redirects=True,
            )

            await self._handle_response(response)
            progress.update(task, description="[green]Upload Complete[/green]")

    async def download_file(
        self,
        url: str,
        target_dir: str | Path = "./",
        target_filename: str | None = None,
        force: bool = False,
        auth: bool = False,
        asset_key: str | None = None,
        cache: bool = True,
        trust_filename: bool = False,
    ) -> str:
        """Download file with progress bar and caching.

        Args:
            url: URL to download from
            target_dir: Directory to save the file
            target_filename: Override filename (if not provided, extracted from URL)
            force: Skip cache and force download
            auth: Use authentication
            asset_key: Full asset key (e.g., 'release/9.2/ida-pro/filename.zip') for cache path
            cache: When False, stream straight to the target and never touch the cache
            trust_filename: Keep ``target_filename`` as given. Set only for a name the
                user chose (``--output-file``). Server-supplied names are reduced to a
                single component that cannot leave ``target_dir``.
        """
        target_dir = Path(target_dir).expanduser().resolve()
        target_dir.mkdir(parents=True, exist_ok=True)

        # A name from the portal or from the URL is not a local path. ``--output-file``
        # already picked the directory and passes only the final component.
        if target_filename is not None and trust_filename:
            filename = target_filename
        elif target_filename is not None:
            filename = safe_download_filename(target_filename)
        else:
            filename = safe_download_filename(Path(urlparse(url).path).name)

        target_path = ensure_within_directory(target_dir, target_dir / filename)

        if not cache:
            await self._stream_to_file(url, target_path, filename, auth)
            return str(target_path)

        # The key may contain slashes (installer layout) but must stay in the cache.
        cache_root = get_cache_directory(DOWNLOADS_CACHE_KEY)
        cache_key = asset_key or filename
        cache_path = ensure_within_directory(cache_root, cache_root / cache_key)
        cache_path.parent.mkdir(parents=True, exist_ok=True)

        # Check cache
        if cache_path.exists() and not force:
            try:
                # Check if cached file matches remote size
                headers = self._get_headers(auth) if auth else {}
                head_response = await self.client.head(url, headers=headers, follow_redirects=True)
                await self._handle_response(head_response)
                content_length = head_response.headers.get("content-length")

                if content_length and cache_path.stat().st_size == int(content_length):
                    console.print(f"Using cached file: {cache_path}")

                    # Check space at target before copying from cache
                    check_free_space(target_dir, cache_path.stat().st_size)
                    try:
                        shutil.copy2(cache_path, target_path)
                    except OSError as e:
                        if e.errno == errno.ENOSPC:
                            if target_path.exists():
                                target_path.unlink()
                            raise NoSpaceError(target_dir) from e
                        raise
                    return str(target_path)
            except NoSpaceError:
                raise
            except AuthenticationError:
                # Presigned URLs may not support HEAD requests (403), continue to download
                pass
            except Exception:
                # Continue with download if cache check fails
                pass

        await self._stream_to_file(url, cache_path, filename, auth)

        # Check space at target before copying from cache
        file_size = cache_path.stat().st_size
        check_free_space(target_dir, file_size)

        # Copy from cache to target
        try:
            shutil.copy2(cache_path, target_path)
        except OSError as e:
            if e.errno == errno.ENOSPC:
                if target_path.exists():
                    target_path.unlink()
                raise NoSpaceError(target_dir) from e
            raise

        return str(target_path)

    @contextlib.asynccontextmanager
    async def stream(self, url: str, auth: bool = False) -> AsyncGenerator[httpx.Response, None]:
        """GET ``url`` as a stream, following redirects; a refusal raises before the body is read.

        Read the body with ``response.aiter_bytes()`` inside the ``async with`` block.
        """
        headers = self._get_headers(auth) if auth else {}
        async with self.client.stream("GET", url, headers=headers, follow_redirects=True) as response:
            await self._handle_response(response)
            yield response

    async def _stream_to_file(self, url: str, path: Path, filename: str, auth: bool) -> None:
        """Stream ``url`` into ``path`` with a progress bar."""
        async with self.stream(url, auth) as response:
            total_size_str = response.headers.get("content-length")
            total_size = int(total_size_str) if total_size_str else 0

            # Proactive space check if total_size is known
            if total_size > 0:
                check_free_space(path.parent, total_size)

            with Progress(
                "[progress.description]{task.description}",
                "[progress.percentage]{task.percentage:>3.0f}%",
                DownloadColumn(),
                TransferSpeedColumn(),
                TimeRemainingColumn(),
                console=stderr_console,
            ) as progress:
                download_task = progress.add_task(
                    f"Downloading {filename}",
                    total=total_size if total_size > 0 else None,
                )

                # A failed download must not replace an existing file with a partial one.
                partial = path.with_name(f"{path.name}.part")
                try:
                    with open(partial, "wb") as f:  # ruff: ignore[blocking-open-call-in-async-function]
                        async for chunk in response.aiter_bytes(chunk_size=8192):
                            f.write(chunk)
                            if total_size > 0:
                                progress.update(download_task, advance=len(chunk))
                    partial.replace(path)
                except OSError as e:
                    if e.errno == errno.ENOSPC:
                        raise NoSpaceError(path.parent) from e
                    raise
                finally:
                    partial.unlink(missing_ok=True)


# Global API client instance
_api_client: APIClient | None = None


async def get_api_client() -> APIClient:
    """Get or create the global API client instance."""
    global _api_client
    if _api_client is None:
        _api_client = APIClient()
    return _api_client
