"""An expired interactive login renews itself with the stored refresh token."""

import json
import os
import threading
from collections.abc import Generator
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

import pytest

from hcli.env import ENV
from hcli.lib.auth import AuthService, GoTrueClient
from hcli.lib.config import ConfigStore
from hcli.lib.constants.auth import CONFIG_CREDENTIALS, Credentials, CredentialsConfig, CredentialType

EMAIL = "user@example.com"

pytestmark = pytest.mark.skipif(bool(ENV.HCLI_API_KEY), reason="HCLI_API_KEY overrides stored credentials")


@dataclass
class FakeGoTrue:
    """The GoTrue endpoints hcli uses, with rotating refresh tokens."""

    url: str = ""
    access_tokens: set[str] = field(default_factory=set)
    refresh_tokens: set[str] = field(default_factory=set)
    issued: int = 0

    def issue(self) -> dict:
        self.issued += 1
        access, refresh = f"access-{self.issued}", f"refresh-{self.issued}"
        self.access_tokens.add(access)
        self.refresh_tokens.add(refresh)
        return {"access_token": access, "refresh_token": refresh, "user": {"email": EMAIL}}


def _handler(fake: FakeGoTrue) -> type[BaseHTTPRequestHandler]:
    class Handler(BaseHTTPRequestHandler):
        def _reply(self, status: int, body: dict) -> None:
            data = json.dumps(body).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def do_GET(self) -> None:
            token = self.headers.get("Authorization", "").removeprefix("Bearer ")
            if urlparse(self.path).path == "/auth/v1/user" and token in fake.access_tokens:
                self._reply(200, {"email": EMAIL})
            else:
                self._reply(401, {"msg": "invalid JWT"})

        def do_POST(self) -> None:
            url = urlparse(self.path)
            body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            if url.path == "/auth/v1/token" and parse_qs(url.query) == {"grant_type": ["refresh_token"]}:
                if body.get("refresh_token") in fake.refresh_tokens:
                    fake.refresh_tokens.remove(body["refresh_token"])
                    self._reply(200, fake.issue())
                else:
                    self._reply(400, {"error": "invalid_grant"})
            elif url.path == "/auth/v1/verify" and body.get("token") == "123456":
                self._reply(200, fake.issue())
            else:
                self._reply(400, {"error": "bad request"})

        def log_message(self, format, *args) -> None:
            pass

    return Handler


@pytest.fixture
def gotrue() -> Generator[FakeGoTrue, None, None]:
    fake = FakeGoTrue()
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), _handler(fake))
    fake.url = f"http://127.0.0.1:{httpd.server_port}/auth/v1"
    thread = threading.Thread(target=httpd.serve_forever, args=(0.05,), daemon=True)
    thread.start()
    try:
        yield fake
    finally:
        httpd.shutdown()
        httpd.server_close()


def _store_login(config_dir: Path, token: str, refresh_token: str | None) -> None:
    config = CredentialsConfig()
    config.add_credentials(
        Credentials.create_credentials(EMAIL, CredentialType.INTERACTIVE, token, EMAIL, refresh_token=refresh_token)
    )
    ConfigStore(config_dir).set_object(CONFIG_CREDENTIALS, config.model_dump())


def _stored_login(config_dir: Path) -> Credentials:
    data = ConfigStore(config_dir).get_object(CONFIG_CREDENTIALS)
    assert data is not None
    config = CredentialsConfig(**data)
    credentials = config.get_default_credentials()
    assert credentials is not None
    return credentials


def _service(gotrue: FakeGoTrue, config_dir: Path) -> AuthService:
    service = AuthService(GoTrueClient(base_url=gotrue.url, anon_key="anon"), ConfigStore(config_dir))
    service.init()
    return service


def test_expired_access_token_is_renewed_with_refresh_token(gotrue, tmp_path):
    gotrue.refresh_tokens.add("refresh-0")
    _store_login(tmp_path, "expired-access", "refresh-0")

    service = _service(gotrue, tmp_path)

    assert service.is_logged_in()
    assert service.get_access_token() == "access-1"
    stored = _stored_login(tmp_path)
    assert (stored.token, stored.refresh_token) == ("access-1", "refresh-1")


def test_rejected_refresh_token_leaves_session_expired(gotrue, tmp_path):
    _store_login(tmp_path, "expired-access", "revoked-refresh")

    service = _service(gotrue, tmp_path)

    assert not service.is_logged_in()
    assert service.has_expired_session()
    stored = _stored_login(tmp_path)
    assert (stored.token, stored.refresh_token) == ("expired-access", "revoked-refresh")


def test_login_without_refresh_token_stays_expired(gotrue, tmp_path):
    _store_login(tmp_path, "expired-access", None)

    service = _service(gotrue, tmp_path)

    assert not service.is_logged_in()
    assert service.has_expired_session()
    assert gotrue.issued == 0


def test_otp_login_stores_refresh_token(gotrue, tmp_path):
    service = _service(gotrue, tmp_path)

    service.verify_otp(EMAIL, "123456")

    stored = _stored_login(tmp_path)
    assert (stored.token, stored.refresh_token) == ("access-1", "refresh-1")


@pytest.mark.skipif(os.name != "posix" or os.geteuid() == 0, reason="POSIX permissions that bind the user")
def test_read_only_config_keeps_refresh_token_unspent(gotrue, tmp_path):
    gotrue.refresh_tokens.add("refresh-0")
    _store_login(tmp_path, "expired-access", "refresh-0")
    (tmp_path / "config.json").chmod(0o400)
    tmp_path.chmod(0o500)
    try:
        service = _service(gotrue, tmp_path)

        assert not service.is_logged_in()
        assert gotrue.refresh_tokens == {"refresh-0"}
    finally:
        tmp_path.chmod(0o700)
