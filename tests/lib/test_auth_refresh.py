"""hcli renews an expired interactive login with the stored refresh token."""

import asyncio
import json
import os
import socket
import threading
from collections.abc import Callable, Generator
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
LONG_AGO = "2020-01-01T00:00:00+00:00Z"

pytestmark = pytest.mark.skipif(bool(ENV.HCLI_API_KEY), reason="HCLI_API_KEY overrides stored credentials")


@dataclass
class FakeGoTrue:
    """The GoTrue endpoints hcli uses, with rotating refresh tokens and per-login sessions."""

    url: str = ""
    access_tokens: dict[str, int] = field(default_factory=dict)
    refresh_tokens: dict[str, int] = field(default_factory=dict)
    session_emails: dict[int, str] = field(default_factory=dict)
    logout_scopes: list[str] = field(default_factory=list)
    # paths that fail with a status code, like a server outage
    failures: dict[str, int] = field(default_factory=dict)
    refresh_requests: list[str] = field(default_factory=list)
    otp_authorizations: list[str] = field(default_factory=list)
    # runs once before the server handles the next refresh request, like another process that renews first
    before_refresh: Callable[[], None] | None = None
    issued: int = 0

    def issue(self, email: str = EMAIL, session: int | None = None) -> dict:
        self.issued += 1
        if session is None:
            session = self.issued
            self.session_emails[session] = email
        access, refresh = f"access-{self.issued}", f"refresh-{self.issued}"
        self.access_tokens[access] = session
        self.refresh_tokens[refresh] = session
        return {"access_token": access, "refresh_token": refresh, "user": {"email": self.session_emails[session]}}

    def end_session(self, session: int) -> None:
        self.access_tokens = {t: s for t, s in self.access_tokens.items() if s != session}
        self.refresh_tokens = {t: s for t, s in self.refresh_tokens.items() if s != session}


def _handler(fake: FakeGoTrue) -> type[BaseHTTPRequestHandler]:
    class Handler(BaseHTTPRequestHandler):
        def _reply(self, status: int, body: dict) -> None:
            data = json.dumps(body).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def _session(self) -> int | None:
            return fake.access_tokens.get(self.headers.get("Authorization", "").removeprefix("Bearer "))

        def _fail(self) -> bool:
            status = fake.failures.get(urlparse(self.path).path)
            if status is not None:
                self._reply(status, {"msg": "unavailable"})
            return status is not None

        def do_GET(self) -> None:
            if self._fail():
                return
            session = self._session()
            if urlparse(self.path).path == "/auth/v1/user" and session is not None:
                self._reply(200, {"email": fake.session_emails[session]})
            else:
                self._reply(403, {"error_code": "bad_jwt", "msg": "invalid JWT"})

        def do_POST(self) -> None:
            if self._fail():
                return
            url = urlparse(self.path)
            length = int(self.headers.get("Content-Length") or 0)
            body = json.loads(self.rfile.read(length)) if length else {}
            if url.path == "/auth/v1/token" and parse_qs(url.query) == {"grant_type": ["refresh_token"]}:
                before_refresh, fake.before_refresh = fake.before_refresh, None
                if before_refresh:
                    before_refresh()
                fake.refresh_requests.append(str(body.get("refresh_token")))
                session = fake.refresh_tokens.pop(str(body.get("refresh_token")), None)
                if session is None:
                    self._reply(400, {"error": "invalid_grant"})
                else:
                    self._reply(200, fake.issue(session=session))
            elif url.path == "/auth/v1/otp":
                fake.otp_authorizations.append(self.headers.get("Authorization", ""))
                self._reply(200, {})
            elif url.path == "/auth/v1/verify" and body.get("token") == "123456":
                self._reply(200, fake.issue(email=body["email"]))
            elif url.path == "/auth/v1/logout":
                session = self._session()
                if session is None:
                    self._reply(401, {"msg": "invalid JWT"})
                else:
                    fake.logout_scopes.extend(parse_qs(url.query).get("scope", ["global"]))
                    fake.end_session(session)
                    self._reply(204, {})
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


def _store_login(
    config_dir: Path,
    token: str,
    refresh_token: str,
    email: str = EMAIL,
    default: bool = True,
    last_used: str | None = None,
) -> None:
    store = ConfigStore(config_dir)
    config = CredentialsConfig(**(store.get_object(CONFIG_CREDENTIALS) or {}))
    source = Credentials.create_credentials(
        email, CredentialType.INTERACTIVE, token, email, refresh_token=refresh_token
    )
    if last_used:
        source.last_used = last_used
    config.add_credentials(source)
    if default:
        config.set_default(email)
    store.set_object(CONFIG_CREDENTIALS, config.model_dump())


def _stored_login(config_dir: Path, name: str = EMAIL) -> Credentials:
    data = ConfigStore(config_dir).get_object(CONFIG_CREDENTIALS)
    assert data is not None
    return CredentialsConfig(**data).credentials[name]


def _service(gotrue: FakeGoTrue, config_dir: Path, forced_credentials: str | None = None) -> AuthService:
    service = AuthService(GoTrueClient(base_url=gotrue.url, anon_key="anon"), ConfigStore(config_dir))
    service.init(forced_credentials=forced_credentials)
    return service


def test_expired_access_token_is_renewed_with_refresh_token(gotrue, tmp_path):
    login = gotrue.issue()
    gotrue.access_tokens.pop(login["access_token"])
    _store_login(tmp_path, login["access_token"], login["refresh_token"])

    service = _service(gotrue, tmp_path)

    assert service.is_logged_in()
    assert service.get_access_token() == "access-2"
    stored = _stored_login(tmp_path)
    assert (stored.token, stored.refresh_token) == ("access-2", "refresh-2")


def test_rejected_refresh_token_leaves_session_expired(gotrue, tmp_path):
    _store_login(tmp_path, "expired-access", "revoked-refresh")

    service = _service(gotrue, tmp_path)

    assert not service.is_logged_in()
    assert service.has_expired_session()
    stored = _stored_login(tmp_path)
    assert (stored.token, stored.refresh_token) == ("expired-access", "revoked-refresh")


def test_otp_login_stores_refresh_token(gotrue, tmp_path):
    service = _service(gotrue, tmp_path)

    service.verify_otp(EMAIL, "123456")

    stored = _stored_login(tmp_path)
    assert (stored.token, stored.refresh_token) == ("access-1", "refresh-1")


@pytest.mark.skipif(os.name != "posix" or os.geteuid() == 0, reason="POSIX permissions that bind the user")
def test_read_only_config_keeps_refresh_token_unspent(gotrue, tmp_path):
    login = gotrue.issue()
    gotrue.access_tokens.pop(login["access_token"])
    _store_login(tmp_path, login["access_token"], login["refresh_token"])
    (tmp_path / "config.json").chmod(0o400)
    tmp_path.chmod(0o500)
    try:
        service = _service(gotrue, tmp_path)

        assert not service.is_logged_in()
        assert list(gotrue.refresh_tokens) == [login["refresh_token"]]
    finally:
        tmp_path.chmod(0o700)


def test_logout_ends_server_session(gotrue, tmp_path):
    login = gotrue.issue()
    _store_login(tmp_path, login["access_token"], login["refresh_token"])
    service = _service(gotrue, tmp_path)

    assert service.remove_credentials(EMAIL)

    assert gotrue.refresh_tokens == {}
    assert gotrue.logout_scopes == ["local"]


def test_logout_renews_expired_access_token_to_end_server_session(gotrue, tmp_path):
    current = gotrue.issue()
    _store_login(tmp_path, current["access_token"], current["refresh_token"])
    other = gotrue.issue(email="other@example.com")
    gotrue.access_tokens.pop(other["access_token"])
    _store_login(tmp_path, other["access_token"], other["refresh_token"], email="other@example.com", default=False)
    service = _service(gotrue, tmp_path)

    assert service.remove_credentials("other@example.com")

    assert set(gotrue.refresh_tokens.values()) == {gotrue.access_tokens[current["access_token"]]}


def test_new_login_does_not_lend_its_token_to_forced_credentials(gotrue, tmp_path):
    _store_login(tmp_path, "expired-access", "revoked-refresh")
    service = _service(gotrue, tmp_path, forced_credentials=EMAIL)

    service.verify_otp("other@example.com", "123456")

    assert not service.is_logged_in()
    assert service.get_access_token() is None


def test_process_with_old_tokens_keeps_renewed_login(gotrue, tmp_path):
    login = gotrue.issue()
    _store_login(tmp_path, login["access_token"], login["refresh_token"])
    long_running = _service(gotrue, tmp_path)
    gotrue.access_tokens.pop(login["access_token"])
    _service(gotrue, tmp_path)

    long_running.get_user()

    stored = _stored_login(tmp_path)
    assert (stored.token, stored.refresh_token) == ("access-2", "refresh-2")


def test_process_with_old_login_keeps_api_key_that_replaced_it(gotrue, tmp_path):
    login = gotrue.issue()
    _store_login(tmp_path, login["access_token"], login["refresh_token"])
    long_running = _service(gotrue, tmp_path)
    other = _service(gotrue, tmp_path)
    other.remove_credentials(EMAIL)
    other.add_credentials(Credentials.create_credentials(EMAIL, CredentialType.KEY, "api-key", EMAIL))

    long_running.get_user()

    stored = _stored_login(tmp_path)
    assert (stored.type, stored.token) == (CredentialType.KEY, "api-key")


def test_process_with_old_login_does_not_restore_it_after_logout(gotrue, tmp_path):
    login = gotrue.issue()
    _store_login(tmp_path, login["access_token"], login["refresh_token"])
    long_running = _service(gotrue, tmp_path)
    _service(gotrue, tmp_path).remove_credentials(EMAIL)

    long_running.get_user()

    data = ConfigStore(tmp_path).get_object(CONFIG_CREDENTIALS)
    assert data is not None
    assert CredentialsConfig(**data).credentials == {}


def test_removing_login_without_tokens_keeps_current_session(gotrue, tmp_path):
    current = gotrue.issue()
    gotrue.access_tokens.pop(current["access_token"])
    _store_login(tmp_path, current["access_token"], current["refresh_token"])
    config = CredentialsConfig(**(ConfigStore(tmp_path).get_object(CONFIG_CREDENTIALS) or {}))
    config.add_credentials(Credentials.create_credentials("old", CredentialType.INTERACTIVE, "", "old@example.com"))
    ConfigStore(tmp_path).set_object(CONFIG_CREDENTIALS, config.model_dump())
    service = _service(gotrue, tmp_path)

    assert service.remove_credentials("old")

    assert gotrue.logout_scopes == []
    assert service.is_logged_in()


def test_new_login_for_same_email_ends_previous_session(gotrue, tmp_path):
    login = gotrue.issue()
    _store_login(tmp_path, login["access_token"], login["refresh_token"])
    service = _service(gotrue, tmp_path)
    previous_session = gotrue.access_tokens[login["access_token"]]

    service.verify_otp(EMAIL, "123456")

    assert previous_session not in gotrue.refresh_tokens.values()
    stored = _stored_login(tmp_path)
    assert gotrue.refresh_tokens.get(str(stored.refresh_token)) is not None


@pytest.mark.skipif(os.name != "posix" or os.geteuid() == 0, reason="POSIX permissions that bind the user")
def test_new_login_that_cannot_be_saved_keeps_previous_session(gotrue, tmp_path):
    login = gotrue.issue()
    _store_login(tmp_path, login["access_token"], login["refresh_token"])
    service = _service(gotrue, tmp_path)
    previous_session = gotrue.access_tokens[login["access_token"]]
    (tmp_path / "config.json").chmod(0o400)
    tmp_path.chmod(0o500)
    try:
        service.verify_otp(EMAIL, "123456")
    finally:
        tmp_path.chmod(0o700)

    assert previous_session in gotrue.refresh_tokens.values()


def test_process_keeps_its_account_when_another_process_replaces_the_entry(gotrue, tmp_path):
    login = gotrue.issue()
    _store_login(tmp_path, login["access_token"], login["refresh_token"])
    long_running = _service(gotrue, tmp_path)
    other = _service(gotrue, tmp_path)
    other.remove_credentials(EMAIL)
    other.add_credentials(Credentials.create_credentials(EMAIL, CredentialType.KEY, "api-key", "other@example.com"))

    long_running.get_user()

    current = long_running.get_current_credentials()
    assert current is not None
    assert (current.type, current.email) == (CredentialType.INTERACTIVE, EMAIL)


def test_save_keeps_logins_when_stored_credentials_do_not_parse(gotrue, tmp_path):
    first = gotrue.issue()
    _store_login(tmp_path, first["access_token"], first["refresh_token"])
    second = gotrue.issue(email="other@example.com")
    _store_login(tmp_path, second["access_token"], second["refresh_token"], email="other@example.com", default=False)
    service = _service(gotrue, tmp_path)
    ConfigStore(tmp_path).set_object(CONFIG_CREDENTIALS, {"credentials": "not credentials"})

    service.set_default_credentials("other@example.com")

    data = ConfigStore(tmp_path).get_object(CONFIG_CREDENTIALS)
    assert data is not None
    stored = CredentialsConfig(**data)
    assert (sorted(stored.credentials), stored.default) == (sorted([EMAIL, "other@example.com"]), "other@example.com")


def test_command_saves_last_used_time(gotrue, tmp_path):
    login = gotrue.issue()
    _store_login(tmp_path, login["access_token"], login["refresh_token"], last_used=LONG_AGO)

    _service(gotrue, tmp_path).get_user()

    assert _stored_login(tmp_path).last_used > LONG_AGO


def test_process_with_old_tokens_saves_last_used_time(gotrue, tmp_path):
    login = gotrue.issue()
    _store_login(tmp_path, login["access_token"], login["refresh_token"], last_used=LONG_AGO)
    long_running = _service(gotrue, tmp_path)
    gotrue.access_tokens.pop(login["access_token"])
    _service(gotrue, tmp_path)

    long_running.get_user()

    assert _stored_login(tmp_path).last_used > LONG_AGO


@pytest.mark.parametrize("path", ["/auth/v1/user", "/auth/v1/token"])
def test_login_server_error_is_not_an_expired_session(gotrue, tmp_path, path):
    login = gotrue.issue()
    gotrue.access_tokens.pop(login["access_token"])
    _store_login(tmp_path, login["access_token"], login["refresh_token"])
    gotrue.failures[path] = 503

    service = _service(gotrue, tmp_path)

    assert not service.is_logged_in()
    assert not service.has_expired_session()
    assert "503" in str(service.get_login_server_error())
    assert _stored_login(tmp_path).refresh_token == login["refresh_token"]


def test_unreachable_login_server_is_not_an_expired_session(tmp_path):
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        closed_url = f"http://127.0.0.1:{sock.getsockname()[1]}/auth/v1"
    _store_login(tmp_path, "access", "refresh")

    service = AuthService(GoTrueClient(base_url=closed_url, anon_key="anon"), ConfigStore(tmp_path))
    service.init()

    assert not service.is_logged_in()
    assert not service.has_expired_session()
    assert service.get_login_server_error() is not None


def test_renewal_uses_login_that_another_process_renewed(gotrue, tmp_path):
    login = gotrue.issue()
    gotrue.access_tokens.pop(login["access_token"])
    _store_login(tmp_path, login["access_token"], login["refresh_token"])
    # each process loads config.json when it starts
    late_store = ConfigStore(tmp_path)
    _service(gotrue, tmp_path)

    late = AuthService(GoTrueClient(base_url=gotrue.url, anon_key="anon"), late_store)
    late.init()

    assert late.is_logged_in()
    assert late.get_access_token() == "access-2"
    assert gotrue.refresh_requests == [login["refresh_token"]]


def test_renewal_retries_when_another_process_renews_at_the_same_time(gotrue, tmp_path):
    login = gotrue.issue()
    gotrue.access_tokens.pop(login["access_token"])
    _store_login(tmp_path, login["access_token"], login["refresh_token"])
    gotrue.before_refresh = lambda: _service(gotrue, tmp_path)

    service = _service(gotrue, tmp_path)

    assert service.is_logged_in()
    assert service.get_access_token() == "access-2"
    stored = _stored_login(tmp_path)
    assert (stored.token, stored.refresh_token) == ("access-2", "refresh-2")


def test_logout_ends_session_that_another_process_renewed(gotrue, tmp_path):
    login = gotrue.issue()
    _store_login(tmp_path, login["access_token"], login["refresh_token"])
    logout = _service(gotrue, tmp_path)
    gotrue.access_tokens.pop(login["access_token"])
    _service(gotrue, tmp_path)
    renewed = _stored_login(tmp_path)

    assert logout.remove_credentials(EMAIL)

    assert renewed.refresh_token not in gotrue.refresh_tokens


def test_new_login_ends_session_that_another_process_renewed(gotrue, tmp_path):
    login = gotrue.issue()
    _store_login(tmp_path, login["access_token"], login["refresh_token"])
    long_running = _service(gotrue, tmp_path)
    gotrue.access_tokens.pop(login["access_token"])
    _service(gotrue, tmp_path)
    renewed = _stored_login(tmp_path)

    long_running.verify_otp(EMAIL, "123456")

    assert renewed.refresh_token not in gotrue.refresh_tokens


@pytest.mark.skipif(os.name != "posix" or os.geteuid() == 0, reason="POSIX permissions that bind the user")
def test_next_save_writes_change_that_failed_to_save(gotrue, tmp_path):
    first = gotrue.issue()
    _store_login(tmp_path, first["access_token"], first["refresh_token"])
    second = gotrue.issue(email="other@example.com")
    _store_login(tmp_path, second["access_token"], second["refresh_token"], email="other@example.com", default=False)
    service = _service(gotrue, tmp_path)
    (tmp_path / "config.json").chmod(0o400)
    tmp_path.chmod(0o500)
    try:
        with pytest.raises(OSError):
            service.set_default_credentials("other@example.com")
    finally:
        tmp_path.chmod(0o700)
        (tmp_path / "config.json").chmod(0o600)

    service.get_user()

    data = ConfigStore(tmp_path).get_object(CONFIG_CREDENTIALS)
    assert data is not None
    assert CredentialsConfig(**data).default == "other@example.com"


def test_login_as_another_account_does_not_send_renewed_token(gotrue, tmp_path):
    login = gotrue.issue()
    gotrue.access_tokens.pop(login["access_token"])
    _store_login(tmp_path, login["access_token"], login["refresh_token"])
    service = _service(gotrue, tmp_path)
    assert service.is_logged_in()

    asyncio.run(service.login_otp("other@example.com"))

    assert gotrue.otp_authorizations == ["Bearer anon"]
