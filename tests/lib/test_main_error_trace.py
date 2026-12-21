"""The top-level error handler shows the traceback of a known error only in debug mode."""

import pytest
import rich_click as click
from click.testing import CliRunner

from hcli import main as main_module
from hcli.lib.api.common import APIError, AuthenticationError, NotFoundError, RateLimitError
from hcli.lib.util.io import NoSpaceError
from hcli.main import MainGroup


def run_failing_command(error: Exception):
    @click.group(cls=MainGroup)
    def cli():
        pass

    @cli.command()
    def fail():
        raise error

    return CliRunner().invoke(cli, ["fail"])


@pytest.mark.parametrize(
    ("error", "message", "tracebacks"),
    [
        (APIError("server said no", 500), "API Error: server said no", 0),
        (AuthenticationError("bad token", 401), "Authentication failed.", 0),
        (NotFoundError("no such thing", 404), "Resource not found: no such thing", 0),
        (RateLimitError("slow down", 429), "Rate limit exceeded.", 0),
        (NoSpaceError("somewhere", 10, 5), "No space left on device", 0),
        (RuntimeError("boom"), "Unexpected error: boom", 1),
    ],
)
def test_only_unexpected_error_shows_traceback(monkeypatch, error, message, tracebacks):
    # CI runs the tests with HCLI_DEBUG=1
    monkeypatch.setattr(main_module.ENV, "HCLI_DEBUG", False)

    result = run_failing_command(error)

    assert result.exit_code == 1
    assert message in result.output
    # click.Abort would reach Python uncaught, which prints a traceback of its own after the message
    assert isinstance(result.exception, SystemExit)
    assert result.output.count("Traceback (most recent call last)") == tracebacks


@pytest.mark.parametrize("error", [NotFoundError("no such thing", 404), RuntimeError("boom")])
def test_error_shows_traceback_in_debug_mode(monkeypatch, error):
    monkeypatch.setattr(main_module.ENV, "HCLI_DEBUG", True)

    result = run_failing_command(error)

    assert result.exit_code == 1
    assert isinstance(result.exception, SystemExit)
    assert "Traceback" in result.output
    assert type(error).__name__ in result.output
