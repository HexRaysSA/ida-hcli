"""The top-level error handler shows the traceback of an error only in debug mode."""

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
    ("error", "message"),
    [
        (APIError("server said no", 500), "API Error: server said no"),
        (AuthenticationError("bad token", 401), "Authentication failed."),
        (NotFoundError("no such thing", 404), "Resource not found: no such thing"),
        (RateLimitError("slow down", 429), "Rate limit exceeded."),
        (NoSpaceError("somewhere", 10, 5), "No space left on device"),
        (RuntimeError("boom"), "Unexpected error: boom"),
    ],
)
def test_error_exits_without_traceback(error, message):
    result = run_failing_command(error)

    assert result.exit_code == 1
    assert message in result.output
    # click.Abort would reach Python uncaught, which prints a traceback after the message
    assert isinstance(result.exception, SystemExit)
    assert "Traceback" not in result.output


@pytest.mark.parametrize("error", [NotFoundError("no such thing", 404), RuntimeError("boom")])
def test_error_shows_traceback_in_debug_mode(monkeypatch, error):
    monkeypatch.setattr(main_module.ENV, "HCLI_DEBUG", True)

    result = run_failing_command(error)

    assert result.exit_code == 1
    assert isinstance(result.exception, SystemExit)
    assert "Traceback" in result.output
    assert type(error).__name__ in result.output
