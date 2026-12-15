import asyncio
import sys
from collections.abc import Callable
from functools import wraps

import questionary
import rich_click as click

from hcli.commands.common import login_with_prompts, safe_ask_async
from hcli.lib.auth import get_auth_service
from hcli.lib.console import console
from hcli.lib.constants.auth import CredentialType
from hcli.lib.util.io import get_hcli_display_command


def _can_prompt() -> bool:
    """Whether a person can answer a prompt: a terminal on both ends and no JSON output."""
    ctx = click.get_current_context(silent=True)
    params = ctx.params if ctx else {}
    if params.get("as_json") or params.get("json_output"):
        return False
    return sys.stdin.isatty() and sys.stdout.isatty()


async def ensure_login() -> None:
    """Exit with status 1 unless the user is logged in.

    When the stored login has expired and a person is at the terminal, offer to log in
    again; the command then continues with the new login.
    """
    auth_service = get_auth_service()
    if auth_service.is_logged_in():
        return

    server_error = auth_service.get_login_server_error()
    if server_error:
        console.print(f"[red]Cannot reach the Hex-Rays login server: {server_error}. Try again later.[/red]")
        sys.exit(1)

    if not auth_service.has_expired_session():
        console.print(f"[red]You are not logged in. Use '{get_hcli_display_command()} login'.[/red]")
        sys.exit(1)

    current_source = auth_service.get_current_credentials()
    email = current_source.email if current_source else "unknown"
    expired_message = f"[red]Your session {email} has expired, use '{get_hcli_display_command()} login'.[/red]"
    if not _can_prompt() or not auth_service.can_store_credentials():
        console.print(expired_message)
        sys.exit(1)

    console.print(f"[yellow]Your session {email} has expired.[/yellow]")
    try:
        if not await safe_ask_async(questionary.confirm("Log in now?", default=True)):
            console.print(expired_message)
            sys.exit(1)

        # a login makes its credentials the default, but this command must keep the credentials it started with
        default_name = auth_service.get_default_credentials_name()
        try:
            source = await login_with_prompts(auth_service)
        finally:
            if default_name and auth_service.get_default_credentials_name() != default_name:
                auth_service.set_default_credentials(default_name)
    except SystemExit as e:
        # the prompts exit with status 0 on Ctrl-C, but the command did not run
        if e.code == 0:
            sys.exit(1)
        raise
    if auth_service.is_logged_in():
        return
    if source and source.email != email:
        console.print(f"[red]You logged in as {source.email}, but this command uses the credentials of {email}.[/red]")
    sys.exit(1)


def require_auth(f: Callable) -> Callable:
    """Decorator to require authentication before executing a command."""

    @wraps(f)
    def wrapper(*args, **kwargs):
        get_auth_service().init()
        asyncio.run(ensure_login())
        return f(*args, **kwargs)

    return wrapper


def async_command(f: Callable) -> Callable:
    """Decorator to run async functions in Click commands."""

    @wraps(f)
    def wrapper(*args, **kwargs):
        try:
            loop = asyncio.get_running_loop()
        except RuntimeError:
            loop = None

        if loop and loop.is_running():
            # Running inside an existing loop (e.g. inside another async click command)
            return f(*args, **kwargs)  # returns coroutine; the caller must await
        else:
            return asyncio.run(f(*args, **kwargs))  # standalone CLI entrypoint

    return wrapper


class PassthroughCommand(click.RichCommand):
    """Command class for commands whose arguments belong to another program.

    HCLI parses nothing but a leading `--help`: everything else reaches the
    program verbatim, including options that HCLI defines elsewhere, so
    `... exec -m pip --help` describes pip rather than HCLI.

    A `--` where the program's arguments start is HCLI's separator and is
    dropped, both because it reads well and because older releases required
    it. Later ones belong to the program. Pass the separator along by
    doubling it.
    """

    def parse_args(self, ctx: click.Context, args: list[str]) -> list[str]:
        if not args or args[0] in ctx.help_option_names:
            return super().parse_args(ctx, args)

        index = self._get_passthrough_index()
        if index < len(args) and args[index] == "--":
            args = args[:index] + args[index + 1 :]

        # everything past this `--` is an argument, never an option
        return super().parse_args(ctx, ["--", *args])

    def _get_passthrough_index(self) -> int:
        """Report how many arguments HCLI claims before the program's own."""
        count = 0
        for param in self.params:
            if isinstance(param, click.Argument):
                if param.nargs < 0:
                    break
                count += param.nargs
        return count


class BaseCommand(click.RichCommand):
    """Base command class with optional authentication."""

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)


class AuthCommand(BaseCommand):
    """Command class that requires authentication."""

    def __init__(self, *args, auth_type: str | None = None, **kwargs):
        super().__init__(*args, **kwargs)
        self.auth_type = auth_type

    def requires_auth(self, ctx: click.Context) -> bool:
        """Whether this invocation needs a login; a command whose options can make it local overrides it."""
        return True

    def invoke(self, ctx: click.Context):
        """Override invoke to check authentication before execution."""
        if not self.requires_auth(ctx):
            return super().invoke(ctx)

        # Get forced credentials from global option
        forced_credentials = None
        if ctx.obj and "auth_credentials" in ctx.obj:
            forced_credentials = ctx.obj["auth_credentials"]

        # Initialize auth service with forced source
        auth_service = get_auth_service()
        auth_service.init(forced_credentials=forced_credentials)

        # Determine auth type priority: decorator > global option > auto
        forced_auth_type = self.auth_type
        if not forced_auth_type and ctx.obj and "auth" in ctx.obj:
            forced_auth_type = ctx.obj["auth"]

        # Validate auth type if specified
        if forced_auth_type and forced_auth_type not in CredentialType.VALID_TYPES:
            console.print(
                f"[red]Invalid auth type '{forced_auth_type}'. Must be '{CredentialType.INTERACTIVE}' or '{CredentialType.KEY}'.[/red]"
            )
            sys.exit(1)

        # Validate forced credentials exists
        if forced_credentials:
            current_source = auth_service.get_current_credentials()
            if not current_source or current_source.name != forced_credentials:
                available_sources = [s.name for s in auth_service.list_credentials()]
                console.print(f"[red]Credentials '{forced_credentials}' not found.[/red]")
                if available_sources:
                    console.print(f"Available credentials: {', '.join(available_sources)}")
                else:
                    console.print(
                        f"No credentials available. Use '{get_hcli_display_command()} login' or '{get_hcli_display_command()} auth key install'."
                    )
                sys.exit(1)

        asyncio.run(ensure_login())

        # If auth type is forced, validate current auth matches
        if forced_auth_type:
            current_auth = auth_service.get_auth_type()
            if current_auth["type"] != forced_auth_type:
                console.print(
                    f"[red]Authentication type mismatch. Required: '{forced_auth_type}', current: '{current_auth['type']}'.[/red]"
                )
                if forced_auth_type == CredentialType.INTERACTIVE:
                    console.print(
                        f"[yellow]Please use '{get_hcli_display_command()} login' to authenticate interactively.[/yellow]"
                    )
                else:
                    console.print(
                        f"[yellow]Please set an API key using '{get_hcli_display_command()} auth key install' or HCLI_API_KEY environment variable.[/yellow]"
                    )
                sys.exit(1)

        # Call parent invoke
        return super().invoke(ctx)


# Click command decorators
def auth_command(*args, auth_type: str | None = None, **kwargs):
    """Decorator for creating an authenticated command."""
    kwargs.setdefault("cls", AuthCommand)

    def decorator(f):
        # Create the command with auth_type parameter
        command_kwargs = kwargs.copy()
        if "cls" in command_kwargs:
            # Pass auth_type to the AuthCommand class
            original_cls = command_kwargs["cls"]

            class AuthCommandWithType(original_cls):  # type: ignore[misc, valid-type]
                def __init__(self, *cmd_args, **cmd_kwargs):
                    super().__init__(*cmd_args, auth_type=auth_type, **cmd_kwargs)

            command_kwargs["cls"] = AuthCommandWithType

        return click.command(*args, **command_kwargs)(f)

    return decorator
