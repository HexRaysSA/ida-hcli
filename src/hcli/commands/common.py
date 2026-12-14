from __future__ import annotations

import questionary
import rich_click as click

from hcli.lib.api.customer import Customer, customer
from hcli.lib.auth import AuthService
from hcli.lib.config import config_store
from hcli.lib.console import console
from hcli.lib.constants import cli
from hcli.lib.constants.auth import CONFIG_LOGIN_EMAIL, Credentials

EXIT_MESSAGES: list[str] = []


async def safe_ask_async(questionary_obj, exit_message: str = "Operation cancelled."):
    """
    Wrapper for questionary ask_async() calls with KeyboardInterrupt handling.

    Args:
        questionary_obj: The questionary object (e.g., questionary.select(...))
        exit_message: Message to display when interrupted

    Returns:
        The result from questionary.ask_async()

    Raises:
        SystemExit: When user presses CTRL+C
    """
    try:
        return await questionary_obj.unsafe_ask_async()
    except KeyboardInterrupt:
        console.print(f"\n[yellow]{exit_message}[/yellow]")
        raise SystemExit(0)


async def login_with_prompts(
    auth_service: AuthService, name: str | None = None, force: bool = False
) -> Credentials | None:
    """Ask for a login method, log in, and return the new credentials, or None if the login failed.

    Raises:
        click.Abort: if hcli cannot send the OTP email.
    """
    selected = await safe_ask_async(
        questionary.select(
            "Choose login method:",
            choices=["Google OAuth", "Email (OTP)"],
            default="Google OAuth",
            style=cli.SELECT_STYLE,
        )
    )

    if selected == "Google OAuth":
        console.print("[blue]Starting OAuth login...[/blue]")
        return await auth_service.login_interactive(name=name, force=force)

    # Get the last used email for suggestions
    current_email = config_store.get_string(CONFIG_LOGIN_EMAIL, "")
    email = await safe_ask_async(questionary.text("Email address", default=current_email or ""))
    try:
        console.print(f"[blue]Sending OTP to {email}...[/blue]")
        await auth_service.login_otp(email, name=name, force=force)

        otp = await safe_ask_async(questionary.text("Enter the code received by email"))

        source = auth_service.verify_otp(email, otp, name=name)
        if source:
            config_store.set_string(CONFIG_LOGIN_EMAIL, email)
            console.print("[green]Login successful![/green]")
        else:
            console.print("[red]Login failed. Invalid OTP.[/red]")
        return source
    except Exception as e:
        console.print(f"[red]Login failed: {e}[/red]")
        raise click.Abort()


def exit_with_messages(code: int = 1) -> None:
    if EXIT_MESSAGES:
        for msg in EXIT_MESSAGES:
            console.print(msg)
    raise SystemExit(code)


async def select_customer() -> Customer | None:
    """
    Select a customer interactively or return the single customer if only one exists.

    Returns:
        Selected customer or None if no customers available
    """
    customers = await customer.get_customers()

    if len(customers) > 1:
        console.print("\n[bold]Available customers:[/bold]")
        for i, cust in enumerate(customers, 1):
            name_parts = []
            if cust.first_name:
                name_parts.append(cust.first_name)
            if cust.last_name:
                name_parts.append(cust.last_name)
            if cust.company:
                name_parts.append(f"({cust.company})")

            display_name = " ".join(name_parts) if name_parts else cust.email
            console.print(f"  {i}. [{cust.id}] {display_name}")

        choices = []
        for i, cust in enumerate(customers, 1):
            name_parts = []
            if cust.first_name:
                name_parts.append(cust.first_name)
            if cust.last_name:
                name_parts.append(cust.last_name)
            if cust.company:
                name_parts.append(f"({cust.company})")

            display_name = " ".join(name_parts) if name_parts else cust.email
            choices.append(f"{i}. [{cust.id}] {display_name}")

        selection = await safe_ask_async(
            questionary.select(
                "Select customer:",
                choices=choices,
                default=choices[0],
                style=cli.SELECT_STYLE,
            )
        )

        choice_num = int(selection.split(".")[0])

        return customers[choice_num - 1]

    elif len(customers) == 1:
        return customers[0]
    else:
        console.print("[red]No customers found[/red]")
        exit_with_messages(1)
        return None
