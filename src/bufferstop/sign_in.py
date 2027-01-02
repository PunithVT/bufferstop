"""Browser sign-in to tool servers over HTTP. The SDK does the OAuth part."""

from functools import partial
from pathlib import Path

import httpx2
from mcp.client.oauth import (
    AuthorizationFailedError,
    FileOAuthStore,
    OAuthApp,
    OAuthError,
    PreRegistrationRequiredError,
    UserAuth,
    authorize_in_browser,
)

from bufferstop.http_client import LimitedClient
from bufferstop.tokens import ConfigError

# A different path for each sign-in service, so that one cannot pass off its answer as another's.
_REDIRECT = "http://127.0.0.1:0/{issuer_hash}/callback"


def stored_sign_in(url: str, folder: Path) -> UserAuth:
    """Adds the stored token to requests, and renews it. It never opens the browser.

    A tool server could otherwise make a sign-in page appear in the middle of the agent's work.
    """
    return _app(folder).auth(url, user_id="local")


async def sign_in(url: str, folder: Path) -> None:
    """Open the sign-in page in the browser, and store the token."""
    auth = _app(folder).auth(url, user_id="local")
    try:
        await authorize_in_browser(auth)
    except PreRegistrationRequiredError:
        raise ConfigError(
            f"{url} only accepts programs that were registered with it beforehand. If it also "
            "accepts a token, use that instead"
        ) from None
    except AuthorizationFailedError as exc:
        # The server's own description is left out. It could be anything.
        declined = exc.reason == "access_denied"
        problem = "it was declined" if declined else "it was not finished"
        raise ConfigError(f"no sign-in to {url}: {problem}") from None
    except OAuthError as exc:
        raise ConfigError(f"no sign-in to {url}: {type(exc).__name__} ({exc.reason})") from None


def _app(folder: Path) -> OAuthApp:
    return OAuthApp(
        "Bufferstop",
        store=FileOAuthStore(folder, encryption_key=None),
        redirect_uri=_REDIRECT,
        http_client_factory=partial(LimitedClient, timeout=httpx2.Timeout(30)),
    )
