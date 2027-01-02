"""Labels for widely used tool servers, chosen by reading what their tools do.

The server is known by the command or address that the user typed, never by what the server says
about itself. Tools that are missing here, such as new ones, are guessed from their name.
"""

import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass

from bufferstop.models import Label

_U, _P, _E, _D = Label.UNTRUSTED, Label.PRIVATE, Label.EXTERNAL, Label.DESTRUCTIVE


@dataclass(frozen=True)
class KnownServer:
    package: str
    labels: Mapping[str, frozenset[Label]]
    remark: str  # What the person should check.


def _labels(*groups: tuple[str, set[Label]]) -> dict[str, frozenset[Label]]:
    return {name: frozenset(labels) for names, labels in groups for name in names.split()}


# Dropping a file on a page uploads it, which the name does not say.
_DROP = _labels(("browser_drop", set(Label)))
# Only for a browser without the user's logins. What it shows is then public, and a click
# cannot use an account. Running code and sending files are left to the guess, which is strict.
_PLAYWRIGHT = _DROP | _labels(
    (
        "browser_console_messages browser_find browser_network_request browser_network_requests "
        "browser_snapshot browser_take_screenshot browser_wait_for",
        {_U},
    ),
    (
        "browser_click browser_drag browser_fill_form browser_handle_dialog browser_hover "
        "browser_navigate browser_navigate_back browser_press_key browser_select_option "
        "browser_tabs browser_type",
        {_U, _E},
    ),
    ("browser_close browser_emulate_media browser_resize", set()),
)
# These change files on this computer and send nothing out.
_FILESYSTEM = _labels(("edit_file move_file write_file", {_D}), ("create_directory", set()))
# Only for a browser without logins that cannot open files on this computer. Running code, sending
# files, heap snapshots and the person's own comments are left to the guess.
_CHROME = _labels(
    (
        "close_page get_console_message get_css_styles get_network_request list_console_messages "
        "list_network_requests list_pages performance_analyze_custom_track "
        "performance_analyze_insight resize_page select_page take_screenshot take_snapshot "
        "wait_for",
        {_U},
    ),
    (
        "click drag emulate fill fill_form handle_dialog hover lighthouse_audit navigate_page "
        "new_page performance_start_trace performance_stop_trace press_key type_text",
        {_U, _E},
    ),
)
# The question goes to Context7, and the answer is text that anyone can publish there.
_CONTEXT7 = _labels(("query-docs resolve-library-id", {_U, _E}))
# These only read, but one is a POST request and the others have names that say too little.
_NOTION = _labels(
    (
        "API-get-user API-get-users API-post-search API-query-data-source API-retrieve-a-comment",
        {_U, _P},
    ),
)
# The documentation is public, and the address or question goes to AWS.
_AWS_DOCS = _labels(
    (
        "read_documentation read_sections recommend search_documentation search_table",
        {_U, _E},
    ),
)
_DUCKDUCKGO = _labels(("fetch_content search", {_U, _E}), ("expand_link", {_U}))
# These change only the repository on this computer. A commit or checkout can run its hooks.
_GIT = _labels(
    ("git_branch git_remote", {_U, _P}),
    ("git_add git_create_branch", set()),
    ("git_checkout git_commit git_merge git_reset", {_D}),
)
# The first two only read, which their names hide. Others see a reply, as they do a comment.
_ATLASSIAN = _labels(
    ("jira_get_create_fields jira_get_request_type_fields", {_U, _P}),
    ("confluence_reply_to_comment", {_E, _D}),
)
_KNOWN = {
    "@playwright/mcp": KnownServer(
        "@playwright/mcp",
        _PLAYWRIGHT,
        "Pages count as public. Add `private` to the tools that read them if the browser can "
        "open internal sites.",
    ),
    "chrome-devtools-mcp": KnownServer(
        "chrome-devtools-mcp",
        _CHROME,
        "Pages count as public. Add `private` to the tools that read them if the browser can "
        "open internal sites, or if ~/.config/cd4a/config.json sets another browser or profile.",
    ),
    "@upstash/context7-mcp": KnownServer(
        "@upstash/context7-mcp",
        _CONTEXT7,
        "Add `private` to query-docs if you signed in to Context7 and it holds private "
        "documentation.",
    ),
    "@notionhq/notion-mcp-server": KnownServer(
        "@notionhq/notion-mcp-server",
        _NOTION,
        "Every tool that changes something in Notion needs approval, as others may see it.",
    ),
    "@modelcontextprotocol/server-filesystem": KnownServer(
        "@modelcontextprotocol/server-filesystem",
        _FILESYSTEM,
        "Keep `external` on the tools that write if the folder is shared or synced.",
    ),
}
# From PyPI. Kept apart, as anyone could have taken the same name on npm.
_KNOWN_PYTHON = {
    "awslabs.aws-documentation-mcp-server": KnownServer(
        "awslabs.aws-documentation-mcp-server",
        _AWS_DOCS,
        "Nothing it returns counts as private, as AWS's documentation is public.",
    ),
    "duckduckgo-mcp-server": KnownServer(
        "duckduckgo-mcp-server",
        _DUCKDUCKGO,
        "Pages count as public. Add `private` to fetch_content if this computer can open "
        "internal sites.",
    ),
    "mcp-server-git": KnownServer(
        "mcp-server-git",
        _GIT,
        "Commits, merges and checkouts need approval, as they can run the repository's hooks.",
    ),
    "mcp-atlassian": KnownServer(
        "mcp-atlassian",
        _ATLASSIAN,
        "Every tool that changes something in Jira or Confluence needs approval, as others may "
        "see it.",
    ),
}
# Hosted servers that anyone can use without an account, so nothing they return is private. What the
# agent asks goes to the operator.
_PUBLIC = "Nothing it returns counts as private, as it only has public {}."
_KNOWN_URLS = {
    "https://docs.mcp.cloudflare.com/mcp": KnownServer(
        "the Cloudflare documentation server",
        _labels(
            ("search_cloudflare_documentation", {_U, _E}),
            ("migrate_pages_to_workers_guide", {_U}),
        ),
        _PUBLIC.format("documentation"),
    ),
    "https://knowledge-mcp.global.api.aws": KnownServer(
        "the AWS Knowledge server",
        _labels(
            (
                "aws___get_regional_availability aws___read_documentation aws___retrieve_skill "
                "aws___search_documentation",
                {_U, _E},
            ),
            ("aws___list_regions", {_U}),
        ),
        _PUBLIC.format("documentation"),
    ),
    "https://learn.microsoft.com/api/mcp": KnownServer(
        "the Microsoft Learn server",
        _labels(
            (
                "microsoft_code_sample_search microsoft_docs_fetch microsoft_docs_search",
                {_U, _E},
            ),
        ),
        _PUBLIC.format("documentation"),
    ),
    "https://mcp.context7.com/mcp": KnownServer(
        "the Context7 server", _CONTEXT7, _PUBLIC.format("documentation")
    ),
    "https://mcp.deepwiki.com/mcp": KnownServer(
        "the DeepWiki server",
        _labels(("ask_wiki_question read_wiki_contents read_wiki_structure", {_U, _E})),
        _PUBLIC.format("repositories"),
    ),
    "https://mcp.grep.app": KnownServer(
        "the grep.app server",
        _labels(("searchGitHub", {_U, _E})),
        _PUBLIC.format("repositories"),
    ),
}
# A version, but not another source, such as "npm:other-package" or a URL.
_PACKAGE = re.compile(r"((?:@[\w.-]+/)?[\w.-]+)(?:@[\w.^~-]+)?", re.ASCII)
_PYTHON_PACKAGE = re.compile(r"([\w.-]+)(?:(?:@|==)[\w.+!-]+)?", re.ASCII)


@dataclass(frozen=True)
class _Condition:
    """What the command must look like. If it does not, only `otherwise` is known."""

    needed: frozenset[str]
    options: re.Pattern[str]
    otherwise: KnownServer | None


_CONDITIONS = {
    "@playwright/mcp": _Condition(
        frozenset({"--isolated"}),
        # None of these lets the browser use an account. --no-sandbox and others are left out on
        # purpose.
        re.compile(
            r"--(?:isolated|headless|browser=\w+|viewport-size=[\dx,]+|device=[\w ]+)", re.ASCII
        ),
        KnownServer(
            "@playwright/mcp",
            _DROP,
            "The browser may be signed in to your accounts, so the draft is strict. With "
            "--isolated as an option of the server, it allows ordinary browsing.",
        ),
    ),
    "chrome-devtools-mcp": _Condition(
        frozenset({"--isolated", "--no-file-navigations"}),
        re.compile(
            r"--(?:isolated|headless|no-(?:file-navigations|performance-crux|usage-statistics)"
            r"|channel=\w+|viewport=\d+x\d+)",
            re.ASCII,
        ),
        KnownServer(
            "chrome-devtools-mcp",
            {},
            "The browser may be signed in to your accounts and can open files on this computer, "
            "so the draft is strict. With --isolated and --no-file-navigations as options of the "
            "server, it allows ordinary browsing.",
        ),
    ),
    # A key gives access to the private documentation of its account, or to more tools.
    "@upstash/context7-mcp": _Condition(frozenset(), re.compile(r"(?!)"), None),
}


def known_server(command: Sequence[str], env: Sequence[str]) -> KnownServer | None:
    """Recognise `npx [-y] package[@version] options` and `uvx package[@version] options`."""
    if len(command) > 1 and command[0] == "uvx":
        found = _PYTHON_PACKAGE.fullmatch(command[1])
        return None if found is None else _KNOWN_PYTHON.get(found[1])
    if not command or command[0] not in ("npx", "bunx"):
        return None
    words = list(command[1:])
    while words and words[0] in ("-y", "--yes"):
        words.pop(0)
    package = _PACKAGE.fullmatch(words.pop(0)) if words else None
    if package is None:
        return None
    condition = _CONDITIONS.get(package[1])
    if condition is not None:
        # A setting in the environment could do what the options must not.
        safe = all(condition.options.fullmatch(word) for word in words) and not env
        if not safe or not condition.needed.issubset(words):
            return condition.otherwise
    return _KNOWN.get(package[1])


def known_url(url: str, *, signed_in: bool) -> KnownServer | None:
    """Recognise a hosted server by its exact address. An account could hold private data."""
    return None if signed_in else _KNOWN_URLS.get(url.removesuffix("/"))
