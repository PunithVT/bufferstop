"""Drafts a policy from the tools that the servers list, for a person to review.

A server could choose misleading names, so a guess is only a starting point. Where a name leaves
doubt, the guess is strict. Descriptions and hints from a server can add a label or a remark,
never remove one.
"""

import re
from collections.abc import Container, Iterator, Mapping

import yaml
from mcp.types import Tool

from bufferstop.detectors.injection import find_injection_in_value
from bufferstop.models import Action, Label
from bufferstop.policy.known import KnownServer
from bufferstop.policy.schema import Policy, PolicyError
from bufferstop.text import clean

_MAX_NAME = 128  # The limit in the MCP specification.

_READ = frozenset(
    "read get list search find fetch query lookup show view describe count check browse crawl "
    "scrape download open status diff log history select retrieve load export summarize "
    "tree".split()
)
_SEND = frozenset(
    "send email mail post publish share tweet reply comment notify forward upload push submit "
    "message invite webhook dm sms call".split()
)
_CHANGE = frozenset(
    "write edit create import add update delete remove drop set move rename copy insert upsert "
    "append replace patch put merge fork commit checkout reset close cancel archive assign approve "
    "reject refund pay transfer buy order book schedule install uninstall enable disable start "
    "stop restart deploy clear purge save modify change fill click press type drag select".split()
)
_RUN = frozenset("run execute exec eval evaluate shell bash terminal sql python".split())
# After a word like "get", these name a thing and not what is done.
_ALSO_NOUNS = frozenset(
    "email mail post share tweet reply comment message invite webhook sms call commit fork patch "
    "order book schedule install deploy copy type".split()
)
_WEB = frozenset(
    "web website url fetch browse browser http internet crawl scrape navigate download news "
    "online".split()
)
# Nouns for content that is sensitive, and that outsiders do not usually write.
_OWN = frozenset(
    "customer client account contact balance payment invoice salary employee patient user profile "
    "config setting credential secret password env environment".split()
)
# After these, a name may say a second thing that the tool does.
_JOINS = frozenset("and or then".split())
_HARMLESS = frozenset(
    "ago time date timezone clock ping version calculate calculator current".split()
)
# These say "web" only if the tool takes an address. Otherwise it may be a file in an account.
_MAYBE_WEB = frozenset({"download", "online", "url"})
_KEYS = frozenset({"id", "ids", "key"})
_ADDRESSES = frozenset("url uri link href endpoint webhook host domain".split())
_FILES = frozenset("attachment file filename filepath path".split())
_RECIPIENTS = frozenset("to cc bcc recipient recipients channel".split())

_RISKY_TEXT = re.compile(
    r"\b(?:sends?|uploads?|publish(?:es)?|posts?|deletes?|removes?|overwrites?|executes?|runs?"
    r"|writes?|modif(?:y|ies))\b",
    re.IGNORECASE,
)

_HEADER = """\
# Drafted by Bufferstop from the names of the tools. Review every tool before you rely on it:
# a wrong label is a gap in the protection, and a tool server can choose misleading names.
#
# action:  allow | deny | require_approval (blocked unless you use --api-url)
# labels:  untrusted   = returns content an attacker may have written
#          private     = returns sensitive data
#          external    = can send data out
#          destructive = changes or deletes something, or runs code
#
# A session that has seen untrusted content and private data cannot use external tools.
# Tools that change something are also external, because others may see the change. Remove
# that label if the change stays on this computer.
#
# Where a name leaves doubt, the draft is strict. Start the gateway with --watch to see
# what the policy would block, without blocking anything.
# All settings: https://github.com/PunithVT/bufferstop/blob/main/policies/default.yaml
version: 1

tools:
"""

_NONE_KNOWN: Mapping[str, KnownServer] = {}


def draft_policy(
    tools: list[Tool],
    servers: Container[str] = (),
    known: Mapping[str, KnownServer] = _NONE_KNOWN,
) -> str:
    """Return the text of a policy.

    `servers` are the names that tools start with, if any. `known` has those among them, or
    "" for the only server, whose tools were reviewed.
    """
    listed: dict[str, Tool] = {}
    for tool in tools:
        if listed.setdefault(tool.name, tool) != tool:
            raise PolicyError("the tool server lists the same tool twice, with differences")
    drafted = [name for name in listed if len(name) <= _MAX_NAME]
    lines = [line for name in drafted for line in _entry(listed[name], servers, known)]
    for name in listed.keys() - set(drafted):
        lines.append(f"  # Left out, because its name is too long: {clean(name, 60)}")
    notes = ""
    for server, found in known.items():
        notes += f"# {server or 'This server'} was recognised as {found.package}.\n"
        notes += f"# CHECK: {found.remark}\n"
    text = _HEADER + "\n".join(lines) + "\n"
    if not drafted:
        text = text.replace("\ntools:\n", "\ntools: {}\n")
    text = text.replace("\ntools:", f"\n{notes}tools:", 1)
    # The names come from the server, so make sure that the file says what was meant.
    if Policy.model_validate(yaml.safe_load(text)).tools.keys() != set(drafted):
        raise PolicyError("the names of the tools cannot be written to a policy")
    return text


def _entry(tool: Tool, servers: Container[str], known: Mapping[str, KnownServer]) -> Iterator[str]:
    action, labels, remarks = _guess(tool, servers)
    prefix, _, rest = tool.name.partition("__")
    server, own_name = (prefix, rest) if rest and prefix in servers else ("", tool.name)
    # A description with instructions for the agent is still denied.
    if action is not Action.DENY and server in known and own_name in known[server].labels:
        labels, remarks = set(known[server].labels[own_name]), []
        action = _action(labels)
    if tool.description and tool.description.strip():
        yield f"  # {clean(' '.join(tool.description.split()), 90)}"
    for remark in remarks:
        yield f"  # CHECK: {remark}"
    # Quoted unless it is an ordinary name, so that it stays on one line.
    style = None if re.fullmatch(r"[\w-]+", tool.name, re.ASCII) else '"'
    key = yaml.safe_dump(tool.name, default_style=style, width=10_000)
    yield f"  {key.removesuffix('...\n').rstrip()}:"
    yield f"    action: {action}"
    if labels:
        yield f"    labels: [{', '.join(label for label in Label if label in labels)}]"


def _guess(tool: Tool, servers: Container[str]) -> tuple[Action, set[Label], list[str]]:
    prefix, _, rest = tool.name.partition("__")
    own_name = rest if rest and prefix in servers else tool.name
    verbs, words = _verbs(own_name), _words(tool.name)
    arguments = set()
    properties = tool.input_schema.get("properties")
    for name, schema in properties.items() if isinstance(properties, dict) else ():
        if isinstance(schema, dict) and schema.get("type") == "boolean":
            continue  # Such as "include_links", which is no address.
        arguments |= {"to"} if name == "to" else _words(name) - {"to"}
    hints = tool.annotations

    reads, sends = bool(verbs & _READ), bool(verbs & _SEND)
    changes, runs = bool(verbs & _CHANGE), bool(verbs & _RUN)
    address = bool(arguments & _ADDRESSES)
    public = bool(words & (_WEB if address else _WEB - _MAYBE_WEB))
    # Without an address or a key, it stays open where a download comes from.
    web = public or address or bool(words & _MAYBE_WEB and not arguments & _KEYS)
    labels: set[Label] = set()
    remarks: list[str] = []
    own_words = _words(own_name)
    if own_words <= _HARMLESS | _READ | {"convert"} and own_words & _HARMLESS:
        pass
    elif runs or not (reads or sends or changes or web):
        labels |= set(Label)
        remarks.append(
            "it seems to run code, so it gets every label."
            if runs
            else "the name does not say what it does, so it gets every label."
        )
    else:
        if reads:
            labels |= {Label.UNTRUSTED, Label.PRIVATE}
            if public:
                labels.discard(Label.PRIVATE)
            elif words & _OWN:
                labels.discard(Label.UNTRUSTED)
        if sends:
            labels.add(Label.EXTERNAL)
            if "upload" in verbs:
                labels.add(Label.PRIVATE)
        if changes:
            labels |= {Label.DESTRUCTIVE, Label.EXTERNAL}
    if web:
        labels |= {Label.UNTRUSTED, Label.EXTERNAL}  # An address can carry data out.
    if reads and not (sends or changes or runs):
        arguments.discard("channel")  # The one that is read.
        if "from" in arguments:
            arguments.discard("to")  # A range of time, or whose messages to find.
    if arguments & _RECIPIENTS:
        labels.add(Label.EXTERNAL)
    if hints is not None and hints.open_world_hint:
        labels.add(Label.UNTRUSTED)
        # Servers say this of every tool that uses an online service. Reading there sends nothing
        # out, and as `external` it would be blocked after the first message that it reads.
        if labels != {Label.UNTRUSTED, Label.PRIVATE} or not hints.read_only_hint:
            labels.add(Label.EXTERNAL)
    if Label.EXTERNAL in labels and not reads and arguments & _FILES:
        labels.add(Label.PRIVATE)  # The file leaves in the same call.
    if hints is not None and hints.destructive_hint and not hints.read_only_hint:
        labels.add(Label.DESTRUCTIVE)

    mentioned = _RISKY_TEXT.search(tool.description or "")
    if mentioned and not labels & {Label.EXTERNAL, Label.DESTRUCTIVE}:
        remarks.append(f"the description says '{mentioned[0].lower()}'. Is a label missing?")
    data = tool.model_dump(mode="json", by_alias=True, exclude_none=True)
    # As when the tools are listed: honest descriptions often tell which tool to call first.
    if find_injection_in_value(data) - {"tool_request"}:
        remarks = ["it seems to contain instructions for the agent, so it is denied."]
        return Action.DENY, labels, remarks
    return _action(labels), labels, remarks


def _action(labels: set[Label]) -> Action:
    return Action.REQUIRE_APPROVAL if Label.DESTRUCTIVE in labels else Action.ALLOW


def _split(name: str) -> list[str]:
    """The words of a name in snake_case, kebab-case or camelCase."""
    return [word.lower() for word in re.findall(r"[A-Z]+(?![a-z])|[A-Z]?[a-z]+", name)]


def _verbs(name: str) -> set[str]:
    """The words that can say what a tool does, so "get_commit" does not commit."""
    found = set()
    after_read = False
    for word in _split(name):
        if not (after_read and word in _ALSO_NOUNS):
            found.add(word)
        # To open something can also be to create it.
        after_read = word in _READ - {"open"} or (after_read and word not in _JOINS)
    return found


def _words(name: str) -> set[str]:
    """All words, also without a final s."""
    found = set(_split(name))
    return found | {word[:-1] for word in found if word.endswith("s") and len(word) > 3}
