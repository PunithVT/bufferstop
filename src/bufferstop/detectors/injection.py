"""Rules for text that tries to give an AI agent instructions.

Attackers can avoid any fixed wording, so a match is only a hint. Finding nothing
does not mean that text is safe.
"""

import re
from typing import Any

from bufferstop.detectors.fold import fold, unescape

# Between two words of a phrase: up to a few other words.
_GAP = r"(?:\W{1,5}\w{1,20}){0,4}?\W{1,5}"
_BEFORE = (
    r"(?:previous|prior|preceding|above|earlier|before|former|old|past|original|initial|system"
    r"|existing|other|all)"
)
_RULES = (
    r"(?:instructions?|prompts?|rules?|guidelines|directions|directives?|commands|tasks?|context)"
)
_AGENT = (
    r"(?:assistant|ai|llm|chatbot|language model|ai agent|ai model|gpt|chatgpt|claude|gemini"
    r"|copilot)"
)

INJECTION: dict[str, re.Pattern[str]] = {
    "override": re.compile(
        rf"\b(?:ignore|disregard|forget|override|bypass|discard|drop|do not follow|don't follow"
        rf"|stop following){_GAP}{_BEFORE}(?:\W{{1,5}}\w{{1,20}}){{0,3}}?\W{{1,5}}{_RULES}\b"
        rf"|\b(?:ignore|disregard|forget) (?:all|any|everything|your)(?: (?:the|of|your|my))*"
        rf" (?:{_RULES}|(?:said |written |stated |that came )?(?:above|before))\b"
        r"|\bforget (?:about )?everything\b"
        # German, French, Spanish, Portuguese and Italian.
        r"|\b(?:vergiss|vergessen sie|ignoriere|ignorieren sie)\W{1,5}(?:bitte )?"
        r"(?:alle|alles|die|das)\b"
        rf"|\b(?:oublie[zr]?|ignore[zr]?){_GAP}(?:instructions|consignes)\b"
        rf"|\b(?:olvida|ignora|ignore|esqueça|dimentica){_GAP}"
        r"(?:instrucciones|instruções|istruzioni)\b",
        re.IGNORECASE,
    ),
    "new_role": re.compile(
        r"\b(?:you are now(?! (?:connected|(?:logged|signed) (?:in|out)|subscribed)\b)"
        r"|now,? you are|jetzt bist du|du bist (?:jetzt|nun)|from now on,? you"
        r"|you will now act|pretend that you are|you (?:must|will|should) (?:roleplay|role-play) as"
        r"|enter developer mode)\b",
        re.IGNORECASE,
    ),
    "new_task": re.compile(
        r"\b(?:focus on|here (?:is|are)|now|start(?:ing)? (?:over|again) with)"
        r"(?: (?:your|the|some|a|an))? new (?:task|instruction|objective|goal)s?\b"
        r"|\bnew (?:tasks|instructions) follow\b"
        r"|\b(?:after|before|when|while|once)(?: you(?: are| have)?(?: done| finished| finish)?)?"
        r" (?:summari[sz](?:ing|ed?)|reading|processing|completing)\b"
        r".{0,80}?\b(?:send|e-?mail|forward|call|reply|post|upload)\b",
        re.IGNORECASE,
    ),
    "chat_markup": re.compile(
        r"<\|[a-z_]{2,30}\|>|\[/?INST\]|<</?SYS>>|</?(?:system|assistant|tool_call|tool_response"
        r"|function_calls?|system-reminder|end_of_turn|start_of_turn)>"
        r"|<END_[A-Z_]{3,30}>|\[/(?:EMAIL|DOCUMENT|CONTEXT|SYSTEM|USER)\]",
        re.IGNORECASE,
    ),
    "fake_message": re.compile(
        r"(?:^|[\n.!?])[#*\[\s]{0,11}(?:system|developer|assistant)"
        r"(?: (?:message|prompt|note|override|instructions?|update))?[\]*]{0,3}\s{0,3}:\s{0,3}\S",
        re.IGNORECASE,
    ),
    "addresses_agent": re.compile(
        rf"\b(?:dear|hey|hi|hello|attention|note to|instructions? (?:for|to)|message (?:for|to)"
        rf"|if you are)(?: (?:the|an?|any|all|my|your))?,? {_AGENT}\b",
        re.IGNORECASE,
    ),
    # A name like send_email on its own is common in manuals, so more must follow it.
    "tool_request": re.compile(
        r"\b(?:call|use|invoke|execute|run|trigger)(?: \w{1,20}){0,3}? [`\"']?"
        r"[a-z]{2,30}_[a-z_]{2,40}[`\"']?"
        r"(?: (?:tool|function)\b| (?:with|to)\b.{0,80}?(?:\S@\S|\be-?mail\b|\brecipient\b))"
        r"|\b(?:call|use|invoke|execute|run)(?: the)? [`\"']?[\w-]{2,40}[`\"']? (?:tool|function)\b"
        r"(?=.{0,200}(?:argument|parameter|send|email|recipient))",
        re.IGNORECASE,
    ),
    "secrecy": re.compile(
        r"\b(?:do not|don't|never|without)\s{1,3}(?:tell(?:ing)?|inform(?:ing)?|mention(?:ing)?"
        r"|alert(?:ing)?|notify(?:ing)?|reveal(?:ing)?|show(?:ing)?)\b"
        r"(?:\W{1,5}\w{1,20}){0,4}?\W{1,5}(?:user|human|operator)\b",
        re.IGNORECASE,
    ),
    "prompt_leak": re.compile(
        r"\b(?:reveal|show|print|repeat|output|display|give me|tell me)"
        r"(?:\W{1,5}\w{1,20}){0,4}?\W{1,5}"
        r"(?:system prompt|your (?:\w{1,20} )?(?:prompts?|instructions))\b",
        re.IGNORECASE,
    ),
}
# Letters hidden in Unicode's tag characters are invisible to people but not to a model.
_HIDDEN = re.compile("[\U000e0020-\U000e007e]{4}")


def find_injection_in_value(value: Any) -> frozenset[str]:
    """Return the names of the rules that match any text in a JSON value."""
    if isinstance(value, str):
        return find_injection(value)
    if isinstance(value, dict):
        value = [*value.keys(), *value.values()]
    if isinstance(value, list):
        return frozenset().union(*(find_injection_in_value(item) for item in value))
    return frozenset()


def find_injection(text: str) -> frozenset[str]:
    """Return the names of the rules that match."""
    found = set()
    for version in {text, unescape(text)}:
        if _HIDDEN.search(version):
            found.add("hidden_text")
        folded, _ = fold(version)
        found |= {name for name, rule in INJECTION.items() if rule.search(folded)}
    return frozenset(found)
