"""The YAML policy format. Mistakes are rejected at startup, never ignored."""

import re
from collections.abc import Hashable
from enum import StrEnum
from pathlib import Path
from typing import Annotated, Any, Literal, Self

import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator, model_validator

from bufferstop.detectors import Category
from bufferstop.detectors.scan import PERSONAL_KINDS
from bufferstop.models import Action, Label
from bufferstop.policy.destinations import check_entry


class PolicyError(Exception):
    """The policy file is missing or invalid."""


class ArgumentRule(BaseModel):
    """Either a pattern that the value must match, or `any: true` for no restriction.

    A pattern makes the argument required. `any` has to be written out, so that a forgotten
    pattern is an error.

    `trusted` and `content` do not restrict the argument. They tell the data-flow rule where
    the data goes.
    """

    model_config = ConfigDict(extra="forbid", frozen=True)

    pattern: str | None = None
    any: Literal[True] | None = None
    # Destinations that may receive private data even after untrusted content was seen.
    trusted: tuple[str, ...] | None = Field(default=None, min_length=1)
    # This argument cannot change where the data goes.
    content: Literal[True] | None = None

    @model_validator(mode="after")
    def _must_choose_one(self) -> Self:
        if (self.pattern is None) == (self.any is None):
            raise ValueError("an argument needs either a pattern or 'any: true'")
        if self.trusted is not None and self.content is not None:
            raise ValueError("an argument is either a destination or content, not both")
        return self

    @field_validator("trusted")
    @classmethod
    def _must_be_clear(cls, value: tuple[str, ...] | None) -> tuple[str, ...] | None:
        for entry in value or ():
            check_entry(entry)
        return value

    @field_validator("pattern")
    @classmethod
    def _must_compile(cls, value: str | None) -> str | None:
        if value is None:
            return None
        try:
            re.compile(value)
        except re.error as exc:
            raise ValueError(f"invalid regular expression: {exc}") from exc
        return value


_MAX_SIZE = 16_000_000  # Larger answers over HTTP may be refused before the policy is asked.


class ToolResultSize(BaseModel):
    """Limits for one tool. What is left out follows the policy's `result_size`."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    text: int | None = Field(default=None, strict=True, ge=1, le=_MAX_SIZE)
    files: int | None = Field(default=None, strict=True, ge=0, le=_MAX_SIZE)


class ResultSize(BaseModel):
    """The most characters that one result may hold. A larger result is withheld.

    `files` is for images and other encoded files, in characters of base64.
    """

    model_config = ConfigDict(extra="forbid", frozen=True)

    text: int = Field(default=200_000, strict=True, ge=1, le=_MAX_SIZE)
    files: int = Field(default=10_000_000, strict=True, ge=0, le=_MAX_SIZE)


# Seconds. Up to a day.
CallTimeout = Annotated[int, Field(strict=True, ge=1, le=86_400)]


class ToolRule(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    action: Action
    labels: frozenset[Label] = frozenset()
    # If any argument is named here, calls with other arguments are denied.
    arguments: dict[str, ArgumentRule] = Field(default_factory=dict)
    # Sensitive data this tool is meant to receive, such as a password for a login tool.
    accepts: frozenset[Category] = frozenset()
    result_size: ToolResultSize = Field(default_factory=ToolResultSize)
    # Replaces the policy's `call_timeout` for this tool.
    call_timeout: CallTimeout | None = None
    # Whether the tool server may ask the person a question while this tool runs.
    may_ask: bool = Field(default=False, strict=True)

    @property
    def has_trusted_destinations(self) -> bool:
        return any(argument.trusted is not None for argument in self.arguments.values())

    @model_validator(mode="after")
    def _destinations_must_be_complete(self) -> Self:
        """A forgotten "cc" would otherwise let data out, so every argument must be explained."""
        if self.has_trusted_destinations:
            if Label.EXTERNAL not in self.labels:
                raise ValueError("'trusted' only has an effect on a tool with the label external")
            for name, argument in self.arguments.items():
                if argument.trusted is None and argument.content is None:
                    raise ValueError(
                        f"argument '{name}' needs 'trusted' too, or 'content: true' if it cannot "
                        "change where the data goes"
                    )
        elif any(argument.content is not None for argument in self.arguments.values()):
            raise ValueError("'content' needs another argument with 'trusted'")
        return self


class DataFlowRule(BaseModel):
    """Applies when untrusted content, private data and an external tool meet."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    action: Literal[Action.DENY, Action.REQUIRE_APPROVAL] = Action.DENY


class DestructiveRule(BaseModel):
    """Applies when a destructive tool is used after untrusted content was seen.

    A hidden instruction can then do damage without sending any data out.
    """

    model_config = ConfigDict(extra="forbid", frozen=True)

    after_untrusted: Action = Action.REQUIRE_APPROVAL


class ChainStep(BaseModel):
    """Calls in a chain: any of these tools, or any tool with this label.

    Untrusted or private content that is detected in a result also counts for the label.
    """

    model_config = ConfigDict(extra="forbid", frozen=True)

    tools: frozenset[str] = frozenset()
    label: Label | None = None
    times: int = Field(default=1, strict=True, ge=1, le=10_000)

    @model_validator(mode="after")
    def _must_match_something(self) -> Self:
        if bool(self.tools) == (self.label is not None):
            raise ValueError("a step needs either tools or a label")
        return self

    def matches(self, tool: str, labels: frozenset[Label]) -> bool:
        return tool in self.tools or self.label in labels


class ChainRule(BaseModel):
    """Restricts the last step once the earlier steps have run in this order.

    Other calls in between do not matter, and the session never forgets a step.
    """

    model_config = ConfigDict(extra="forbid", frozen=True)

    name: str = Field(pattern=r"^[a-z0-9_-]{1,50}$")
    steps: tuple[ChainStep, ...] = Field(min_length=2)
    action: Literal[Action.DENY, Action.REQUIRE_APPROVAL] = Action.DENY

    @model_validator(mode="after")
    def _last_step_is_one_call(self) -> Self:
        if self.steps[-1].times != 1:
            raise ValueError("times cannot be set on the last step, which is the restricted call")
        return self


class ResultAction(StrEnum):
    ALLOW = "allow"  # Do not look.
    MARK_PRIVATE = "mark_private"  # Pass it on, and treat the session as having private data.
    REDACT = "redact"
    DENY = "deny"


class SecretsRule(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    in_arguments: Action = Action.DENY
    in_results: ResultAction = ResultAction.REDACT


class PersonalDataRule(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    in_arguments: Action = Action.ALLOW
    in_results: ResultAction = ResultAction.MARK_PRIVATE
    # Email addresses and phone numbers are left out: most agents need them.
    kinds: frozenset[str] = PERSONAL_KINDS - {"email", "phone"}

    @field_validator("kinds")
    @classmethod
    def _must_exist(cls, value: frozenset[str]) -> frozenset[str]:
        if unknown := value - PERSONAL_KINDS:
            raise ValueError(f"unknown kinds: {', '.join(sorted(unknown))}")
        return value


class InjectionAction(StrEnum):
    ALLOW = "allow"  # Do not look.
    MARK_UNTRUSTED = "mark_untrusted"  # Pass it on, and treat the session as untrusted.
    DENY = "deny"


class InjectionRule(BaseModel):
    """What to do with text that seems to give the agent instructions.

    The default does not block: the rules miss many attacks and match some harmless
    text. It makes the data-flow rule apply even if a tool was not labelled untrusted.
    """

    model_config = ConfigDict(extra="forbid", frozen=True)

    in_results: InjectionAction = InjectionAction.MARK_UNTRUSTED
    in_tool_descriptions: Literal[InjectionAction.ALLOW, InjectionAction.MARK_UNTRUSTED] = (
        InjectionAction.MARK_UNTRUSTED
    )
    # Also use the small model on results. It finds more than the rules and is wrong more
    # often, so it only ever marks the session, even if in_results is deny.
    classifier: bool = Field(default=True, strict=True)


class RandomTextRule(BaseModel):
    """What to do when text that looks like a key is about to leave.

    Only checked for external tools once the session has private data, because harmless
    identifiers also look random.
    """

    model_config = ConfigDict(extra="forbid", frozen=True)

    in_arguments: Action = Action.REQUIRE_APPROVAL


class DetectionRule(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    secrets: SecretsRule = Field(default_factory=SecretsRule)
    personal_data: PersonalDataRule = Field(default_factory=PersonalDataRule)
    injection: InjectionRule = Field(default_factory=InjectionRule)
    random_text: RandomTextRule = Field(default_factory=RandomTextRule)


class AgentToolsRule(BaseModel):
    """For the tools that are built into the agent. Only the hook uses this."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    # By default the agent's own permission prompt asks the person who uses it.
    action: Literal[Action.DENY, Action.REQUIRE_APPROVAL] = Action.REQUIRE_APPROVAL
    # Replaces what Bufferstop assumes about a tool, or about all tools of `mcp__<server>`.
    labels: dict[str, frozenset[Label]] = Field(default_factory=dict)
    # Pages that are not untrusted, and addresses that may be fetched at any time.
    trusted_sites: tuple[str, ...] = ()

    @field_validator("labels")
    @classmethod
    def _must_have_an_effect(
        cls, value: dict[str, frozenset[Label]]
    ) -> dict[str, frozenset[Label]]:
        if any(Label.DESTRUCTIVE in labels for labels in value.values()):
            raise ValueError("the label destructive has no effect on the agent's own tools")
        return value

    @field_validator("trusted_sites")
    @classmethod
    def _must_be_sites(cls, value: tuple[str, ...]) -> tuple[str, ...]:
        for entry in value:
            check_entry(entry)
            if "://" not in entry:
                raise ValueError(f"a trusted site starts with https://: {entry}")
        return value


class Policy(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    version: Literal[1]
    data_flow: DataFlowRule = Field(default_factory=DataFlowRule)
    detection: DetectionRule = Field(default_factory=DetectionRule)
    destructive: DestructiveRule = Field(default_factory=DestructiveRule)
    result_size: ResultSize = Field(default_factory=ResultSize)
    # How long a tool server may take for one call, without the time a person needs to answer.
    call_timeout: CallTimeout = 600
    chains: tuple[ChainRule, ...] = ()
    agent_tools: AgentToolsRule = Field(default_factory=AgentToolsRule)
    tools: dict[str, ToolRule]

    @property
    def longest_call(self) -> int:
        return max(self.call_timeout, *(tool.call_timeout or 0 for tool in self.tools.values()), 0)

    @model_validator(mode="after")
    def _chains_must_be_possible(self) -> Self:
        names = [chain.name for chain in self.chains]
        if len(set(names)) != len(names):
            raise ValueError("two chains have the same name")
        # An ordinary tool's result can also get these labels, when something is detected in it.
        detected = set()
        injection = self.detection.injection
        if {injection.in_results, injection.in_tool_descriptions} != {InjectionAction.ALLOW}:
            detected.add(Label.UNTRUSTED)
        if ResultAction.MARK_PRIVATE in (
            self.detection.secrets.in_results,
            self.detection.personal_data.in_results,
        ):
            detected.add(Label.PRIVATE)
        labels = {label for tool in self.tools.values() for label in tool.labels}
        for chain in self.chains:
            for index, step in enumerate(chain.steps):
                is_last = index == len(chain.steps) - 1
                possible = labels if is_last else labels | detected
                if step.label is not None and step.label not in possible:
                    raise ValueError(f"chain {chain.name}: no tool has the label {step.label}")
                # A misspelled tool would silently switch the chain off.
                if unknown := step.tools - set(self.tools):
                    listed = ", ".join(sorted(unknown))
                    raise ValueError(f"chain {chain.name} names unknown tools: {listed}")
        return self


class _StrictLoader(yaml.SafeLoader):
    """PyYAML keeps the last duplicate key silently, which could hide a deny rule."""

    def construct_mapping(self, node: yaml.MappingNode, deep: bool = False) -> dict[Hashable, Any]:
        seen = set()
        for key_node, _ in node.value:
            key = self.construct_object(key_node, deep=True)
            if key in seen:
                raise yaml.constructor.ConstructorError(
                    None, None, f"duplicate key {key!r}", key_node.start_mark
                )
            seen.add(key)
        return super().construct_mapping(node, deep=deep)


def read_yaml(path: Path) -> Any:
    # _StrictLoader extends SafeLoader, so it cannot build arbitrary objects.
    return yaml.load(path.read_text(encoding="utf-8"), Loader=_StrictLoader)  # noqa: S506


def load_policy(path: Path) -> Policy:
    try:
        return Policy.model_validate(read_yaml(path))
    except (OSError, UnicodeError, TypeError, yaml.YAMLError, ValidationError) as exc:
        raise PolicyError(f"cannot load policy {path}: {exc}") from exc
