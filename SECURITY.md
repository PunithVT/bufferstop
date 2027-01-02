# Security policy

## Report a problem

Please do not open a public issue. Use
[a private report](https://github.com/PunithVT/bufferstop/security/advisories/new) instead, and say
which version you use, what an attacker could do, and how to repeat it.

## What counts

Anything that lets an agent or a tool server do what the policy forbids, for example:

- A call runs although the policy, the data-flow rule, a person or the kill switch should stop it.
- A session loses its `untrusted` or `private` mark.
- Someone without the operator token approves a call, or a gateway uses another agent's name.
- A sandboxed tool server reaches files or a network that it was not given.
- `--verify-log` accepts a changed log that was written with a key.
- A secret or the value of an argument ends up in a log.

These are known limits, which the README describes:

- Prompt injections, secrets or personal data that the detectors miss. Blocking does not depend on them.
- What an agent does with tools that do not go through Bufferstop.
- The hook for coding agents, which guesses from the words in a command.
- Wrong labels in a policy.

## Supported versions

Only the newest release gets fixes.
