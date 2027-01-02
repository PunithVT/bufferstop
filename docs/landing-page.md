# Landing page: messages and evidence

Every public claim needs a source or a test we can show. Update this file first,
then the page.

## Main message

**Headline:** Assume the prompt injection works. Stop the damage anyway.

**Subheading:** Bufferstop is an open-source security gateway between AI agents and their
MCP tools. It does not rely on spotting every attack. It blocks the dangerous action itself.

## Search

"Bufferstop" alone is also a railway term, so the name always appears with what it does.

| Page | Searches it should answer |
| --- | --- |
| `index.html` | bufferstop mcp, open-source MCP security gateway |
| `lethal-trifecta.html` | lethal trifecta MCP, stop AI agent data exfiltration |
| `secure-mcp-server.html` | how to secure an MCP server, MCP gateway setup |
| `claude-code-prompt-injection.html` | Claude Code prompt injection, Claude Code hook data exfiltration |

Each page has its own title, description and canonical address, and is listed in `sitemap.xml`.
A test checks this. Add a page only when it answers a real question; thin pages do harm.

## Why detection alone is not enough

> Researchers bypassed 12 recent defenses against jailbreaks and prompt injection,
> with attack success above 90% for most. The majority had originally reported
> near-zero attack success.

Source: Nasr, Carlini, Sitawarin et al., [The Attacker Moves Second](https://arxiv.org/abs/2510.09023),
October 2025. Checked against the abstract on 2026-12-31. Always show the source link
beside the numbers.

## How Bufferstop is different from detection-only tools

| Detection only | Bufferstop |
| --- | --- |
| Asks "does this text look like an attack?" | Asks "is this action allowed, given what the session has touched?" |
| A missed attack can reach the tools | A missed attack still faces the tool policy |
| New wording can change the result | Rules do not read the wording of the attack |

## Proof we can show today

- **Demo:** `uv run python examples/poisoned_document.py` runs the same scripted attack
  with and without Bufferstop. The email is sent without it and blocked with it.
- **Test:** `test_poisoned_document_cannot_exfiltrate` checks this through the real gateway.
- **Our own scenarios:** adding the data-flow rule raised blocked attacks from 5 to 15 of 18,
  while completed legitimate tasks fell from 10 to 6 of 10. Trusted destinations brought that back
  to 8, and let one more attack through (14 of 18). Show all the numbers, say that we wrote the
  scenarios, and link to [the evaluation](evaluation.md).

## Do not claim yet

- **"Better than" a named product.** We have not tested any. Pipelock, for example, also
  tracks risky data across a session.
- **That the paper tested Bufferstop, or proves it works.** It did neither.
- **"Stops all prompt injection" or "unbreakable".** The rules depend on correct tool labels
  and on the agent having no other route to its tools. See the limits in the README.
- **A general block rate, such as "blocks 78% of attacks".** Our 18 attacks are a small set
  that we wrote ourselves, not a public benchmark.

## Evidence to collect for a real comparison

1. Run the same attacks and legitimate tasks through Bufferstop and other open-source tools.
2. Include attacks written specifically to get around our rules.
3. Publish versions, settings, block rate, false positives, added latency and misses.
