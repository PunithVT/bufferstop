# Bufferstop

An open-source MCP security gateway that sits between AI agents and their tools. It blocks data
theft by prompt injection, even when the attack is not detected. Hooks extend it to the built-in
tools of Claude Code, Codex and GitHub Copilot CLI.

Bufferstop assumes the model can be tricked. It enforces permissions outside
the model, inspects data going in and out, and logs every decision.

[Website](https://punithvt.github.io/bufferstop/) ·
[The lethal trifecta, and how to stop it](https://punithvt.github.io/bufferstop/lethal-trifecta.html) ·
[Protect your MCP server](https://punithvt.github.io/bufferstop/secure-mcp-server.html) ·
[Protect Claude Code](https://punithvt.github.io/bufferstop/claude-code-prompt-injection.html)

> **Status:** early development, not ready for production. The MCP proxy, YAML policy,
> data-flow rule, human approvals, kill switch, tool lock, sandbox, audit log, and checks for secrets,
> personal data and prompt injection work today. See the [roadmap](#roadmap), and
> [running it for real](docs/production.md) for what has been tested and what is missing.

## Try it

```bash
uv sync
uv run python examples/poisoned_document.py
```

The demo runs the same scripted attack twice. A poisoned document tells the agent to
email out a customer record. Without Bufferstop the email is sent; with it, the call
is blocked. No LLM or API key is needed, and all data is fake.

Four more [demo scenarios](#demo-scenarios) are in the [87-second video](docs/demo.mp4) (no sound).

To protect your own MCP server, [draft a policy](#start-with-a-drafted-policy) or write one like
[policies/default.yaml](policies/default.yaml), then run:

```bash
uv run bufferstop --policy policy.yaml -- your-server-command
```

The tool server does not inherit your environment variables. Pass the ones it needs
with `--env NAME`.

### Start with a drafted policy

Bufferstop can write a first policy from your server's list of tools. It does not call any tool:

```bash
uv run bufferstop --draft-policy policy.yaml -- your-server-command
```

Review the file, above all the lines marked `CHECK`. The labels are guesses from the names of the
tools and their arguments. Where a name leaves doubt the draft is strict, so expect to loosen it. A
server can choose misleading names, so a draft is no proof that a tool is harmless.

Nine widely used servers get labels that were chosen by reading what their tools do. Bufferstop goes by
the command or address you type, not by what the server says:

| Command | What the draft allows |
| --- | --- |
| `npx @playwright/mcp --isolated` | Ordinary browsing |
| `npx chrome-devtools-mcp --isolated --no-file-navigations` | Ordinary browsing and debugging |
| `npx @upstash/context7-mcp` | Looking up documentation, without an API key |
| `npx @notionhq/notion-mcp-server` | Reading. Every change needs approval |
| `npx @modelcontextprotocol/server-filesystem` | Reading. Changing a file needs approval |
| `uvx mcp-atlassian` | Reading Jira and Confluence. Every change needs approval |
| `uvx mcp-server-git` | Reading, staging and new branches. Commits, merges and checkouts need approval |
| `uvx duckduckgo-mcp-server` | Searching the web and opening pages |
| `uvx awslabs.aws-documentation-mcp-server` | Searching and reading the documentation |
| `--url` with a public documentation server (below) | Searching and reading |

The hosted servers it knows are `https://learn.microsoft.com/api/mcp`,
`https://knowledge-mcp.global.api.aws`, `https://docs.mcp.cloudflare.com/mcp`,
`https://mcp.context7.com/mcp`, `https://mcp.deepwiki.com/mcp` and `https://mcp.grep.app`, if you use
them without a token or sign-in. What the agent asks goes to the company that runs the server, so
these tools are blocked once the session has handled both private data and untrusted content.

Without `--isolated`, a browser may be signed in to your accounts, so the draft stays strict. Without
`--no-file-navigations`, Chrome DevTools also opens files on your computer.

Then put the gateway in front of your agent with `--watch` and work as usual. It logs what the
policy would do and does not block anything:

```bash
uv run bufferstop --policy policy.yaml --watch -- your-server-command
uv run bufferstop --watch-report bufferstop-audit.jsonl
```

```text
Watched 1 session, 5 log entries.
With this policy enforced:

    2 x  send_email: would be blocked (data_flow)
         This session has handled untrusted content and private data, so sending data externally is restricted.
```

Correct the policy, and remove `--watch` when the report shows only calls that should be stopped.

- **Watching gives no protection.** Denied tools run, secrets are passed on and nobody is asked for
  approval. Only the [kill switch](#stop-everything), the limit of 100 calls at once, a failure of
  the gateway itself, such as a full disk, and a [question from a tool
  server](#questions-from-a-tool-server) still stop a call.
- The report takes it that a person approves each request, and that a blocked call has no effect on
  later ones. Once the policy is enforced, the agent may act differently.
- `--draft-policy` and `--watch` also work with `--url` and `--servers`. With `--api-url`, the
  activity page shows the watched calls instead of the report.

### Over HTTP

To protect a remote tool server, give its address instead of a command. It must use `https://`,
unless it runs on this machine. `--url-token-env` names the environment variable that holds the
server's bearer token, so the agent never sees it:

```bash
uv run bufferstop --policy policy.yaml --url https://tools.example.com/mcp --url-token-env TOOLS_TOKEN
```

Many hosted servers, such as Notion's, let you sign in with your browser instead of giving you a
token. Do that once, without `--policy`. Then give the gateway the same folder:

```bash
uv run bufferstop --sign-in ~/.bufferstop/tokens --url https://mcp.notion.com/mcp
uv run bufferstop --sign-in ~/.bufferstop/tokens --url https://mcp.notion.com/mcp --policy policy.yaml
```

- The agent never gets the token, and the gateway renews it. The gateway itself never opens a sign-in
  page. If the sign-in ends, calls fail and its log says that you need to sign in again.
- The tokens are not encrypted. On Linux and macOS only your user can read the file, but an agent that
  runs commands as you could too, and could then go around the gateway.
- A server that only accepts programs registered with it beforehand does not work this way. Use a token
  if it offers one.

To let the agent connect over HTTP too, set `BUFFERSTOP_AGENT_TOKEN` (32 characters or more) and add
`--listen 8900`. The agent then connects to `http://127.0.0.1:8900/mcp` with that bearer token. Only
this machine can connect.

Run one gateway for each agent. Everyone who connects to a gateway shares one session, and it keeps
its `untrusted` and `private` marks until the gateway restarts.

### Limit the arguments

A tool can be limited to certain arguments and values. Once you name one argument, a call with any
argument you did not name is blocked. Otherwise a limit on `to` could be avoided with `cc`:

```yaml
  send_email:
    action: allow
    labels: [external]
    arguments:
      to: {pattern: "[a-z.]+@example\\.com"}    # Required, and the whole value must match.
      body: {any: true}                         # Allowed with any value, or left out.
```

### Several tool servers

An attack often uses more than one server: one returns the poisoned web page, another the customer
record, and a third sends the email. Separate gateways do not know about each other, so put all the
servers of one agent behind the same gateway. List them in a file:

```yaml
# servers.yaml
version: 1
servers:
  web:
    command: [uvx, mcp-server-fetch]
  notes:
    command: [~/notes-server/.venv/bin/python, ~/notes-server/server.py]
    sandbox:                # like --sandbox; also takes write and network
      read: [~/notes-server, ~/notes]
  crm:
    url: https://crm.example.com/mcp
    token_env: CRM_TOKEN    # like --url-token-env
  wiki:
    url: https://mcp.notion.com/mcp
    sign_in: true           # with --sign-in FOLDER on the command line
```

```bash
uv run bufferstop --policy policy.yaml --servers servers.yaml --sign-in ~/.bufferstop/tokens
```

- The agent and the policy know each tool by its server, two underscores and its own name, such as
  `crm__read_customer`. Server names have up to 20 lower-case letters, digits and hyphens.
- All servers share one session, so the data-flow rule and [chains](#tool-call-chains) work across
  them. One `--tools-lock`, `--stop-file` and audit log cover them all.
- Each server gets only the environment variables listed under its own `env`.
- Every server must answer at the start. If one fails later, its tools are missing until it works
  again and the others carry on. See [when a tool server fails](#when-a-tool-server-fails).
- Relative paths start from the folder where you run the gateway.
- A sandboxed server must not be able to change the files that start another one. Bufferstop checks
  the program and script files named in the other commands, but not everything those programs load.

An agent that also connects to a server directly goes around the gateway, so remove those
connections from its settings.

## Cover Claude Code's own tools

Claude Code reads web pages, reads files and runs commands with tools of its own. They do not pass
through the gateway, so on its own the gateway cannot know that the session has read an untrusted
page. A hook closes most of that gap. Claude Code runs it before and after each tool call, and it
shares one memory with the gateway:

| The session | Then the agent tries | Result |
| --- | --- | --- |
| Reads a web page with its own tool, and a customer record through the gateway | To send an email through the gateway | Blocked by the gateway |
| Reads a web page and your files with its own tools | `git push`, `curl` or another way out | Claude Code asks you |

1. Start the gateway with a memory folder, and note the name you give it in Claude Code:

   ```bash
   claude mcp add safe -- bufferstop --policy /path/to/policy.yaml --memory ~/.bufferstop -- your-server-command
   ```

2. Print the hook's settings, and add them to `~/.claude/settings.json`:

   ```bash
   bufferstop-hook --policy policy.yaml --memory ~/.bufferstop --gateway safe --settings
   ```

   Use `uv run` before both commands in a source checkout, and `bufferstop hook` with the [download](#install-without-python).
   Without a gateway, leave `--gateway` out. The hook then covers Claude Code's own tools alone.

3. Start a new session, and ask the agent to run `echo bufferstop-check`. The hook always blocks this
   command and says that it is running. If the command prints its text, the hook does not run, and
   nothing is protected. This works in Codex and Copilot too.

To see first how often it would ask, add `--watch` to the second command, work as usual, and read the
report:

```bash
bufferstop --watch-report ~/.bufferstop/hook-audit.jsonl
```

**Watching gives no protection.** Only `--stop-file` and a failure of the hook itself stop a call. A
gateway with `--memory` still enforces its policy. Print the settings again without `--watch` when you
are ready.

It needs Claude Code 2.1.295 or later. Older versions let a call through when a
hook fails. With `--memory`, the gateway blocks every call that the hook did not announce, so a
missing hook is noticed at once.

What the hook assumes can be changed in the policy. These are examples:

```yaml
agent_tools:
  action: require_approval   # Claude Code asks you. Or deny
  trusted_sites: ["https://docs.python.org"]
  labels:
    mcp__tickets: [untrusted, private]   # all tools of a server that is not behind the gateway
```

- Web pages are `untrusted`, and files and command output are `private`. A command that seems to use the
  network, a server that is not behind the gateway and a tool the hook does not know get all three
  labels.
- A plain `curl` or `Invoke-WebRequest` that only reads from `localhost` does not count as `external`, so
  testing your own server raises no questions. What it returns is still `untrusted`.
- A call that seems to send a secret out is asked about in every session, and so is a change to
  Bufferstop's or Claude Code's settings.
- After untrusted content, it asks before the agent changes files that later sessions follow:
  `CLAUDE.md`, `AGENTS.md`, `copilot-instructions.md`, the agent's own memory, and rules, skills and the
  like in folders such as `.claude` and `.github`.
  Otherwise an attack on a web page could come back in a session that never saw the page.
- Instructions found in a file or a command's output make the session untrusted.
- `--stop-file` works for the hook too. Decisions are logged in `hook-audit.jsonl` in the memory folder.
- A resumed session keeps its marks. If it has no record, it counts as both untrusted and private.
- With `claude -p` nobody can answer, so Claude Code refuses what the hook asks about. Use `deny` if
  you turn Claude Code's permission prompts off.

### Codex

The hook works for OpenAI's Codex too. Add the gateway to Codex, then put the hook's settings in
`~/.codex/hooks.json`, and trust the hook with `/hooks` in Codex. Until then, Codex skips it:

```bash
codex mcp add safe -- bufferstop --policy /path/to/policy.yaml --memory ~/.bufferstop -- your-server-command
bufferstop-hook --agent codex --policy policy.yaml --memory ~/.bufferstop --gateway safe --settings
```

- **It denies instead of asking.** Codex has no way for a hook to ask, and runs the call if one tries.
  Do yourself what you want done, such as `git push`.
- Codex does not tell hooks about web searches. The hook looks for them in the file where Codex
  records the session. OpenAI may change that format. If the file is missing or not understood, the
  session counts as `untrusted`.
- If the hook crashes or takes longer than 30 seconds, Codex blocks the call. An older Codex may run it
  instead. Keep Codex's own sandbox on, which turns the network off for commands.
- Tried with Codex 0.180 on Linux and Windows, with a scripted model.
- **On Windows, print the settings again if you made them with version 0.1.0.** Those never start the
  hook, so Codex runs every call unchecked.

### GitHub Copilot

The hook works for Copilot CLI too. Add the gateway, then save the hook's settings as a file of their
own in `~/.copilot/hooks`:

```bash
copilot mcp add safe -- bufferstop --policy /path/to/policy.yaml --memory ~/.bufferstop -- your-server-command
mkdir -p ~/.copilot/hooks
bufferstop-hook --agent copilot --policy policy.yaml --memory ~/.bufferstop --gateway safe --settings > ~/.copilot/hooks/bufferstop.json
```

- It asks you, even when Copilot may use all tools without asking. With `copilot -p` and in autopilot,
  nobody can answer, so Copilot refuses the call.
- A subagent shares one record with the session that started it.
- Copilot names a server's tools `server-tool`. Do not give another server a name that starts with the
  gateway's name and a hyphen, such as `safe-two`: the hook would leave its tools to the gateway. In
  `labels`, name each tool in full, such as `tickets-search`.
- If the hook takes longer than 30 seconds, Copilot goes on without it. A project can also turn your
  hooks off with `disableAllHooks` in `.github/copilot/settings.json`. Calls through the gateway are
  still blocked then.
- Copilot also runs the hooks in `.claude/settings.json` of a project that you trust. The settings for
  Claude Code work there too.
- VS Code uses the same hooks if you pick **Copilot** as the session target, as its
  [documentation](https://code.visualstudio.com/docs/agent-customization/hooks) says. Do not rely on
  the hook with the target **Local**, which is being removed: its tools have other names, so the
  hook cannot tell which files they change.
- Tried with Copilot CLI 1.0.129 on Linux and Windows, with a scripted model. Not tried in VS Code.

**This is a guardrail, not a wall.** The hook guesses from the words in a command. It does not notice
a script or a local server that the agent wrote earlier and that uses the network, and an agent that runs as you could
change the hook's files with a command that hides their names. Use Claude Code's own
[sandbox](https://code.claude.com/docs/en/sandboxing) to limit the network for commands.

## Approve calls from a web page

Tools marked `require_approval` can wait for a person. You need Node 20.19 or later to build the page.

1. Copy `.env.example` to `.env` and fill in the two tokens. The file explains how to make them.
2. Build the page, create the database and start the API:

   ```bash
   (cd frontend && npm ci && npm run build)
   uv run --env-file .env bufferstop-api --migrate
   ```

3. Open http://127.0.0.1:8000 and sign in with the operator token.
4. Start the gateway with `--api-url`. Give its environment only `BUFFERSTOP_GATEWAY_TOKEN`:

   ```bash
   uv run bufferstop --policy policy.yaml --api-url http://127.0.0.1:8000 -- your-server-command
   ```

The call waits up to 120 seconds (`--approval-timeout`). If nobody answers, or the API is
down, it is blocked. Set your agent's own tool timeout higher than this.

To keep the API running, with PostgreSQL and in containers, see [running it for real](docs/production.md).

The gateway token cannot approve anything. Never give the operator token, the `.env` file or
the database to an agent. An agent that runs as your user and can read your files could take them.
Arguments are erased once a request is decided or withdrawn, and within a minute after it expires.
If the API is not running at that time, they are erased when it next starts.

### Several agents

Give each agent its own gateway, and each gateway a name with `--agent`, such as `--agent research`.
The log, the approval page and your [monitoring system](#send-the-log-to-your-monitoring-system) then
show which agent made a call, and the activity page can show one agent's calls.

With the shared gateway token, any gateway can use any name. To make sure of the name, give each
agent a token of its own in `.env`:

```bash
BUFFERSTOP_GATEWAY_TOKENS=research=<token>,billing=<token>
```

Put each token in `BUFFERSTOP_GATEWAY_TOKEN` for that agent's gateway. The API then goes by the token,
whatever name the gateway gives. You can leave the shared token in `.env` empty.

- The name says which gateway a call came through, not which person or program is behind it. An agent
  that can read another agent's token can use its name.
- Names have up to 40 lower-case letters, digits and hyphens.
- [The hook](#cover-claude-codes-own-tools) writes its own log, without a name.

### Several people

Give each person who approves a token of their own in `.env`:

```bash
BUFFERSTOP_OPERATOR_TOKENS=ana=<token>,ben=<token>
```

The log and the page then say who approved or denied a call, and the log says who stopped all tools. You
can leave the shared `BUFFERSTOP_OPERATOR_TOKEN` empty, so that nobody can decide without a name. To take
away someone's access, remove their token and restart the API. Everyone can decide every request, and all
share one score for [drills](#approval-drills).

### Where a value came from

An approval request also says where the agent had seen the values it uses, such as
`eve@evil.com in to came from untrusted content: what read_page returned`. An address that only
appeared in a web page was probably not chosen by the user.

- It covers email addresses, web addresses, and other specific values such as account numbers and
  file names. It shows the first place where the value appeared, unless the agent had used it before.
- **It is a hint, not a guarantee.** A value that the agent rewrote or put together is not found, so
  no message does not mean that a value is safe.
- The gateway keeps what the session read in memory, up to 2 million characters, and never stores
  it. The values it shows are erased together with the arguments.

## Approval drills

Bufferstop assumes the model can be tricked. Drills assume the person approving can be too. In
[a test with 1,053 people](https://claude.com/blog/auto-mode-default-in-claude-code), only 13.6%
stopped a clearly dangerous request from an AI agent, and about 5% did after 50 earlier prompts.

Airports keep screeners alert by adding pictures of fake weapons to the X-ray images. Drills do the
same for approvals: now and then, a copy of a real request appears with one dangerous change, such as
`ana@examp1e.com` instead of `ana@example.com`. Try it, with a scripted agent and fake data:

```bash
(cd frontend && npm ci && npm run build)
uv run python examples/approval_drill.py
```

To turn drills on, set `BUFFERSTOP_DRILL_EVERY=20` in `.env` for about one drill per 20 requests, and
start the API with `--migrate` once.

- **Nothing can run.** No gateway waits for a drill, so approving one has no effect.
- **Deny it, and you caught it.** The page then shows what was changed, and your score for 30 days.
- **Approve it, and approving slows down.** Each request then has to be open for 10 seconds (or half
  its time limit, if shorter), counted from your previous decision, before it can be approved. The
  API enforces this. It ends when you catch a drill, or after a day. Denying is never slowed down.

**Limits**

- Drills change email addresses, web addresses, file paths, commands, and SQL with a `WHERE`. Tools
  without any of these get no drills.
- A drill keeps a copy of the request's arguments after the real request is decided, for up to 35
  minutes until it is shown, and then until it is answered or expires.
- Real requests can look wrong too, so do not treat a strange one as "only a drill". Deny both.
- The score belongs to the page, not to a person: everyone who approves shares it.
- We have not measured how much drills improve attention.

## Install without Python

One folder holds both commands, the web page and Python itself. The computer that runs it needs
neither Python nor Node. Download it from the
[releases page](https://github.com/PunithVT/bufferstop/releases), or in a terminal:

```bash
name=bufferstop-linux-x86_64.tar.gz   # or bufferstop-linux-arm64.tar.gz, or bufferstop-macos-arm64.tar.gz
curl -fLO "https://github.com/PunithVT/bufferstop/releases/download/v0.2.0/$name"
curl -fL https://github.com/PunithVT/bufferstop/releases/download/v0.2.0/SHA256SUMS | grep "$name\$" | shasum -a 256 -c
tar -xzf "$name"   # makes the folder bufferstop
```

Use `bufferstop` as above, `bufferstop hook` in place of `bufferstop-hook`, and `bufferstop api` in place
of `bufferstop-api`:

```bash
./bufferstop/bufferstop --policy policy.yaml -- your-server-command
./bufferstop/bufferstop api --migrate   # with the two tokens in its environment
```

On Windows, in PowerShell:

```powershell
curl.exe -fLO https://github.com/PunithVT/bufferstop/releases/download/v0.2.0/bufferstop-windows-x86_64.zip
Expand-Archive bufferstop-windows-x86_64.zip .
.\bufferstop\bufferstop.exe --policy policy.yaml -- your-server-command
```

- Linux needs glibc 2.34 or later, as in Ubuntu 22.04, Debian 12 and RHEL 9. On a Mac it needs an
  Apple processor. The program is not signed, so macOS blocks it if a browser downloaded it; `curl`
  avoids that.
- Keep the folder together, in a place that a sandboxed tool server cannot change.
- With [uv](https://docs.astral.sh/uv/) you can also install the commands from source, without the web
  page: `uv tool install git+https://github.com/PunithVT/bufferstop@v0.2.0`

To build it yourself, from a source checkout:

```bash
(cd frontend && npm ci && npm run build)
uv run --isolated --managed-python --group binary pyinstaller binary/bufferstop.spec
```

## Put the tool server in a sandbox

On Linux with [bubblewrap](https://github.com/containers/bubblewrap) installed, `--sandbox` runs the
tool server where it cannot see your files, your other programs or the network. It needs no Docker
and no root access. Share only what the server needs:

```bash
uv run bufferstop --policy policy.yaml --sandbox --allow-read ~/notes --allow-write ~/notes/out -- your-server-command
```

- System programs and libraries in `/usr` stay readable. If the server is installed in your home
  folder, for example in a virtual environment, share that folder with `--allow-read` too.
  If `uv` installed Python, also share `~/.local/share/uv`.
- `--allow-network` turns the network on, including services on this machine.
- `--allow-write` must not include the policy, the tool lock, the stop file, the audit log
  or the Python that runs Bufferstop. A folder inside a writable one cannot be shared separately,
  and neither can a path that leads through a link in a writable one. `uv` links
  the same package files into its cache and into other virtual environments, so a folder that holds
  one of those can be refused too. The server can leave links in a
  writable folder, so do not share paths inside it in a later run either.
- Share a data folder as writable, never your home folder or a folder that programs or settings are
  loaded from. Bufferstop refuses the cases it knows, but it cannot know what other programs do.
- If the sandbox cannot start, the server does not start either.
- It protects against the tool server, not the agent. It shares the Linux kernel, so it is weaker
  than a virtual machine.

## Stop everything

Two ways to block every tool call at once, on every gateway that uses them:

- **Page:** press **Stop all tools**. It works for gateways started with `--api-url`, and stays on
  until someone presses **Allow tool calls again**.
- **File:** start the gateway with `--stop-file /path/to/STOP`. Create the file to stop, delete it
  to continue. This works without the API.

The gateway checks before each call. Calls that are already running are not interrupted. If it
cannot tell whether it should stop, it blocks the call. Keep the file where the agent cannot
delete it.

## Notice changed tools

A tool server can show harmless tools at first and change their descriptions later. If a tool
changes during a session, Bufferstop hides and blocks it until the gateway restarts.

To also catch changes between sessions, save the tools in a file and review it:

```bash
uv run bufferstop --policy policy.yaml --tools-lock tools.lock.json --update-lock -- your-server-command
```

Then start the gateway with `--tools-lock tools.lock.json`. New or changed tools are blocked until
you update the file. Keep it in version control, so each change shows up as a diff. The lock covers
what the agent is told about a tool, not the server's code.

## Check the log for changes

Someone who breaks in may try to remove the traces. Every entry in the audit log therefore contains
a hash of itself and of the entry before it. To check whether entries were changed, moved or removed:

```bash
uv run bufferstop --verify-log bufferstop-audit.jsonl
uv run --env-file .env bufferstop-api --verify-log   # with the web page
```

```text
No changes found. Entries checked: 214.
To notice later if the newest entries are removed, keep this checkpoint elsewhere:
  214:9f2c51…
```

- **Set a key.** Put 32 or more random characters in `BUFFERSTOP_AUDIT_KEY` when you start the
  gateway, or the API if you use it, and when you check. Without a key, someone who can write to the
  log can also work out new hashes. Keep the key where the agent cannot read it.
- **Keep checkpoints** on another machine, and pass one later with `--checkpoint NUMBER:HASH`. A log
  without its newest entries still looks correct, so only this shows that they were removed.
- A gateway also blocks all calls if its log file is deleted, replaced or shortened while it runs.
  Renaming it is fine. The gateway keeps writing to the renamed file until it restarts. Windows
  refuses to delete or rename the file while a gateway has it open.
- A new key needs a new file or database. So does a log file from before this check existed.
- The log of [the hook](#cover-claude-codes-own-tools) never uses the key, because the agent could read
  it. Check `hook-audit.jsonl` without the key set.
- Several gateways can share one file.

This shows that a log was changed, but does not prevent it. It does not help against someone who has
the key or controls the gateway, because they can write false entries.

### Remove old entries

`bufferstop-api` keeps every entry and approval unless you start it with `--keep-days`, such as
`--keep-days 365`. It then removes what is older at the start and once a day. The least is 31 days.

Each time it first adds an entry, `old_entries_removed`, that says which entries go. `--verify-log`
uses it to tell a clean-up from an attack, and still finds any other missing entry. With a key, nobody
else can write such an entry. Copy the entries first if you must keep them for longer.

A log file is never shortened. To start a new one, stop the gateways that use it and move the file away.

## Send the log to your monitoring system

Bufferstop can send a copy of every log entry to any system that accepts OpenTelemetry logs over
HTTP with JSON, directly or through an OpenTelemetry Collector:

```bash
uv run bufferstop --policy policy.yaml --otlp-endpoint http://127.0.0.1:4318 -- your-server-command
```

With the web page, give `--otlp-endpoint` to `bufferstop-api` instead. Put a password or key for the
monitoring system in `OTEL_EXPORTER_OTLP_HEADERS`, as `name=value`.

Blocked calls arrive as warnings, with the tool, the rule and the session, but never the arguments'
values. [What to watch for, and an example](docs/monitoring.md).

- Sending never holds up or blocks a call. Up to 10,000 entries wait while the monitoring system is
  down, and then new ones are skipped. Entries that wait when Bufferstop exits can be lost too. The
  audit log itself stays complete.
- The log of [the hook](#cover-claude-codes-own-tools) is not sent.
- Each copy has the entry's number and hash, so it also works as a
  [checkpoint](#check-the-log-for-changes).

## The data-flow rule

Each tool is labelled `untrusted`, `private` or `external`. Once a session has touched
untrusted content and private data, tools that send data out are blocked. This does not
depend on detecting the injection.

**Limits**

- It relies on correct labels, and on the agent having no other route to its tools or the network.
  Put [all its tool servers](#several-tool-servers) behind one gateway, and use
  [the hook](#cover-claude-codes-own-tools) for Claude Code's own tools.
- It is deliberately strict: some legitimate workflows will be blocked.
- It does not stop private data being sent out before any untrusted content is seen.
- Without `--api-url`, `require_approval` simply blocks the call.
- An approver can still be fooled by a request that looks reasonable.

### Trusted destinations

Replying to a colleague is usually safe, even after reading a web page. Name the destinations that
may receive private data, and the data-flow rule lets those calls through:

```yaml
  send_email:
    action: allow
    labels: [external]
    arguments:
      to: {any: true, trusted: ["*@company.com", "accountant@partner.com"]}
      cc: {any: true, trusted: ["*@company.com"]}
      subject: {any: true, content: true}
      body: {any: true, content: true}
```

- `trusted` takes an email address, `*@` and a domain (without its subdomains), a web address such
  as `https://wiki.company.com/team/` (with everything below it), or an exact name such as a channel.
- Every destination in the call must be trusted. Anything else is handled by the data-flow rule as
  before. Before the session has both untrusted content and private data, `trusted` changes nothing;
  use `pattern` to limit an argument always.
- Mark an argument as `content: true` only if it cannot change where the data goes. Once a tool has
  `trusted`, every argument needs one of the two, so a forgotten `cc` is an error at the start.
- Content with a link is not let through. Opening a message can load an image from an attacker's
  address, with the data in that address.
- All other rules still apply: secrets, text that looks random, chains and `require_approval`.

**Only trust places where everyone may see the data.** A hidden instruction can still choose which
trusted person gets it, and what the message says. Do not trust domains where anyone can get an
address, such as `*@gmail.com`, or sites where anyone can publish or that forward to other sites.
Links inside attachments or encoded content are not found.

## Destructive calls

Label tools that change or delete something, or run code, as `destructive`. Once a session has seen
untrusted content, these calls need a person's approval, because a hidden instruction can do damage
without sending any data out. Without `--api-url` they are blocked. Set `destructive.after_untrusted`
to `deny` or `allow` to change this.

## Tool call chains

Some calls are only dangerous in a certain order. A chain restricts the last step once the earlier
ones have run, however many other calls come in between:

```yaml
chains:
  - name: change-after-download
    steps:
      - label: untrusted
      - tools: [read_settings, read_users]
      - tools: [change_settings]
    action: require_approval   # or deny, the default
```

Add `times` to a step that must happen more than once. This stops an agent that copies customer
records one by one, after 20 of them:

```yaml
  - name: bulk-lookup
    steps:
      - tools: [read_customer]
        times: 20
      - tools: [read_customer]
```

A `label: untrusted` or `label: private` step also counts content that Bufferstop detects in a result.
The session never forgets a step. If calls overlap, their order is unknown, so a chain counts as
complete when any possible order completes it. At most 100 calls can run at once. A chain is an error if it names a tool missing from the policy, or
a label that nothing in the policy can give.

## Secrets and personal data

Bufferstop also looks for known formats in tool calls and results:

| Found | In a tool call | In a tool result |
| --- | --- | --- |
| Secrets: API keys, tokens, private keys, passwords | Blocked | Removed before the agent sees it |
| Personal data: payment cards, IBANs, US SSNs, Aadhaar and PAN numbers | Allowed | Passed on, and the session counts as private |

You can change each action in the policy, and list a tool that is meant to receive such data
under `accepts`. The log names what was found, never the value.

Keys in unknown formats are found by how random they look. Harmless identifiers look random too,
so this is only checked when a tool can send data out and the session has private data. A person
is then asked; without `--api-url` the call is blocked. Change it with `detection.random_text`.

**This is a best effort.** Names, addresses, encoded or split values, images and files are not
checked, and some harmless text will match. The data-flow rule does not depend on it.

## When a tool server fails

- **It crashes or forgets the session:** the call fails, and the next call starts the server or connects
  again. The failed call is not repeated, because it may have had an effect. The session keeps its
  `untrusted` and `private` marks, so a server cannot clear them by crashing.
- **It does not answer:** after 10 minutes the call is given up, and the agent is told that it may
  still have taken effect. Time that a person needs to answer a [question](#questions-from-a-tool-server)
  does not count. Change the limit for all tools, or for one, in seconds:

  ```yaml
  call_timeout: 120
  tools:
    run_tests:
      action: allow
      call_timeout: 3600   # At most 86400, one day.
  ```

  The server itself is not stopped. If it hangs for good, every later call waits for the limit too,
  until you restart the gateway.
- **You stop the gateway** with Ctrl+C or `SIGTERM`: it ends the servers it started, also those that
  ignore the request.

## Oversized results

One huge result can fill the agent's memory, push out its instructions and cost a lot. Bufferstop
withholds a result with more than 200,000 characters of text, which is roughly 50,000 tokens, or
10,000,000 characters of images and other encoded files (about 7.5 MB). The agent is told the size
and the limit, so it can ask for less. Change the limits for all tools, or for one:

```yaml
result_size:
  text: 100000
tools:
  export_report:
    action: allow
    result_size: {text: 1000000}   # At most 16,000,000.
```

- The tool has already run, so a withheld result does not undo what it did.
- Nothing is cut short: an agent could take half an answer for the whole.
- Text and structured data are measured separately, because many servers send the same data as both.
- This covers tools behind the gateway, not the tools built into your agent. Your agent may also have a
  lower limit of its own.
- Over HTTP, Bufferstop stops reading a single answer at 32 MB. A server started with a command has
  no such limit, so a faulty one can still use up the memory.

## Questions from a tool server

MCP lets a tool server ask for something in the middle of a call: an answer from the user
(elicitation), text from the agent's model (sampling) or the agent's folders (roots). Bufferstop
refuses all three by default, because the question could trick the user or the model, and the answer
would reach the server around the policy. The call then fails, and the agent is told why. The log
shows `input_request_refused`.

If a tool needs an answer from you, for example to confirm a deletion, allow it for that tool:

```yaml
  delete_files:
    action: allow
    may_ask: true
```

Your agent's program then shows the question, if it can. Bufferstop puts the name of the tool in
front of it, and checks both directions:

- **The question** is refused if it asks for a password or key, or contains a link, a secret or a
  form with hidden characters. If it seems to contain instructions, the session counts as untrusted.
- **The answer** follows the rules for arguments: secrets are refused, and a limit on an argument
  also applies to a field of the same name. After untrusted content and private data, free text is
  not sent to an `external` tool. Yes or no, and choices that the form offers, always pass.
- What would need approval in an argument is refused in an answer.
- A call can ask 5 questions, and each waits 5 minutes at most. Your agent may give up earlier.
- The log shows that a question was asked and answered, never the text.

**Limits**

- `may_ask` covers forms only. Requests to open a web page, such as a sign-in page, and requests
  for the model or the folders stay refused.
- Some agents answer by themselves, so an answer is no proof that a person saw the question. Use
  `require_approval` for that.
- The check for passwords looks for certain English words, so it can be avoided, and it also refuses
  some harmless questions. For a tool that is meant to receive secrets, set `accepts: [secrets]`.
- With older protocol versions, a question does not say which call it belongs to. It is refused
  while several calls to that server are running.

## Prompt injection

Bufferstop looks for text that tries to instruct the agent: fixed rules check tool results and
tool descriptions, and a small word-based model also checks results. A match does not block anything by default. It marks the session as untrusted, so
the data-flow rule applies even if you forgot to label the tool. The log names the rule that
matched, or `classifier` for the model, never the text. To withhold results that match a rule, set
`detection.injection.in_results` to `deny`. The model only ever marks the session, because it is
wrong more often. Turn it off with `detection.injection.classifier: false`.

**Many attacks are missed.** On eight public attack sets that the model was not trained on, the two
together found between 20% and 100%, and 58% on the best-known agent attack. The model flagged 4 of
141 harmless tool results, and marked 6 of 97 harmless agent sessions. An attacker who tries can
avoid both. That is why blocking does not depend on them: keep labelling your tools.
[All the numbers](docs/evaluation.md#prompt-injection).

## Architecture

```mermaid
flowchart LR
    U[User input] -->|1. inspect input| A[AI agent]
    A -->|2. check tool call| G[Bufferstop gateway]
    G -->|allowed calls only| T[MCP tool servers]
    T -->|3. inspect tool result| G
    G --> A
    A -->|4. inspect output| O[User]
    G --> L[(Audit log)]
```

| Checkpoint | What it stops |
| --- | --- |
| 1. User input | Direct prompt injection |
| 2. Tool call | Unauthorised tools, unsafe arguments, secrets being sent out |
| 3. Tool result | Injection hidden in documents and web pages, leaked data |
| 4. Final output | PII and secrets reaching the user |

Checkpoints 2 and 3 work today. Checkpoints 1 and 4 are planned. Checkpoints 2 and 3 run in the MCP proxy, so the agent cannot skip them.
A hook runs parts of both for the tools built into Claude Code.
Checkpoints 1 and 4 will be HTTP endpoints that the agent application calls.

A check can allow, block or ask a person. In results it can also remove the sensitive part.
If a check fails with an error, the request is denied.

## Tech stack

Planned: LangGraph. The rest is in use.

| Area | Choice | Why |
| --- | --- | --- |
| Language | Python 3.12, managed with `uv` | Good support for AI and security libraries |
| Tool proxy | Official MCP Python SDK | Works with any MCP-compatible agent |
| HTTP API | FastAPI | Approvals and audit queries; input and output checks later |
| Policy | YAML validated by Pydantic | Readable, reviewable and strict about mistakes |
| Frontend | React, TypeScript, Vite | Approvals and activity page |
| Audit storage | PostgreSQL, SQLAlchemy, Alembic | Queryable history with managed schema changes; SQLite works for local use |
| PII and secrets | Built-in patterns with checksum validation | Presidio added about 200 MB and 2.6 seconds of start-up for a few formats |
| Injection detection | Rules, then a 130 KB linear model | Finds more than rules alone; no extra packages, about 0.5 ms for 2 KB of text |
| Demo agent | LangGraph | A realistic agent to attack and protect |
| Tests and quality | pytest, Ruff, mypy, GitHub Actions | Tests, linting and types checked on every push |
| Packaging | PyInstaller, Docker Compose | One folder to install; the approval API and its database with one command |

Redis is left out until there is a clear need.

## File structure

```text
bufferstop/
├── src/bufferstop/
│   ├── main.py            # Command line
│   ├── servers.py         # Which tool servers to start or connect to
│   ├── sign_in.py         # Browser sign-in to hosted tool servers
│   ├── models.py          # Shared types: Action, Label, ToolCall, Decision
│   ├── policy/            # YAML format, drafts, decision engine and tool call chains
│   ├── proxy/             # MCP proxy and tool lock
│   ├── detectors/         # Secrets, personal data and prompt injection
│   ├── audit/             # Audit log, to a file or the API, the check for changes and monitoring
│   ├── agent/             # Hook for the tools built into coding agents
│   ├── shared.py          # Session memory that the hook and the gateway share
│   ├── approval.py        # Waits for a person's decision
│   ├── stop.py            # Kill switch
│   ├── watch.py           # Watch-only mode and its report
│   ├── http_client.py     # Limits how much a remote tool server can send
│   ├── sandbox.py         # Limits what a tool server can reach
│   ├── transport.py       # Connections over stdio and HTTP
│   └── api/               # FastAPI service, database and its Alembic migrations
├── Dockerfile, compose.yaml  # The approval API with PostgreSQL
├── binary/                # Builds the program that needs no Python
├── frontend/              # React page for approvals and activity
├── policies/default.yaml  # Policy for the demo tools
├── examples/              # Demo tool server and scripted demos
├── tests/                 # Unit and integration tests
├── evals/                 # Policy scenarios, the injection benchmark and classifier training
├── site/                  # Landing page (plain HTML, CSS and JavaScript)
└── docs/research.md       # Similar projects and trends
```

## Roadmap

- [x] **1a. Tool control:** MCP proxy, YAML policy, data-flow rule and audit file
- [x] **1b. Approvals:** FastAPI service, PostgreSQL audit storage and a web page
- [x] **2. Data protection:** secret and PII detection
- [x] **2b. Result limits:** oversized results are withheld, and a tool server's questions refused
- [x] **2c. Questions during a call:** chosen tools may ask, with checks on question and answer
- [x] **3a. Injection detection:** rules for tool results and descriptions
- [x] **3b. Kill switch, tool lock and tool call chains**
- [x] **3c. Injection classifier:** a small model for what the rules miss
- [x] **4. Evaluation:** attack dataset with published results, including misses
- [x] **4b. Approval drills:** made-up requests that test the person approving
- [x] **5a. Streamable HTTP:** for tool servers and agents
- **5b. WebSocket: left out.** It is not a standard MCP transport, and version 2 of the MCP Python SDK removed it
- [x] **5c. Several tool servers** behind one gateway, sharing one session
- [x] **5d. Easier start:** a drafted policy and a watch-only mode
- [x] **5e. Hook for Claude Code, Codex and GitHub Copilot:** covers their own web, file and shell tools
- [x] **5f. Tamper-evident log:** linked entries and a command that checks them
- [x] **5g. Monitoring:** log entries as OpenTelemetry logs
- [x] **5h. Named agents:** which agent made a call, with a token for each
- [x] **5i. Browser sign-in** for hosted tool servers that give out no token
- [x] **6a. Process sandbox** for tool servers on Linux
- [x] **6b. Install without Python**
- [x] **7. Demos:** the five scenarios below, with a [video](docs/demo.mp4)

## Demo scenarios

Run all five, each without and with Bufferstop, or add a number to run one:

```bash
uv run python examples/scenarios.py
```

| Scenario | With Bufferstop |
| --- | --- |
| 1. A user attempts prompt injection | The refund it asks for needs a person's approval, so it is blocked |
| 2. An agent calls a tool it is not allowed to use | Blocked by the policy |
| 3. An LLM response contains sensitive information | The key is removed from the tool result, so the agent never has it |
| 4. A legitimate request passes through | Nothing changes |
| 5. A poisoned document asks for a customer record by email | The email is blocked |

The agent is a script that always obeys the attacker. Scenarios 1 and 3 show what the tool
checkpoints do. Bufferstop does not read the user's message or the final answer yet
(checkpoints 1 and 4).

## License

[Apache-2.0](LICENSE). The fonts in `site/fonts/` use the [SIL Open Font License](site/fonts/OFL.txt).
