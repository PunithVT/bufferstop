# Running Bufferstop for real

Bufferstop is early software. It has many automated tests, but **no independent security review**, and
we know of no long-running use in production. Start with an agent whose mistakes you can undo, and with
[`--watch`](../README.md#start-with-a-drafted-policy).

## What runs where

| Part | How many | Where |
| --- | --- | --- |
| Gateway (`bufferstop`) | One for each agent session | On the agent's machine, started by the agent or next to it |
| Approval API (`bufferstop-api`) | One | On a machine or user account that the agents cannot log in to |
| PostgreSQL | One | Only reachable from the API |

An agent that runs as the same user as the gateway can read its token, its policy and its log. Give the
agent its own user account or container. The API belongs on another machine, or at least another account,
because its `.env` holds the operator token.

## Start the API with PostgreSQL

With Docker, from a source checkout:

```bash
cp .env.example .env    # Fill in the tokens, the audit key and the database password.
chmod 600 .env
docker compose up --build --detach --wait
```

It listens on http://127.0.0.1:8000, keeps entries for 365 days, and starts again after a crash or a
reboot. Edit [compose.yaml](../compose.yaml) to change that. Set the audit key before the first start: a
database keeps the key it was started with. Store a copy of the key somewhere safe.

SQLite is fine for one person. With 30 gateways sending without a pause, both handled more than 150 calls
a second on a 4-core machine without an error, but some calls waited up to 3 seconds with SQLite and 0.7
with PostgreSQL.

### Reach it from other machines

Gateways refuse `http://` for anything but their own machine, because they send a token. Put a proxy with
HTTPS in front. With [Caddy](https://caddyserver.com) this is the whole configuration:

```text
bufferstop.example.com {
    reverse_proxy 127.0.0.1:8000
}
```

Limit who can reach it to your own network or VPN. Nothing limits attempts to guess a token, so generate
each one as `.env.example` says. [Give each person their own](../README.md#several-people), so that the
log says who decided.

## Check that it works

- `GET /healthz` answers 200, or 503 when the database does not work. It needs no token.
- Send the log to your monitoring system, and [set the alerts](monitoring.md#worth-an-alert).
- Try the kill switch and one approval before you rely on them.
- Once a week, check the log and keep the checkpoint that it prints on another machine:

  ```bash
  docker compose exec api bufferstop-api --verify-log
  ```

## When something fails

Bufferstop blocks calls if it cannot do its job. Plan for that, because it stops your agents:

| What fails | What happens |
| --- | --- |
| The API or its database | Gateways with `--api-url` block every call until it works again |
| The disk of a log file is full | That gateway blocks every call |
| A tool server | Only its calls fail. [It is started again](../README.md#when-a-tool-server-fails) |
| The monitoring system | Nothing is blocked. Up to 10,000 entries wait, and then some are skipped |
| The gateway itself | The agent has no tools. A new gateway starts with a **new session, without marks** |

Because of the last row, start a new agent session too whenever a gateway has restarted. Otherwise the
agent may still remember an untrusted page that the gateway no longer knows about.

## Back up and restore

```bash
docker compose exec -T database pg_dump --username bufferstop --format custom bufferstop > bufferstop.dump

docker compose stop api
docker compose exec -T database pg_restore --username bufferstop --dbname bufferstop \
    --clean --if-exists --single-transaction < bufferstop.dump
docker compose start api
```

Then run `--verify-log` with your last checkpoint. It fails if the backup is older than the checkpoint,
which is right: the entries in between are gone. A backup can hold the arguments of approvals that were
waiting at that moment, so protect it like the database.

## Update

1. Read the release notes, and make a backup.
2. Get the new version, and run `docker compose up --build --detach --wait`. It updates the tables.
3. Update the gateways. Print [the hook's settings](../README.md#cover-claude-codes-own-tools) again and
   replace the old ones.

There is no way back to an older version after the tables have changed, except with the backup.

To change a token, edit `.env`, run `docker compose up --detach`, and restart the gateways that use it.

## What is missing

- An independent security review.
- Accounts with single sign-on or a second factor. [Each person can have a token](../README.md#several-people),
  but everyone with one can decide everything.
- Several API servers at once. It may work with PostgreSQL, but nobody has tried it.
- Memory limits for a tool server that is started with a command. Use your system's, such as
  `MemoryMax` in systemd.
