# AstraGate 1.3

A security gate between AI agents and your company's systems. An agent gets an AstraGate key, never a real password. Each request is checked against your rules, then allowed, blocked, or held until a person approves it.

## Try it on your computer

You need Python 3.11 or newer.

- **Windows:** double-click `start-windows.bat`. Windows may warn about an unknown publisher the first time, because the file has no paid signature. To check everything on your own computer, run `test-windows.bat`
- **Mac or Linux:** run `./start.sh`

Open http://127.0.0.1:8443 and enter the setup code shown in the window. This mode works only on that computer.

## Run it for a company

You need a Linux server with Docker, and a domain name that points to it.

```
python3 deploy/make-env.py gate.yourcompany.com
docker compose up -d --build
docker compose logs app        # shows the setup code
```

HTTPS is set up automatically. **Back up two things:** the database, and `MASTER_KEY` from `.env`. Keep them in separate places. Without the key, saved credentials can't be read.

## First steps

1. **Agents:** add one for each AI agent and copy its key.
2. **Connections:** connect a web API or MCP server, with its real credential.
3. **Rules:** write what's allowed. Anything else is blocked.
4. **Traps:** plant a fake key or customer record.
5. **Settings:** turn on two-step sign-in for everyone and add your chat webhook. If you use company sign-in, also require it, so people who leave lose access.

Then change the agent to use the gateway address. "How to use" on each connection shows it.

**Remove the agent's old credentials and its direct network access to those systems.** If an agent can still reach a system directly, it can go around the gate.

## Three ways to connect

| Type | Address | Can AstraGate enforce it? |
|---|---|---|
| Web API | `/gw/NAME/path` | Yes, requests pass through it |
| MCP server | `/mcp/NAME` | Yes, requests pass through it |
| Inside your own app | `POST /v1/check` | No, your app must obey the answer |

`sdk/astragate_client.py` is a small Python helper that can also wait for approvals.

## Rules

- Block beats ask, and ask beats allow.
- `*` stands for one part of a path and `**` for anything. Examples: `GET /customers/*`, `tool:send_email`, `** /**`.
- Conditions can look at sensitive data in the request, the time, and fields such as `body.amount > 1000`. If a field is missing or unreadable, block and ask rules apply and allow rules don't.

## Sizes

| | Setup |
|---|---|
| Small | One server. The default SQLite database is enough. |
| Medium | Docker Compose as above, with PostgreSQL. |
| Large | Several `app` containers behind your load balancer, sharing one PostgreSQL and one `MASTER_KEY`. Use company sign-in, and send `ASTRAGATE_AUDIT_STREAM` to your SIEM. |

In our test, one 2-core machine handled about 130 to 210 full requests a second, while also running the test systems. Measure on your own hardware before a large rollout.

## Settings (environment variables)

| Name | Meaning |
|---|---|
| `ASTRAGATE_DATABASE_URL` | PostgreSQL address. Empty means SQLite. |
| `ASTRAGATE_MASTER_KEY` | Protects saved credentials and signs the log. Create one with `python -m astragate genkey`. |
| `ASTRAGATE_PUBLIC_URL` | The address people use, with https:// |
| `ASTRAGATE_ALLOWED_HOSTS` | Accepted host names, separated by commas. Normally taken from `ASTRAGATE_PUBLIC_URL`. If agents or a load balancer use another name, list every name here |
| `ASTRAGATE_ALLOW_PRIVATE_NETWORKS` | Set to `0` when you host several outside companies on one install |
| `ASTRAGATE_AUDIT_STREAM` | A file, or `-` for the console, that also receives every log entry |
| `ASTRAGATE_MAX_BODY`, `ASTRAGATE_MAX_RESPONSE` | Largest request and answer in bytes. Normally 1 MB and 2 MB. Larger ones take longer to check. |
| `ASTRAGATE_TRUSTED_PROXY` | Address of your load balancer, so sign-in limits see real visitor addresses |

## Updating from an earlier version

Stop the server, copy your `data` folder (and `.env` if you use Docker) into the new version, and start it. Your agents, rules and log are kept.

## Commands

```
python -m astragate verify-log
python -m astragate reset-password person@company.com
python -m astragate create-company "Name" owner@company.com
```

## Tests

```
pip install pytest && python -m pytest tests
TEST_DATABASE_URL=postgresql://... python -m pytest tests   # WARNING: wipes that database
```
