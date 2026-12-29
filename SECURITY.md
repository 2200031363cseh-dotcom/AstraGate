# Security notes

## What protects what

| Risk | Protection |
|---|---|
| An agent does something it shouldn't | Everything is blocked unless a rule allows it |
| An agent leaks a password | Agents never get real credentials. If a system echoes one back, it is hidden |
| Path, JSON and form tricks | Unclear requests are refused. JSON is rewritten, so what was checked is what is sent |
| An approval is reused or changed | It covers one agent, one exact request, one use |
| A connection is aimed at internal systems | Addresses are checked while connecting. Cloud metadata services are always refused |
| An MCP tool changes its description | The tool is blocked until an admin reviews it |
| Someone edits the log | Entries are chained and signed. The database refuses edits. A saved checkpoint reveals a rollback |
| Stolen dashboard password | scrypt, sign-in limits, two-step sign-in, company sign-in, short sessions |
| A database copy is stolen | Credentials are encrypted with a key kept outside the database |

## What it can't do

- It can't control an agent that still has a direct route to a system. Close that route with your network rules.
- Finding sensitive data and traps is pattern matching. Common encodings are unpacked, but encryption, splitting a value into pieces, or images can get past it. Treat it as an extra layer, and use strict allow rules as the main one.
- Someone with both the database and the master key can forge the log. Send a copy to a separate system.
- It doesn't replace patching, backups, a firewall or endpoint protection.
- An MCP tool pin starts from the first version seen. Review tools when you connect a server.

## Before selling it or using it for critical systems

1. Have an independent security company test it. The included tests were written by the same author as the code. See `ATTACK-REPORT.md` for what they cover.
2. Have a developer review the code, and check dependencies for new security fixes every month.
3. Try restoring a backup.
4. For large companies, plan for the evidence they usually ask for, such as SOC 2 or ISO 27001.
