# Access and Credentials (for the penetration tester)

## Live test instance
- **URL:** https://astragate.onrender.com
- This is a dedicated TEST instance with fake data only. No real customer data is present.
- It is hosted on a free plan, so it may sleep after ~15 minutes idle and take ~30-60 seconds
  to wake on the first request. If the data appears reset, contact us for a fresh setup code.

## Test accounts
Create or request a login for each role you want to test. AstraGate has four roles:

| Role | Login (fill in) | Purpose |
|------|-----------------|---------|
| Owner | ________________ | Full control, company settings |
| Administrator | ________________ | Manage agents, connections, rules, traps |
| Approver | ________________ | Approve or reject held requests |
| Auditor | ________________ | Read-only: activity log and settings |

> We will provide these credentials separately (not committed to the repository).

## Agent (gateway) key for request-path testing
- Create an agent in the dashboard (Agents → Add an agent) to receive a gateway key
  (begins with `ag_`). Use it as a Bearer token against the `/gw/...`, `/mcp/...`,
  and `/v1/check` endpoints.
- We can also pre-create one and share it separately on request.

## Source code
- Repository: https://github.com/2200031363cseh-dotcom/AstraGate
- Ask us to add you as a collaborator if you need read access for a code-assisted review.

## How to reach us
- Report findings privately to: ________________ (email)
- Please share the report and a re-test after we fix the important findings.
