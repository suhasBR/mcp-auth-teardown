# server-2-proxy/

**FastMCP auth-proxy approach** — convenient and popular, with caveats named precisely.

## What this server does

FastMCP's `Auth0Provider` acts as an OAuth proxy: it holds a confidential Auth0
application credential and bridges the OIDC/PKCE sign-in flow between MCP
clients and Auth0. Users still sign in and consent; FastMCP then issues its
own short-lived JWTs to clients rather than forwarding Auth0's.

## The design tension (this is the centerpiece of the blog post)

FastMCP's auth-proxy pattern is popular because it's easy: the MCP server
handles Auth0 interaction so the agent host doesn't have to. But this means:

1. The MCP server holds a long-lived client secret — server compromise means
   the attacker can impersonate the Auth0 application itself
2. FastMCP issues its own JWTs (HS256, no `sub` on the wire) — user identity
   is only available via server-side session state, not the token itself
3. `sub` ↔ `user_id` binding (`server.py`'s `_check_sub()`) only works for
   users with a configured mapping — an unmapped user is warned, not blocked
4. Auth0's own audit log shows "application authorized" — it does not record
   individual tool calls or their parameters; that trail lives only here

## Auth0 resources needed

- Application: Regular Web App (confidential client — holds a secret, used
  for the OAuth-proxy/PKCE sign-in flow, not machine-to-machine)
- API: `api://payment-agent-v2` (or your preferred identifier)
- Scopes: `payments:read`, `payments:write`, `payments:cancel`

See `../setup/README.md` for the manual setup steps.

## Files

```
server-2-proxy/
├── server.py          # FastMCP server, Auth0Provider wiring, tools, sub binding
├── data.py            # Dummy payment data (alice, bob, charlie)
├── requirements.txt
└── .env.example
```
