# setup/

Auth0 provisioning scripts — run these once to create the resources needed for
Server #2 and Server #3. Server #1 needs nothing here.

## What gets provisioned

| Resource | Used by | Notes |
|----------|---------|-------|
| Regular Web App: `mcp-payment-agent-proxy` | Server #2 | Confidential client (holds a secret) for the OAuth-proxy, user-sign-in pattern — not M2M/client-credentials |
| API: `api://payment-agent-v2` | Server #2 | Identifier + scopes for the proxy server |
| API: `http://127.0.0.1:8003/mcp` | Server #3 | Identifier must equal Server #3's resource URL; scopes below |
| CIMD client: your hosted `client.json` | Server #3 client | Registered through Auth for MCP; see "Register the Server #3 client with CIMD" below |

## Scopes provisioned on both APIs

- `payments:read` — list payments for a user
- `payments:write` — book a new payment
- `payments:cancel` — cancel a pending payment

## Register the Server #3 client with CIMD

Server #3 uses Auth0's Auth for MCP, and the demo client identifies itself with a
Client ID Metadata Document (CIMD). The client's `client_id` is the HTTPS URL
where its metadata is hosted, so there is no registration endpoint call.

1. Generate the document (a template is checked in as
   `server-3-resourceserver/client.example.json`):
   ```bash
   fastmcp auth cimd create \
     --name "MCP Auth Teardown Demo Client" \
     --redirect-uri "http://localhost:8765/callback" \
     --client-id "https://YOUR-HOST/oauth/client.json" \
     -o client.json
   ```
2. Host `client.json` at that exact HTTPS URL (any static host works: GitHub Pages,
   Cloudflare Pages, Vercel, S3). The `client_id` inside the file must equal the URL.
3. Check it: `fastmcp auth cimd validate https://YOUR-HOST/oauth/client.json`
4. Turn on the tenant settings (Settings → Advanced): **Client ID Metadata Document
   Registration**, then **Dynamic CIMD Registration** beneath it. Also enable the
   **Resource Parameter Compatibility Profile**, and make sure the connection your
   users sign in with is promoted to domain level.
5. Add `CIMD_CLIENT_METADATA_URL=https://YOUR-HOST/oauth/client.json` to
   `server-3-resourceserver/.env`, then run `make capture-tokens`. In dynamic mode
   nothing is submitted to Auth0 beforehand: the first authorization request registers
   the client, and the user approves a consent screen that shows the client name.

Notes:
- Auth0 requires an exact `redirect_uri`. The preview rejects a wildcard port such as
  `http://localhost:*/callback`, so the document pins `http://localhost:8765/callback`
  and `pkce_client.py` passes `callback_port=8765` (override with `CIMD_CALLBACK_PORT`).
- Dynamic CIMD registration is currently Early Access. Auth0 also supports manual
  registration, where an admin imports the URL (Applications → Create Application →
  Import from URL) and approves the client first. A client cannot switch between the
  two modes once it exists.
- Verify with `GET /api/v2/clients?external_client_id=<your URL>`. A dynamically
  registered client shows `external_metadata_created_by: client`.

## TODO (author writes or reviews)

`provision_auth0.py` — Python script using the Auth0 Management API to create
all of the above. Use `AUTH0_DOMAIN`, `AUTH0_MGMT_CLIENT_ID`, and
`AUTH0_MGMT_CLIENT_SECRET` from your `.env`.

Alternatively: Terraform using the `auth0` provider (cleaner for repeatability).

## Quickstart (once script is implemented)

```bash
cd setup
pip install auth0-python python-dotenv
cp ../.env.example ../.env
# Fill in AUTH0_DOMAIN, AUTH0_MGMT_CLIENT_ID, AUTH0_MGMT_CLIENT_SECRET
python provision_auth0.py
```

The script should print the generated client IDs and API identifiers,
then write them into `../.env` automatically.
