"""
Token capture helper for Server #3.

Runs the Auth for MCP client flow against Server #3. The client identifies
itself to Auth0 with a Client ID Metadata Document (CIMD), the user signs in
with an OAuth 2.1 authorization-code flow that uses PKCE, and the resulting
Auth0 JWT is presented to Server #3. The server's DemoBearerCapture
middleware intercepts that JWT and writes it to tokens.env automatically.
Also prints the token's sub claim so you can paste it into data.py.

Prerequisites:
  - CIMD_CLIENT_METADATA_URL in .env: the public HTTPS URL where you host your
    CIMD document (template: client.example.json, steps: setup/README.md)
  - Dynamic CIMD registration is enabled on the tenant, so Auth0 registers the
    client on the first authorization request (no admin step beforehand)
  - The tenant and API setup listed in server.py's docstring

Run (with Server #3 running):
    cd server-3-resourceserver/
    python pkce_client.py
    OR: make capture-tokens  (runs this after 00_capture_token.py)
"""

import asyncio
import base64
import json
import os
import sys
from pathlib import Path

from dotenv import load_dotenv
from fastmcp import Client
from fastmcp.client.auth import OAuth

load_dotenv()

SERVER_URL = "http://127.0.0.1:8003/mcp"
CIMD_URL = os.getenv("CIMD_CLIENT_METADATA_URL", "")
CALLBACK_PORT = int(os.getenv("CIMD_CALLBACK_PORT", "8765"))
TOKENS_ENV = Path(__file__).parent.parent / "tokens.env"


def _decode_claims(token: str) -> dict:
    try:
        p = token.split(".")[1]
        p += "=" * (4 - len(p) % 4)
        return json.loads(base64.urlsafe_b64decode(p))
    except Exception:
        return {}


async def main():
    if not CIMD_URL:
        sys.exit(
            "CIMD_CLIENT_METADATA_URL is not set.\n"
            "Host your CIMD document over HTTPS (template: client.example.json),\n"
            "have a tenant admin approve it in Auth0, then set\n"
            "CIMD_CLIENT_METADATA_URL in .env. Steps: setup/README.md"
        )

    print(f"\nConnecting to {SERVER_URL} (Auth0 CIMD + PKCE flow)...")
    print(f"Client ID Metadata Document: {CIMD_URL}")
    print("A browser window will open for Auth0 login.\n")

    try:
        # Auth0 requires an exact redirect URI, so the port is pinned here and
        # must match the redirect_uris entry in the hosted CIMD document.
        oauth = OAuth(client_metadata_url=CIMD_URL, callback_port=CALLBACK_PORT)
        async with Client(SERVER_URL, auth=oauth) as client:
            result = await client.call_tool("list_payments", {"user_id": "alice"})
            print(f"Tool call succeeded: {result.data.get('user_id')} — {len(result.data.get('payments', []))} payments\n")
    except Exception as exc:
        print(f"[!] Connection failed: {exc}")
        print(f"    Is Server #3 running?  make server3")
        sys.exit(1)

    # Token is written to tokens.env by the server's DemoBearerCapture middleware
    if TOKENS_ENV.exists():
        content = TOKENS_ENV.read_text()
        token = ""
        for line in content.splitlines():
            if line.startswith("ALICE_AUTH0_TOKEN="):
                token = line.split("=", 1)[1]
                break

        if token:
            claims = _decode_claims(token)
            print(f"✓ ALICE_AUTH0_TOKEN written to tokens.env")
            print(f"  sub : {claims.get('sub', '?')}  ← paste into server-3-resourceserver/data.py")
            print(f"  aud : {claims.get('aud', '?')}")
            print(f"  azp : {claims.get('azp', '?')}  ← the client Auth0 issued this to; confirm in the Auth0 dashboard that it is your CIMD client")
            print(f"  exp : lifetime {claims.get('exp',0) - claims.get('iat',0)}s")
        else:
            print(f"[!] Token not found in tokens.env — check server-3 logs for DEMO | auth0_token=")
    else:
        print(f"[!] tokens.env not found — check server-3 logs for DEMO | auth0_token=")


if __name__ == "__main__":
    asyncio.run(main())
