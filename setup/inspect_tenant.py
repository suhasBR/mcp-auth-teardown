"""
Read-only look at the Auth0 tenant, to plan the Server #3 / CIMD setup.

Reads AUTH0_DOMAIN, AUTH0_MGMT_CLIENT_ID and AUTH0_MGMT_CLIENT_SECRET from the
repo-root .env (gitignored). Never prints the secret or the access token.
Makes GET requests only; nothing in the tenant is changed.

Run from the repo root:
    .venv/bin/python -I setup/inspect_tenant.py
"""
import os
import sys
from pathlib import Path

import httpx
from dotenv import load_dotenv

load_dotenv(Path(__file__).resolve().parent.parent / ".env")

DOMAIN = os.getenv("AUTH0_DOMAIN", "").strip()
CLIENT_ID = os.getenv("AUTH0_MGMT_CLIENT_ID", "").strip()
CLIENT_SECRET = os.getenv("AUTH0_MGMT_CLIENT_SECRET", "").strip()
SERVER_3_API = "http://127.0.0.1:8003/mcp"

if not all([DOMAIN, CLIENT_ID, CLIENT_SECRET]):
    sys.exit("Missing AUTH0_DOMAIN / AUTH0_MGMT_CLIENT_ID / AUTH0_MGMT_CLIENT_SECRET in root .env")

BASE = f"https://{DOMAIN}"


def get_token() -> str:
    r = httpx.post(
        f"{BASE}/oauth/token",
        json={
            "grant_type": "client_credentials",
            "client_id": CLIENT_ID,
            "client_secret": CLIENT_SECRET,
            "audience": f"{BASE}/api/v2/",
        },
        timeout=15,
    )
    if r.status_code != 200:
        sys.exit(f"Token request failed: HTTP {r.status_code} {r.json().get('error_description', r.text)[:200]}")
    return r.json()["access_token"]


def get(client: httpx.Client, path: str, **params):
    r = client.get(f"{BASE}/api/v2/{path}", params=params, timeout=15)
    if r.status_code != 200:
        msg = r.json().get("message", r.text) if r.headers.get("content-type", "").startswith("application/json") else r.text
        return None, f"HTTP {r.status_code}: {msg[:200]}"
    return r.json(), None


def main() -> None:
    print(f"Tenant domain: {DOMAIN}")
    token = get_token()
    print("Management API token: obtained\n")
    client = httpx.Client(headers={"Authorization": f"Bearer {token}"})

    # 1. Tenant settings relevant to CIMD / MCP
    data, err = get(client, "tenants/settings")
    print("1) Tenant settings")
    if err:
        print(f"   cannot read: {err}")
    else:
        interesting = {k: v for k, v in data.items()
                       if any(s in k.lower() for s in ("client_id_metadata", "resource_parameter", "issuer", "dynamic"))}
        flags = data.get("flags", {})
        interesting.update({f"flags.{k}": v for k, v in flags.items()
                            if any(s in k.lower() for s in ("dynamic", "cimd", "metadata", "resource"))})
        print("   " + (str(interesting) if interesting else "(no CIMD / resource-parameter keys present yet)"))

    # 2. APIs (resource servers)
    data, err = get(client, "resource-servers")
    print("\n2) APIs (resource servers)")
    if err:
        print(f"   cannot read: {err}")
    else:
        for rs in data:
            print(f"   - {rs.get('identifier')}  (name: {rs.get('name')})")
        found = any(rs.get("identifier") == SERVER_3_API for rs in data)
        print(f"   Server #3 API {SERVER_3_API}: {'EXISTS' if found else 'missing, would be created'}")

    # 3. Connections and whether they are domain-level
    data, err = get(client, "connections")
    print("\n3) Connections")
    if err:
        print(f"   cannot read: {err}")
    else:
        for c in data:
            print(f"   - {c['name']} ({c['strategy']}): domain-level = {c.get('is_domain_connection')}")

    # 4. Active Rules (Auth0's CIMD article says there must be none)
    data, err = get(client, "rules", fields="name,enabled")
    print("\n4) Rules")
    if err:
        print(f"   cannot read: {err}")
    else:
        enabled = [r["name"] for r in data if r.get("enabled")]
        print(f"   {len(data)} rule(s), {len(enabled)} enabled" + (f": {enabled}" if enabled else ""))

    # 5. Existing clients: anything already CIMD-backed, plus the apps tied to Server #2/#3
    data, err = get(client, "clients", fields="name,app_type,is_first_party,external_client_id", per_page=100)
    print("\n5) Applications")
    if err:
        print(f"   cannot read: {err}")
    else:
        for c in data:
            tag = " [CIMD]" if c.get("external_client_id") else ""
            print(f"   - {c['name']} ({c.get('app_type') or 'n/a'}, first_party={c.get('is_first_party')}){tag}")


if __name__ == "__main__":
    main()
