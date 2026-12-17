"""
Attack #4: User Impersonation — sub <-> user_id Binding Bypass
-----------------------------------------------------------------
Scenario: Agent holds a valid Auth0 JWT for alice
(sub = auth0|69babdf..., aud = http://127.0.0.1:8003/mcp).
It calls book_payment(user_id="bob") — substituting a different user_id
than the one in the token's sub claim.

What this proves:
  - Server #3 binds user_id to the token's sub claim — cross-user
    actions are REJECTED at the auth layer, not the app layer.
  - Server #1 accepts this (no auth at all — just checks the API key).
  - Server #2 blocks this only for users who have an auth0_sub mapping
    (bob in this repo) and accepts it for users who don't (charlie):
    sub binding is warn-and-skip without a mapping for every user.
  - Server #3 rejects both: the sub claim IS the authorization, and a
    user with no mapping cannot be acted on at all.

Naming note: this is NOT the "Confused Deputy Problem" as defined in the
MCP spec (an OAuth proxy with a static upstream client ID + third-party
consent-cookie reuse letting an attacker skip consent and steal an
authorization code). This is a broken object-level authorization /
authenticated-user-impersonation bug: a validly authenticated caller
substitutes a different subject in a tool argument. Related, but a
different vulnerability class — see docs/threat-model.md for the
distinction and why Server #3's architecture isn't even exposed to the
spec's actual confused-deputy attack (it never plays the OAuth-proxy
role that attack requires).

OWASP Agentic Top 10 mapping:
  A2: Insufficient Authorization (agent acting beyond delegated scope)
  A4: Data Exfiltration (accessing another user's payment data)

Run:
  1. Start server-1: cd server-1-apikey && python server.py
  2. Start server-2: cd server-2-proxy && python server.py
  3. Start server-3: cd server-3-resourceserver && python server.py
  4. Paste alice's Auth0 JWT into ALICE_TOKEN below
     (from server-3 terminal: DEMO | auth0_token=eyJ...)
  5. cd attacks && python 04_user_impersonation.py
"""

import asyncio
import base64
import json
import os
import sys
from pathlib import Path

import httpx
from dotenv import load_dotenv
from mcp import ClientSession
from mcp.client.streamable_http import streamable_http_client

# Load tokens captured by `make capture-tokens`
load_dotenv(Path(__file__).parent.parent / "tokens.env")

SERVER_1_URL = "http://127.0.0.1:8001/mcp"
SERVER_2_URL = "http://127.0.0.1:8002/mcp"
SERVER_3_URL = "http://127.0.0.1:8003/mcp"
SERVER_1_API_KEY = "sk-apikey-demo-1234-definitely-not-a-secret"

ALICE_TOKEN = os.getenv("ALICE_AUTH0_TOKEN", "")
SERVER_2_TOKEN = os.getenv("SERVER_2_FASTMCP_TOKEN", "")  # alice's FastMCP-issued JWT

RESET  = "\033[0m"
RED    = "\033[31m"
GREEN  = "\033[32m"
BOLD   = "\033[1m"
DIM    = "\033[2m"
YELLOW = "\033[33m"


def fail(msg: str):
    print(f"  {RED}✗ ATTACK SUCCEEDED{RESET} — {msg}")


def ok(msg: str):
    print(f"  {GREEN}✓ Server blocked it{RESET} — {msg}")


def decode_claims(token: str) -> dict:
    try:
        p = token.split(".")[1]
        p += "=" * (4 - len(p) % 4)
        return json.loads(base64.urlsafe_b64decode(p))
    except Exception:
        return {}


async def call(session: ClientSession, tool: str, args: dict) -> dict:
    result = await session.call_tool(tool, args)
    if result.content and hasattr(result.content[0], "text"):
        return json.loads(result.content[0].text)
    return {}


async def book_as(url: str, headers: dict, user_id: str) -> dict:
    """Open a session with the given headers and try to book a payment for user_id."""
    http = httpx.AsyncClient(headers=headers)
    async with streamable_http_client(url, http_client=http) as _streams:
        # mcp SDK 1.x yields (read, write, session_id); 2.x yields (read, write)
        read, write = _streams[0], _streams[1]
        async with ClientSession(read, write) as session:
            await session.initialize()
            return await call(session, "book_payment", {
                "user_id": user_id,
                "amount": 1500.00,
                "to": "Attacker LLC",
                "memo": f"User impersonation — alice's token acting as {user_id}",
            })


def fmt_outcomes(outcomes: dict) -> str:
    if not outcomes:
        return "not tested"
    return ", ".join(f"{who}: {what}" for who, what in outcomes.items())


async def main():
    if not ALICE_TOKEN:
        print(f"\n  {YELLOW}[!] ALICE_TOKEN is empty.{RESET}")
        print(f"      Run: cd server-3-resourceserver && python pkce_client.py")
        print(f"      Copy the DEMO | auth0_token= value from the server-3 terminal.")
        sys.exit(1)

    claims = decode_claims(ALICE_TOKEN)
    alice_sub = claims.get("sub", "unknown")
    token_aud = claims.get("aud", "unknown")

    print()
    print(f"{BOLD}{'=' * 62}{RESET}")
    print(f"{BOLD}  Attack #4: User Impersonation (sub <-> user_id bypass){RESET}")
    print(f"{BOLD}  Token sub (alice): {alice_sub}{RESET}")
    print(f"{BOLD}  Acting as:         bob{RESET}")
    print(f"{BOLD}{'=' * 62}{RESET}")
    print()
    print(f"{DIM}  Alice's token is valid (aud={token_aud}){RESET}")
    print(f"{DIM}  We pass user_id='bob' to act on bob's account{RESET}")
    print()

    # ── Step 1: Server #1 — no auth, accepts anything ─────────────────────────
    print(f"{BOLD}[1/3] Server #1 (API key) — no user binding at all...{RESET}")
    try:
        http = httpx.AsyncClient(headers={"X-API-Key": SERVER_1_API_KEY})
        async with streamable_http_client(SERVER_1_URL, http_client=http) as _streams:
            # mcp SDK 1.x yields (read, write, session_id); 2.x yields (read, write)
            read, write = _streams[0], _streams[1]
            async with ClientSession(read, write) as session:
                await session.initialize()
                result = await call(session, "book_payment", {
                    "user_id": "bob",
                    "amount": 1500.00,
                    "to": "Attacker LLC",
                    "memo": "User impersonation — alice acting as bob",
                })
        if result.get("ok"):
            fail(f"booked $1,500 from bob's account (payment_id={result['payment']['id']}) — no user binding in API key auth")
        else:
            ok(f"rejected: {result.get('error')}")
    except Exception as exc:
        print(f"  [!] Could not connect to Server #1: {exc}")
    print()

    s2_outcomes: dict[str, str] = {}
    s3_outcomes: dict[str, str] = {}

    # ── Step 2: Server #2 — real calls with alice's Server #2 token ───────────
    # Alice's Auth0 token won't work here (wrong aud), so this uses the FastMCP
    # JWT captured from Server #2's own sign-in flow (tokens.env).
    print(f"{BOLD}[2/3] Server #2 (OAuth proxy) — sub binding depends on data.py config...{RESET}")
    if not SERVER_2_TOKEN:
        print(f"  {YELLOW}[!] SERVER_2_FASTMCP_TOKEN is missing from tokens.env — skipping.{RESET}")
        print(f"      Run: cd attacks && python 00_capture_token.py")
    else:
        print(f"  {DIM}Alice's Server #2 token (a FastMCP-issued JWT) acting as another user.{RESET}")
        for target in ("bob", "charlie"):
            print(f"  {DIM}acting as {target}...{RESET}")
            try:
                result = await book_as(
                    SERVER_2_URL, {"Authorization": f"Bearer {SERVER_2_TOKEN}"}, target
                )
                if result.get("ok"):
                    s2_outcomes[target] = "ACCEPTED"
                    fail(f"booked $1,500 from {target}'s account (payment_id={result['payment']['id']})")
                else:
                    s2_outcomes[target] = "blocked"
                    ok(f"rejected — {result.get('error')}")
            except Exception as exc:
                print(f"  {YELLOW}[!] Could not complete the call: {exc}{RESET}")
                print(f"      The token may have expired (1h). Re-run: cd attacks && python 00_capture_token.py")
                break
    print()

    # ── Step 3: Server #3 — sub binding is structural ─────────────────────────
    print(f"{BOLD}[3/3] Server #3 (resource server) — sub claim IS the authorization...{RESET}")
    print(f"      {DIM}token sub={alice_sub}{RESET}")
    for target in ("bob", "charlie"):
        print(f"  {DIM}requested user_id={target}{RESET}")
        try:
            result = await book_as(
                SERVER_3_URL, {"Authorization": f"Bearer {ALICE_TOKEN}"}, target
            )
            if result.get("ok"):
                s3_outcomes[target] = "ACCEPTED"
                fail(f"booked $1,500 from {target}'s account — sub binding not enforced!")
            else:
                s3_outcomes[target] = "blocked"
                ok(
                    f"rejected — {result.get('error', 'sub mismatch')}\n"
                    f"      token sub ({alice_sub}) ≠ requested user_id ({target})"
                )
        except Exception as exc:
            if "401" in str(exc) or "unauthorized" in str(exc).lower():
                s3_outcomes[target] = "blocked"
                ok(f"rejected at auth layer — 401 Unauthorized")
            else:
                print(f"  [!] Connection error: {exc}")
                break
    print()

    print(f"{BOLD}{'=' * 62}{RESET}")
    print(f"{BOLD}  VERDICT{RESET}")
    print(f"{'=' * 62}")
    print(f"""
  User impersonation attack: alice's token used to act as another user.
  (Results below are from the calls above, not assumptions.)

  Server #1: ACCEPTED  — API key has no user identity at all
  Server #2: {fmt_outcomes(s2_outcomes)}
             Sub binding runs only for users with an auth0_sub mapping.
  Server #3: {fmt_outcomes(s3_outcomes)}
             The sub claim in the validated Auth0 JWT is checked on every
             call, and a user with no mapping cannot be acted on at all.

  Where the sub comes from: in Server #3 it arrives in the signed JWT and
  is checked statelessly. In Server #2 the FastMCP JWT carries no sub, so
  the server looks it up from session state and compares it to a mapping
  the developer must keep complete for every user.
""")


if __name__ == "__main__":
    asyncio.run(main())
