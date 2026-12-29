# ChatRoom — Cloudflare edition

Persian public chat room with username/password accounts, live WebSocket messages, online members, message history, and basic owner moderation.

## Features
- Username/password registration and login (no phone number)
- PBKDF2 password hashing
- Best-effort one-account-per-browser ID (not proof of a physical device)
- Public real-time WebSocket chat and online member list
- SQLite-backed message history
- Message reporting
- Owner-only report inbox, message deletion, and user blocking
- Owner account is claimed once during registration using a private setup key

## Required environment secrets / variables
Set these in the hosting dashboard before deploying:
- `OWNER_USERNAME`: exact username reserved for the owner account.
- `OWNER_SETUP_KEY`: a long, random, private one-time setup key. Do not share it. The first successful registration with this username and key claims the owner role permanently in the database. Later users cannot claim it.

The owner enters the setup key only in the optional field shown during account creation. After the owner account is claimed, remove the `OWNER_SETUP_KEY` secret from the deployment settings. Keep `OWNER_USERNAME` if you want it documented, though authorization is based on the stored owner account ID.

## Deploy
Connect this repository to a Cloudflare Worker and set the project root to `cloudflare`. Deploy using the included `wrangler.jsonc`. Review the provider's current terms, minimum-age rules, and free-plan usage limits first:
- https://developers.cloudflare.com/workers/platform/pricing/
- https://developers.cloudflare.com/durable-objects/

A person who is not eligible to hold the hosting account must not create one or bypass the provider's age rules. If the owner is under the minimum age, an eligible adult must genuinely manage the hosting account and comply with the provider's terms.

## Test checklist
1. Visit `/api/health` and confirm it returns `{"ok":true}`.
2. Register the reserved owner username with the private setup key.
3. Register two test users in separate browser profiles.
4. Send messages from both profiles and confirm they appear live in both.
5. Report a message and verify it appears in the owner's panel.
6. Delete a test message and block a test account.
7. Verify blocked users cannot log in or reconnect.

The original Node/Render files remain unchanged on the main branch.
