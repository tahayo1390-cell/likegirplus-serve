# ChatRoom — Cloudflare edition

Cloudflare Workers implementation of the Persian public chat room.

Features: username/password login, PBKDF2 password hashing, browser-ID account limit (best effort), WebSocket public chat, online list, and SQLite-backed message history.

Deploy this folder as a Worker connected to the GitHub repository, with project root `cloudflare` and the included `wrangler.jsonc`. Cloudflare's Free plan includes Workers and SQLite-backed Durable Objects within published usage limits. Review https://developers.cloudflare.com/workers/platform/pricing/ and https://developers.cloudflare.com/durable-objects/ before deployment.

**Age eligibility:** Cloudflare states its services are not intended for people under 16. Do not create or use a Cloudflare account if you are under its minimum age; check the current policy before proceeding.

The existing Node/Render version remains unchanged in the repository.