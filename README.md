# ChatRoom — public real-time chat

## Local run
1. Install Node.js 20+ and PostgreSQL.
2. Create a PostgreSQL database.
3. Set DATABASE_URL and a long random SESSION_SECRET.
4. Run npm install then npm start.
5. Open http://localhost:3000.

## Deploy on Render
1. In Render choose New → Blueprint and connect this repository.
2. Render reads render.yaml and plans a web service plus PostgreSQL database.
3. Review the resources and apply the plan.
4. Wait for the service to become Live and open its onrender.com URL.

## Important limits
- Starter public chat; not a fully moderated production community.
- Browser-generated device ID is only a best-effort limit; clearing browser data or changing browser/device bypasses it.
- Passwords are hashed with bcrypt; sessions and messages are stored in PostgreSQL.
- Add owner/admin controls, reporting, blocking, moderation, backups, and abuse protection before inviting a large public audience.
