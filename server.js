const express = require("express");
const http = require("http");
const path = require("path");
const helmet = require("helmet");
const rateLimit = require("express-rate-limit");
const session = require("express-session");
const PgSession = require("connect-pg-simple")(session);
const { Pool } = require("pg");
const bcrypt = require("bcryptjs");
const { Server } = require("socket.io");

const app = express();
const server = http.createServer(app);
const io = new Server(server);
const pool = new Pool({ connectionString: process.env.DATABASE_URL, ssl: process.env.DATABASE_URL ? { rejectUnauthorized: false } : false });
const PORT = process.env.PORT || 3000;
const SESSION_SECRET = process.env.SESSION_SECRET;
if (!SESSION_SECRET) throw new Error("SESSION_SECRET environment variable is required");

app.set("trust proxy", 1);
app.use(helmet({ contentSecurityPolicy: false }));
app.use(express.json({ limit: "12kb" }));
app.use(rateLimit({ windowMs: 60_000, limit: 90, standardHeaders: true, legacyHeaders: false }));

const sessionMiddleware = session({
  store: new PgSession({ pool, createTableIfMissing: true }),
  secret: SESSION_SECRET, resave: false, saveUninitialized: false,
  cookie: { httpOnly: true, sameSite: "lax", secure: process.env.NODE_ENV === "production", maxAge: 1000 * 60 * 60 * 24 * 30 }
});
app.use(sessionMiddleware);
app.use(express.static(path.join(__dirname, "public")));
io.engine.use(sessionMiddleware);

async function initDb() {
  await pool.query(`
    CREATE TABLE IF NOT EXISTS users (
      id BIGSERIAL PRIMARY KEY,
      username VARCHAR(20) UNIQUE NOT NULL,
      password_hash TEXT NOT NULL,
      device_id VARCHAR(100) UNIQUE NOT NULL,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
    CREATE TABLE IF NOT EXISTS messages (
      id BIGSERIAL PRIMARY KEY,
      user_id BIGINT REFERENCES users(id) ON DELETE SET NULL,
      username VARCHAR(20) NOT NULL,
      body VARCHAR(500) NOT NULL,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
    CREATE INDEX IF NOT EXISTS messages_created_at_idx ON messages(created_at DESC);
  `);
}
function cleanUsername(v) {
  return typeof v === "string" && /^[\\p{L}\\p{N}_-]{3,20}$/u.test(v.trim()) ? v.trim() : null;
}
function cleanDevice(v) {
  return typeof v === "string" && /^[a-zA-Z0-9_-]{20,100}$/.test(v) ? v : null;
}
function requireAuth(req, res, next) {
  if (!req.session.user) return res.status(401).json({ error: "ابتدا وارد حساب شو." });
  next();
}
app.post("/api/register", async (req, res) => {
  const username = cleanUsername(req.body.username);
  const password = req.body.password;
  const deviceId = cleanDevice(req.body.deviceId);
  if (!username || typeof password !== "string" || password.length < 8 || password.length > 72 || !deviceId)
    return res.status(400).json({ error: "نام کاربری معتبر، رمز حداقل ۸ نویسه و شناسه دستگاه لازم است." });
  try {
    const hash = await bcrypt.hash(password, 12);
    const result = await pool.query("INSERT INTO users(username,password_hash,device_id) VALUES($1,$2,$3) RETURNING id,username", [username, hash, deviceId]);
    req.session.user = { id: result.rows[0].id, username: result.rows[0].username };
    res.json({ user: req.session.user });
  } catch (e) {
    if (e.code === "23505") return res.status(409).json({ error: "این نام کاربری یا این دستگاه قبلاً حساب ساخته است." });
    console.error(e); res.status(500).json({ error: "خطای سرور." });
  }
});
app.post("/api/login", async (req, res) => {
  const username = cleanUsername(req.body.username);
  const password = req.body.password;
  if (!username || typeof password !== "string") return res.status(400).json({ error: "اطلاعات ورود نامعتبر است." });
  try {
    const q = await pool.query("SELECT id,username,password_hash FROM users WHERE username=$1", [username]);
    if (!q.rowCount || !(await bcrypt.compare(password, q.rows[0].password_hash)))
      return res.status(401).json({ error: "نام کاربری یا رمز اشتباه است." });
    req.session.user = { id: q.rows[0].id, username: q.rows[0].username };
    res.json({ user: req.session.user });
  } catch (e) { console.error(e); res.status(500).json({ error: "خطای سرور." }); }
});
app.get("/api/me", (req, res) => res.json({ user: req.session.user || null }));
app.post("/api/logout", (req, res) => req.session.destroy(() => res.json({ ok: true })));
app.get("/api/messages", requireAuth, async (req, res) => {
  const q = await pool.query("SELECT id,username,body,created_at FROM messages ORDER BY id DESC LIMIT 60");
  res.json({ messages: q.rows.reverse() });
});

const online = new Map();
io.use((socket, next) => {
  const user = socket.request.session && socket.request.session.user;
  if (!user) return next(new Error("ابتدا وارد حساب شو"));
  socket.user = user;
  next();
});
io.on("connection", socket => {
  const u = socket.user;
  online.set(socket.id, u.username);
  io.emit("presence", [...new Set(online.values())]);
  socket.on("chat:send", async raw => {
    if (typeof raw !== "string") return;
    const body = raw.trim().slice(0, 500);
    if (!body) return;
    try {
      const q = await pool.query("INSERT INTO messages(user_id,username,body) VALUES($1,$2,$3) RETURNING id,username,body,created_at", [u.id, u.username, body]);
      io.emit("chat:message", q.rows[0]);
    } catch (e) { console.error(e); }
  });
  socket.on("disconnect", () => {
    online.delete(socket.id); io.emit("presence", [...new Set(online.values())]);
  });
});
initDb().then(() => server.listen(PORT, "0.0.0.0", () => console.log(`ChatRoom listening on ${PORT}`)))
  .catch(err => { console.error(err); process.exit(1); });
