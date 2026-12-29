const express = require('express');
const http = require('http');
const path = require('path');
const bcrypt = require('bcryptjs');
const helmet = require('helmet');
const rateLimit = require('express-rate-limit');
const session = require('express-session');
const PgSession = require('connect-pg-simple')(session);
const { Pool } = require('pg');
const { Server } = require('socket.io');

const app = express();
const server = http.createServer(app);
const io = new Server(server, { maxHttpBufferSize: 1e5 });
const pool = new Pool({ connectionString: process.env.DATABASE_URL, ssl: process.env.DATABASE_URL ? { rejectUnauthorized: false } : false });
const PORT = process.env.PORT || 3000;
const isProd = process.env.NODE_ENV === 'production';

app.set('trust proxy', 1);
app.use(helmet({ contentSecurityPolicy: false }));
app.use(express.json({ limit: '12kb' }));
app.use(express.static(path.join(__dirname, 'public')));
const sessionMiddleware = session({
  store: new PgSession({ pool, tableName: 'user_sessions', createTableIfMissing: true }),
  secret: process.env.SESSION_SECRET || 'development-only-change-this-secret',
  resave: false,
  saveUninitialized: false,
  name: 'chatroom.sid',
  cookie: { httpOnly: true, sameSite: 'lax', secure: isProd, maxAge: 1000 * 60 * 60 * 24 * 14 }
});
app.use(sessionMiddleware);
const authLimiter = rateLimit({ windowMs: 15 * 60 * 1000, limit: 12, standardHeaders: true, legacyHeaders: false });

async function initDb() {
  await pool.query(`CREATE TABLE IF NOT EXISTS users (
    id BIGSERIAL PRIMARY KEY,
    username VARCHAR(24) UNIQUE NOT NULL,
    password_hash TEXT NOT NULL,
    device_id VARCHAR(100) UNIQUE NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
  )`);
  await pool.query(`CREATE TABLE IF NOT EXISTS messages (
    id BIGSERIAL PRIMARY KEY,
    user_id BIGINT REFERENCES users(id) ON DELETE SET NULL,
    username VARCHAR(24) NOT NULL,
    body VARCHAR(700) NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
  )`);
  await pool.query('CREATE INDEX IF NOT EXISTS messages_created_at_idx ON messages(created_at DESC)');
}

function cleanUsername(v) { return String(v || '').trim().replace(/\\s+/g, ''); }
function validUsername(v) { return /^[\\p{L}\\p{N}_-]{3,24}$/u.test(v); }
function validDevice(v) { return typeof v === 'string' && /^[a-zA-Z0-9_-]{16,100}$/.test(v); }
function requireAuth(req, res, next) { if (!req.session.user) return res.status(401).json({ error: 'ابتدا وارد حساب شو.' }); next(); }

app.get('/api/health', (req, res) => res.json({ ok: true }));
app.get('/api/me', (req, res) => res.json({ user: req.session.user || null }));
app.post('/api/register', authLimiter, async (req, res) => {
  try {
    const username = cleanUsername(req.body.username);
    const password = String(req.body.password || '');
    const deviceId = String(req.body.deviceId || '');
    if (!validUsername(username)) return res.status(400).json({ error: 'نام کاربری باید ۳ تا ۲۴ حرف یا عدد باشد.' });
    if (password.length < 8 || password.length > 72) return res.status(400).json({ error: 'رمز باید حداقل ۸ نویسه باشد.' });
    if (!validDevice(deviceId)) return res.status(400).json({ error: 'شناسه دستگاه معتبر نیست؛ صفحه را تازه‌سازی کن.' });
    const hash = await bcrypt.hash(password, 12);
    const result = await pool.query('INSERT INTO users(username,password_hash,device_id) VALUES($1,$2,$3) RETURNING id,username', [username, hash, deviceId]);
    req.session.user = { id: result.rows[0].id, username: result.rows[0].username };
    res.json({ user: req.session.user });
  } catch (e) {
    if (e.code === '23505') return res.status(409).json({ error: 'این نام کاربری قبلاً گرفته شده یا این مرورگر قبلاً حساب ساخته است.' });
    console.error(e); res.status(500).json({ error: 'خطا در ساخت حساب. دوباره تلاش کن.' });
  }
});
app.post('/api/login', authLimiter, async (req, res) => {
  try {
    const username = cleanUsername(req.body.username);
    const password = String(req.body.password || '');
    const deviceId = String(req.body.deviceId || '');
    const result = await pool.query('SELECT id,username,password_hash,device_id FROM users WHERE username=$1', [username]);
    const user = result.rows[0];
    if (!user || !(await bcrypt.compare(password, user.password_hash))) return res.status(401).json({ error: 'نام کاربری یا رمز اشتباه است.' });
    if (user.device_id !== deviceId) return res.status(403).json({ error: 'این حساب به مرورگر اولیه متصل است.' });
    req.session.regenerate(err => {
      if (err) return res.status(500).json({ error: 'ورود انجام نشد.' });
      req.session.user = { id: user.id, username: user.username };
      req.session.save(() => res.json({ user: req.session.user }));
    });
  } catch (e) { console.error(e); res.status(500).json({ error: 'خطای سرور.' }); }
});
app.post('/api/logout', (req, res) => req.session.destroy(() => res.json({ ok: true })));
app.get('/api/messages', requireAuth, async (req, res) => {
  try {
    const result = await pool.query('SELECT id,username,body,created_at FROM messages ORDER BY id DESC LIMIT 60');
    res.json({ messages: result.rows.reverse() });
  } catch (e) { console.error(e); res.status(500).json({ error: 'پیام‌ها بارگذاری نشدند.' }); }
});

const online = new Map();
io.use((socket, next) => sessionMiddleware(socket.request, {}, next));
io.use((socket, next) => socket.request.session && socket.request.session.user ? next() : next(new Error('ابتدا وارد حساب شو.')));
io.on('connection', socket => {
  const user = socket.request.session.user;
  online.set(String(user.id), { username: user.username, socketId: socket.id });
  io.emit('online', Array.from(online.values()).map(x => x.username));
  socket.on('chat:send', async raw => {
    const body = String(raw || '').trim().slice(0, 700);
    if (!body) return;
    try {
      const result = await pool.query('INSERT INTO messages(user_id,username,body) VALUES($1,$2,$3) RETURNING id,username,body,created_at', [user.id, user.username, body]);
      io.emit('chat:message', result.rows[0]);
    } catch (e) { socket.emit('chat:error', 'ارسال پیام انجام نشد.'); }
  });
  socket.on('disconnect', () => {
    const current = online.get(String(user.id));
    if (current && current.socketId === socket.id) online.delete(String(user.id));
    io.emit('online', Array.from(online.values()).map(x => x.username));
  });
});

initDb().then(() => server.listen(PORT, () => console.log(`ChatRoom listening on ${PORT}`))).catch(err => { console.error('Database initialization failed:', err); process.exit(1); });