const COOKIE = "cr_session";
const MAX_AGE = 1209600;

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (url.pathname.startsWith("/api/") || url.pathname === "/ws") {
      const id = env.CHATROOM.idFromName("public-room");
      return env.CHATROOM.get(id).fetch(request);
    }
    return env.ASSETS.fetch(request);
  }
};

export class ChatRoom {
  constructor(ctx, env) {
    this.ctx = ctx;
    this.env = env;
    const sql = ctx.storage.sql;
    sql.exec("CREATE TABLE IF NOT EXISTS users (id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT NOT NULL, username_key TEXT NOT NULL UNIQUE, password_hash TEXT NOT NULL, salt TEXT NOT NULL, device_id TEXT NOT NULL UNIQUE, created_at INTEGER NOT NULL)");
    sql.exec("CREATE TABLE IF NOT EXISTS sessions (token TEXT PRIMARY KEY, user_id INTEGER NOT NULL, expires_at INTEGER NOT NULL)");
    sql.exec("CREATE TABLE IF NOT EXISTS messages (id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER, username TEXT NOT NULL, body TEXT NOT NULL, created_at INTEGER NOT NULL)");
    sql.exec("CREATE TABLE IF NOT EXISTS reports (id INTEGER PRIMARY KEY AUTOINCREMENT, message_id INTEGER NOT NULL, reporter_id INTEGER NOT NULL, reason TEXT NOT NULL, created_at INTEGER NOT NULL, status TEXT NOT NULL DEFAULT 'open', UNIQUE(message_id, reporter_id))");
    sql.exec("CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT NOT NULL)");
    try { sql.exec("ALTER TABLE users ADD COLUMN blocked INTEGER NOT NULL DEFAULT 0"); } catch {}
  }
  json(data, status=200, headers={}) {
    return new Response(JSON.stringify(data), {status, headers: {"Content-Type":"application/json; charset=utf-8", ...headers}});
  }
  cookie(token, age=MAX_AGE) {
    return COOKIE + "=" + token + "; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=" + age;
  }
  tokenFrom(req) {
    const part = (req.headers.get("Cookie") || "").split(";").map(x=>x.trim()).find(x=>x.startsWith(COOKIE+"="));
    return part ? part.slice(COOKIE.length+1) : "";
  }
  session(req) {
    const token=this.tokenFrom(req);
    if(!token) return null;
    const user=this.ctx.storage.sql.exec("SELECT u.id,u.username,u.blocked FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.token=? AND s.expires_at>?",token,Date.now()).toArray()[0] || null;
    return user && !user.blocked ? user : null;
  }
  async hash(password, saltText) {
    const salt=saltText ? Uint8Array.from(atob(saltText),c=>c.charCodeAt(0)) : crypto.getRandomValues(new Uint8Array(16));
    const key=await crypto.subtle.importKey("raw",new TextEncoder().encode(password),"PBKDF2",false,["deriveBits"]);
    const bits=await crypto.subtle.deriveBits({name:"PBKDF2",salt,iterations:120000,hash:"SHA-256"},key,256);
    return {hash:btoa(String.fromCharCode(...new Uint8Array(bits))),salt:btoa(String.fromCharCode(...salt))};
  }
  async fetch(req) {
    const url=new URL(req.url);
    if(url.pathname==="/api/health") return this.json({ok:true});
    if(url.pathname==="/ws") return this.websocket(req);
    if(url.pathname==="/api/me") { const user=this.session(req); return this.json({user:user?{id:user.id,username:user.username}:null,isAdmin:!!(user && this.isAdmin(user))}); }
    if(url.pathname==="/api/report" && req.method==="POST") return this.reportMessage(req);
    if(url.pathname==="/api/admin/reports" && req.method==="GET") return this.adminReports(req);
    if(url.pathname==="/api/admin/message/delete" && req.method==="POST") return this.adminDeleteMessage(req);
    if(url.pathname==="/api/admin/user/block" && req.method==="POST") return this.adminBlockUser(req);
    if(url.pathname==="/api/register" && req.method==="POST") return this.register(req);
    if(url.pathname==="/api/login" && req.method==="POST") return this.login(req);
    if(url.pathname==="/api/logout" && req.method==="POST") {
      const token=this.tokenFrom(req);
      if(token) this.ctx.storage.sql.exec("DELETE FROM sessions WHERE token=?",token);
      return this.json({ok:true},200,{"Set-Cookie":this.cookie("",0)});
    }
    if(url.pathname==="/api/messages") {
      if(!this.session(req)) return this.json({error:"ابتدا وارد حساب شو."},401);
      const messages=this.ctx.storage.sql.exec("SELECT id,user_id,username,body,created_at FROM messages ORDER BY id DESC LIMIT 60").toArray().reverse();
      return this.json({messages});
    }
    return this.json({error:"یافت نشد."},404);
  }
  isAdmin(user) {
    const owner=this.ctx.storage.sql.exec("SELECT value FROM settings WHERE key='owner_id'").toArray()[0];
    return !!(owner && user && String(owner.value)===String(user.id));
  }
  adminUser(req) {
    const user=this.session(req);
    return user && this.isAdmin(user) ? user : null;
  }
  async reportMessage(req) {
    const user=this.session(req);
    if(!user) return this.json({error:"ابتدا وارد حساب شو."},401);
    try {
      const d=await req.json(), messageId=Number(d.messageId), reason=String(d.reason||"").trim().slice(0,200);
      if(!Number.isSafeInteger(messageId) || messageId<1 || !reason) return this.json({error:"پیام یا دلیل گزارش معتبر نیست."},400);
      if(!this.ctx.storage.sql.exec("SELECT id FROM messages WHERE id=?",messageId).toArray()[0]) return this.json({error:"پیام پیدا نشد."},404);
      this.ctx.storage.sql.exec("INSERT INTO reports(message_id,reporter_id,reason,created_at) VALUES(?,?,?,?)",messageId,user.id,reason,Date.now());
      return this.json({ok:true});
    } catch(e) {
      if(String(e).includes("UNIQUE")) return this.json({error:"این پیام را قبلاً گزارش کرده‌ای."},409);
      return this.json({error:"ثبت گزارش انجام نشد."},500);
    }
  }
  adminReports(req) {
    if(!this.adminUser(req)) return this.json({error:"دسترسی مالک لازم است."},403);
    const reports=this.ctx.storage.sql.exec("SELECT r.id,r.message_id,r.reason,r.created_at,r.status,m.username,m.body FROM reports r LEFT JOIN messages m ON m.id=r.message_id WHERE r.status='open' ORDER BY r.id DESC LIMIT 100").toArray();
    return this.json({reports});
  }
  async adminDeleteMessage(req) {
    if(!this.adminUser(req)) return this.json({error:"دسترسی مالک لازم است."},403);
    try {
      const d=await req.json(), id=Number(d.messageId);
      if(!Number.isSafeInteger(id) || id<1) return this.json({error:"شناسه پیام نامعتبر است."},400);
      this.ctx.storage.sql.exec("DELETE FROM messages WHERE id=?",id);
      this.ctx.storage.sql.exec("UPDATE reports SET status='resolved' WHERE message_id=?",id);
      this.broadcast({type:"delete",messageId:id});
      return this.json({ok:true});
    } catch { return this.json({error:"حذف پیام انجام نشد."},500); }
  }
  async adminBlockUser(req) {
    if(!this.adminUser(req)) return this.json({error:"دسترسی مالک لازم است."},403);
    try {
      const d=await req.json(), userId=Number(d.userId);
      if(!Number.isSafeInteger(userId) || userId<1) return this.json({error:"شناسه کاربر نامعتبر است."},400);
      const target=this.ctx.storage.sql.exec("SELECT id,username FROM users WHERE id=?",userId).toArray()[0];
      if(!target) return this.json({error:"کاربر پیدا نشد."},404);
      if(this.isAdmin(target)) return this.json({error:"حساب مالک قابل مسدودکردن نیست."},403);
      this.ctx.storage.sql.exec("UPDATE users SET blocked=1 WHERE id=?",userId);
      this.ctx.storage.sql.exec("DELETE FROM sessions WHERE user_id=?",userId);
      for(const ws of this.ctx.getWebSockets()) {
        try { const a=ws.deserializeAttachment(); if(a && a.id===userId) ws.close(1008,"Blocked"); } catch {}
      }
      this.broadcast({type:"online",users:this.onlineUsers()});
      return this.json({ok:true});
    } catch { return this.json({error:"مسدودکردن انجام نشد."},500); }
  }
  async register(req) {
    try {
      const d=await req.json(), username=String(d.username||"").trim().replace(/\s+/g,""), password=String(d.password||""), device=String(d.deviceId||"");
      if(!/^[\p{L}\p{N}_-]{3,24}$/u.test(username)) return this.json({error:"نام کاربری باید ۳ تا ۲۴ حرف یا عدد باشد."},400);
      if(password.length<8 || password.length>72) return this.json({error:"رمز باید حداقل ۸ نویسه باشد."},400);
      if(!/^[a-zA-Z0-9_-]{16,100}$/.test(device)) return this.json({error:"شناسه مرورگر معتبر نیست؛ صفحه را تازه‌سازی کن."},400);
      const ownerExists=this.ctx.storage.sql.exec("SELECT value FROM settings WHERE key='owner_id'").toArray()[0];
      const isReservedOwner=this.env && this.env.OWNER_USERNAME && username.toLowerCase()===String(this.env.OWNER_USERNAME).trim().toLowerCase();
      if(isReservedOwner && !ownerExists && (!this.env.OWNER_SETUP_KEY || String(d.ownerKey||"")!==String(this.env.OWNER_SETUP_KEY))) {
        return this.json({error:"برای ساخت حساب مالک، کد راه‌اندازی معتبر لازم است."},403);
      }
      const p=await this.hash(password);
      const user=this.ctx.storage.sql.exec("INSERT INTO users(username,username_key,password_hash,salt,device_id,created_at) VALUES(?,?,?,?,?,?) RETURNING id,username",username,username.toLowerCase(),p.hash,p.salt,device,Date.now()).toArray()[0];
      if(!ownerExists && isReservedOwner && this.env.OWNER_SETUP_KEY &&
        String(d.ownerKey||"")===String(this.env.OWNER_SETUP_KEY)) {
        this.ctx.storage.sql.exec("INSERT OR IGNORE INTO settings(key,value) VALUES('owner_id',?)",String(user.id));
      }
      return this.startSession(user);
    } catch(e) {
      if(String(e).includes("UNIQUE")) return this.json({error:"این نام کاربری قبلاً گرفته شده یا این مرورگر قبلاً حساب ساخته است."},409);
      return this.json({error:"ساخت حساب انجام نشد. دوباره تلاش کن."},500);
    }
  }
  async login(req) {
    try {
      const d=await req.json(), username=String(d.username||"").trim().toLowerCase(), password=String(d.password||""), device=String(d.deviceId||"");
      const u=this.ctx.storage.sql.exec("SELECT id,username,password_hash,salt,device_id,blocked FROM users WHERE username_key=?",username).toArray()[0];
      if(!u) return this.json({error:"نام کاربری یا رمز اشتباه است."},401);
      if(u.blocked) return this.json({error:"این حساب توسط مالک مسدود شده است."},403);
      if(u.device_id!==device) return this.json({error:"این حساب به مرورگر اولیه متصل است."},403);
      const p=await this.hash(password,u.salt);
      if(p.hash!==u.password_hash) return this.json({error:"نام کاربری یا رمز اشتباه است."},401);
      return this.startSession(u);
    } catch { return this.json({error:"ورود انجام نشد."},500); }
  }
  startSession(user) {
    const bytes=crypto.getRandomValues(new Uint8Array(32));
    const token=btoa(String.fromCharCode(...bytes)).replaceAll("+","-").replaceAll("/","_").replaceAll("=","");
    this.ctx.storage.sql.exec("INSERT INTO sessions(token,user_id,expires_at) VALUES(?,?,?)",token,user.id,Date.now()+MAX_AGE*1000);
    return this.json({user:{id:user.id,username:user.username}},200,{"Set-Cookie":this.cookie(token)});
  }
  websocket(req) {
    if(req.headers.get("Upgrade")!=="websocket") return new Response("WebSocket required",{status:426});
    const user=this.session(req);
    if(!user) return this.json({error:"ابتدا وارد حساب شو."},401);
    const pair=new WebSocketPair(), client=pair[0], server=pair[1];
    this.ctx.acceptWebSocket(server);
    server.serializeAttachment({id:user.id,username:user.username,lastSent:0});
    this.broadcast({type:"online",users:this.onlineUsers()});
    return new Response(null,{status:101,webSocket:client});
  }
  onlineUsers() {
    const names=new Map();
    for(const ws of this.ctx.getWebSockets()) { try { const a=ws.deserializeAttachment(); if(a) names.set(a.id,a.username); } catch {} }
    return Array.from(names.values());
  }
  broadcast(data) {
    const s=JSON.stringify(data);
    for(const ws of this.ctx.getWebSockets()) { try { ws.send(s); } catch {} }
  }
  webSocketMessage(ws, message) {
    try {
      const a=ws.deserializeAttachment(), now=Date.now();
      if(!a) return;
      if(now-a.lastSent<700) { ws.send(JSON.stringify({type:"error",message:"برای ارسال پیام کمی صبر کن."})); return; }
      const d=JSON.parse(String(message)), body=String(d.body||"").trim();
      if(!body || body.length>500) return;
      a.lastSent=now; ws.serializeAttachment(a);
      const m=this.ctx.storage.sql.exec("INSERT INTO messages(user_id,username,body,created_at) VALUES(?,?,?,?) RETURNING id,user_id,username,body,created_at",a.id,a.username,body,now).toArray()[0];
      this.broadcast({type:"message",message:m});
    } catch { try { ws.send(JSON.stringify({type:"error",message:"پیام ارسال نشد."})); } catch {} }
  }
  webSocketClose() { this.broadcast({type:"online",users:this.onlineUsers()}); }
  webSocketError() { this.broadcast({type:"online",users:this.onlineUsers()}); }
}