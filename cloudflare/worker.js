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
  constructor(ctx) {
    this.ctx = ctx;
    const sql = ctx.storage.sql;
    sql.exec("CREATE TABLE IF NOT EXISTS users (id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT NOT NULL, username_key TEXT NOT NULL UNIQUE, password_hash TEXT NOT NULL, salt TEXT NOT NULL, device_id TEXT NOT NULL UNIQUE, created_at INTEGER NOT NULL)");
    sql.exec("CREATE TABLE IF NOT EXISTS sessions (token TEXT PRIMARY KEY, user_id INTEGER NOT NULL, expires_at INTEGER NOT NULL)");
    sql.exec("CREATE TABLE IF NOT EXISTS messages (id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER, username TEXT NOT NULL, body TEXT NOT NULL, created_at INTEGER NOT NULL)");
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
    return this.ctx.storage.sql.exec("SELECT u.id,u.username FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.token=? AND s.expires_at>?",token,Date.now()).toArray()[0] || null;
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
    if(url.pathname==="/api/me") return this.json({user:this.session(req)});
    if(url.pathname==="/api/register" && req.method==="POST") return this.register(req);
    if(url.pathname==="/api/login" && req.method==="POST") return this.login(req);
    if(url.pathname==="/api/logout" && req.method==="POST") {
      const token=this.tokenFrom(req);
      if(token) this.ctx.storage.sql.exec("DELETE FROM sessions WHERE token=?",token);
      return this.json({ok:true},200,{"Set-Cookie":this.cookie("",0)});
    }
    if(url.pathname==="/api/messages") {
      if(!this.session(req)) return this.json({error:"ابتدا وارد حساب شو."},401);
      const messages=this.ctx.storage.sql.exec("SELECT id,username,body,created_at FROM messages ORDER BY id DESC LIMIT 60").toArray().reverse();
      return this.json({messages});
    }
    return this.json({error:"یافت نشد."},404);
  }
  async register(req) {
    try {
      const d=await req.json(), username=String(d.username||"").trim().replace(/\s+/g,""), password=String(d.password||""), device=String(d.deviceId||"");
      if(!/^[\p{L}\p{N}_-]{3,24}$/u.test(username)) return this.json({error:"نام کاربری باید ۳ تا ۲۴ حرف یا عدد باشد."},400);
      if(password.length<8 || password.length>72) return this.json({error:"رمز باید حداقل ۸ نویسه باشد."},400);
      if(!/^[a-zA-Z0-9_-]{16,100}$/.test(device)) return this.json({error:"شناسه مرورگر معتبر نیست؛ صفحه را تازه‌سازی کن."},400);
      const p=await this.hash(password);
      const user=this.ctx.storage.sql.exec("INSERT INTO users(username,username_key,password_hash,salt,device_id,created_at) VALUES(?,?,?,?,?,?) RETURNING id,username",username,username.toLowerCase(),p.hash,p.salt,device,Date.now()).toArray()[0];
      return this.startSession(user);
    } catch(e) {
      if(String(e).includes("UNIQUE")) return this.json({error:"این نام کاربری قبلاً گرفته شده یا این مرورگر قبلاً حساب ساخته است."},409);
      return this.json({error:"ساخت حساب انجام نشد. دوباره تلاش کن."},500);
    }
  }
  async login(req) {
    try {
      const d=await req.json(), username=String(d.username||"").trim().toLowerCase(), password=String(d.password||""), device=String(d.deviceId||"");
      const u=this.ctx.storage.sql.exec("SELECT id,username,password_hash,salt,device_id FROM users WHERE username_key=?",username).toArray()[0];
      if(!u) return this.json({error:"نام کاربری یا رمز اشتباه است."},401);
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
      const m=this.ctx.storage.sql.exec("INSERT INTO messages(user_id,username,body,created_at) VALUES(?,?,?,?) RETURNING id,username,body,created_at",a.id,a.username,body,now).toArray()[0];
      this.broadcast({type:"message",message:m});
    } catch { try { ws.send(JSON.stringify({type:"error",message:"پیام ارسال نشد."})); } catch {} }
  }
  webSocketClose() { this.broadcast({type:"online",users:this.onlineUsers()}); }
  webSocketError() { this.broadcast({type:"online",users:this.onlineUsers()}); }
}