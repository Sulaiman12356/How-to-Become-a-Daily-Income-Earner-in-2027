// Needs Node 22.13+ (built-in SQLite). No npm packages.
const http = require('node:http'), fs = require('node:fs'), path = require('node:path'), crypto = require('node:crypto'), tls = require('node:tls');
const { DatabaseSync } = require('node:sqlite');
const isVercel = Boolean(process.env.VERCEL);
const dbFile = process.env.DB_FILE || (isVercel ? path.join('/tmp', 'data.db') : path.join(__dirname, 'data.db'));
const db = new DatabaseSync(dbFile);
db.exec(`
CREATE TABLE IF NOT EXISTS settings(k TEXT PRIMARY KEY, v TEXT);
CREATE TABLE IF NOT EXISTS admins(email TEXT PRIMARY KEY, salt TEXT, hash TEXT);
CREATE TABLE IF NOT EXISTS sessions(id TEXT PRIMARY KEY, expires INTEGER);
CREATE TABLE IF NOT EXISTS reset_tokens(token_hash TEXT PRIMARY KEY, email TEXT, expires INTEGER, used INTEGER DEFAULT 0);
CREATE TABLE IF NOT EXISTS orders(token TEXT PRIMARY KEY, ref TEXT UNIQUE, name TEXT, email TEXT, phone TEXT, price INTEGER, status TEXT, source TEXT, verified INTEGER, txref TEXT, paid_at TEXT, delivered_at TEXT, notes TEXT DEFAULT '', created TEXT, updated TEXT);
CREATE TABLE IF NOT EXISTS events(sid TEXT, name TEXT, token TEXT, source TEXT, at TEXT);
CREATE INDEX IF NOT EXISTS ev ON events(at,name);`);
const defaults = { regular: '12500', promo: '2000', offer: 'on', deadline: '', bank: 'OPay', account: '8120525609', holder: 'Onifade Sulaiman Ipesola', whatsapp: '2348051780169' };
for (const [k, v] of Object.entries(defaults)) db.prepare('INSERT OR IGNORE INTO settings VALUES(?,?)').run(k, v);
const run = (q, ...a) => db.prepare(q).run(...a), one = (q, ...a) => db.prepare(q).get(...a), all = (q, ...a) => db.prepare(q).all(...a);
const scrypt = (p, s) => crypto.scryptSync(p, s, 64).toString('hex'), rand = n => crypto.randomBytes(n).toString('hex');
const cleanEnv = v => {
  let s = String(v ?? '').trim();
  if ((s.startsWith('"') && s.endsWith('"')) || (s.startsWith("'") && s.endsWith("'"))) s = s.slice(1, -1).trim();
  return s;
};
const getEnvAdmin = () => {
  const email = cleanEnv(process.env.ADMIN_EMAIL).toLowerCase();
  const password = cleanEnv(process.env.ADMIN_PASSWORD);
  const ok = Boolean(email && password && password.length >= 8);
  return { email, password, ok };
};
const safeEqualText = (a, b) => {
  const ha = crypto.createHash('sha256').update(String(a), 'utf8').digest();
  const hb = crypto.createHash('sha256').update(String(b), 'utf8').digest();
  return crypto.timingSafeEqual(ha, hb);
};
const getMeta = k => (one('SELECT v FROM settings WHERE k=?', k) || {}).v || '';
const setMeta = (k, v) => run('INSERT INTO settings(k,v) VALUES(?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v', k, String(v));
const getGmailConfig = () => {
  const user = cleanEnv(process.env.GMAIL_USER).toLowerCase();
  const appPassword = cleanEnv(process.env.GMAIL_APP_PASSWORD).replace(/\s+/g, '');
  const ok = Boolean(user && /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(user) && appPassword.length >= 8);
  return { user, appPassword, ok };
};
const getAdminEmail = () => {
  const envAdmin = getEnvAdmin();
  if (envAdmin.email) return envAdmin.email;
  const row = one('SELECT email FROM admins LIMIT 1');
  if (row && row.email) return String(row.email).trim().toLowerCase();
  const gmail = getGmailConfig();
  return gmail.ok ? gmail.user : '';
};
const hasPwOverride = () => Boolean(getMeta('admin_pw_override'));
const initEnvAdmin = getEnvAdmin();
if (initEnvAdmin.ok && !hasPwOverride()) {
  const existing = one('SELECT email, salt, hash FROM admins WHERE email=?', initEnvAdmin.email);
  if (!existing) {
    const s = rand(16);
    run('INSERT INTO admins VALUES(?,?,?)', initEnvAdmin.email, s, scrypt(initEnvAdmin.password, s));
  } else {
    const candidate = Buffer.from(scrypt(initEnvAdmin.password, existing.salt));
    const stored = Buffer.from(existing.hash);
    if (candidate.length !== stored.length || !crypto.timingSafeEqual(candidate, stored)) {
      const s = rand(16);
      run('UPDATE admins SET salt=?, hash=? WHERE email=?', s, scrypt(initEnvAdmin.password, s), initEnvAdmin.email);
    }
  }
} else if (!one('SELECT 1 FROM admins')) {
  console.warn('No admin yet: set ADMIN_EMAIL and ADMIN_PASSWORD (8+ characters) and restart.');
}
const SESSION_TTL_MS = 8 * 3600 * 1000;
const RESET_TTL_MS = 15 * 60 * 1000;
const runtimeFallbackSecret = crypto.randomBytes(32).toString('hex');
function sessionSecret() {
  const envSecret = cleanEnv(process.env.SESSION_SECRET);
  if (envSecret) return envSecret;
  const envAdmin = getEnvAdmin();
  if (envAdmin.ok) return crypto.createHash('sha256').update('di-session:' + envAdmin.email + ':' + envAdmin.password).digest('hex');
  return runtimeFallbackSecret;
}
function signAdminToken(email) {
  const exp = Date.now() + SESSION_TTL_MS;
  const nonce = rand(16);
  const normalized = String(email || '').trim().toLowerCase();
  const payload = `${exp}.${nonce}.${Buffer.from(normalized).toString('base64url')}`;
  const sig = crypto.createHmac('sha256', sessionSecret()).update(payload).digest('base64url');
  return `${payload}.${sig}`;
}
function verifyAdminToken(token) {
  if (!token || typeof token !== 'string') return null;
  const parts = token.split('.');
  if (parts.length !== 4) return null;
  const [expStr, nonce, emailB64, sig] = parts;
  const exp = Number(expStr);
  if (!Number.isFinite(exp) || exp <= Date.now() || !/^[a-f0-9]{32}$/.test(nonce)) return null;
  const minIat = Number(getMeta('min_session_iat') || 0);
  if (minIat > 0 && (exp - SESSION_TTL_MS) < minIat) return null;
  const payload = `${expStr}.${nonce}.${emailB64}`;
  const expected = crypto.createHmac('sha256', sessionSecret()).update(payload).digest('base64url');
  if (!safeEqualText(sig, expected)) return null;
  if (one('SELECT 1 FROM sessions WHERE id=? AND expires>?', 'rev:' + nonce, Date.now())) return null;
  const email = Buffer.from(emailB64, 'base64url').toString('utf8').trim().toLowerCase();
  const envAdmin = getEnvAdmin();
  if (envAdmin.email && !safeEqualText(email, envAdmin.email)) return null;
  return { email, nonce, exp };
}
function verifyAdminCredentials(emailInput, passwordInput) {
  const email = String(emailInput || '').trim().toLowerCase();
  const pw = String(passwordInput || '');
  if (!email || !pw) return false;
  const envAdmin = getEnvAdmin();
  if (hasPwOverride()) {
    if (envAdmin.email && !safeEqualText(email, envAdmin.email)) return false;
    const a = one('SELECT * FROM admins WHERE email=?', email);
    if (!a) return false;
    const candidate = Buffer.from(scrypt(pw, a.salt));
    const stored = Buffer.from(a.hash);
    return candidate.length === stored.length && crypto.timingSafeEqual(candidate, stored);
  }
  if (envAdmin.ok) {
    return safeEqualText(email, envAdmin.email) && safeEqualText(pw, envAdmin.password);
  }
  const a = one('SELECT * FROM admins WHERE email=?', email);
  if (!a) return false;
  const candidate = Buffer.from(scrypt(pw, a.salt));
  const stored = Buffer.from(a.hash);
  return candidate.length === stored.length && crypto.timingSafeEqual(candidate, stored);
}
function updateAdminPassword(email, newPassword) {
  const normalized = String(email || '').trim().toLowerCase();
  const s = rand(16);
  const hash = scrypt(newPassword, s);
  run('INSERT INTO admins(email,salt,hash) VALUES(?,?,?) ON CONFLICT(email) DO UPDATE SET salt=excluded.salt, hash=excluded.hash', normalized, s, hash);
  const stamp = String(Date.now());
  setMeta('admin_pw_override', stamp);
  setMeta('min_session_iat', stamp);
  run('DELETE FROM sessions');
}
function signResetToken(email) {
  const exp = Date.now() + RESET_TTL_MS;
  const nonce = rand(16);
  const normalized = String(email || '').trim().toLowerCase();
  const ver = getMeta('admin_pw_override') || '0';
  const payload = `${exp}.${nonce}.${Buffer.from(normalized).toString('base64url')}.${ver}`;
  const sig = crypto.createHmac('sha256', sessionSecret()).update('reset:' + payload).digest('base64url');
  return `${payload}.${sig}`;
}
function verifyResetToken(token) {
  if (!token || typeof token !== 'string') return null;
  const parts = token.split('.');
  if (parts.length !== 5) return null;
  const [expStr, nonce, emailB64, ver, sig] = parts;
  const exp = Number(expStr);
  if (!Number.isFinite(exp) || exp <= Date.now() || !/^[a-f0-9]{32}$/.test(nonce)) return null;
  const payload = `${expStr}.${nonce}.${emailB64}.${ver}`;
  const expected = crypto.createHmac('sha256', sessionSecret()).update('reset:' + payload).digest('base64url');
  if (!safeEqualText(sig, expected)) return null;
  const curVer = getMeta('admin_pw_override') || '0';
  if (!safeEqualText(ver, curVer)) return null;
  const tokenHash = crypto.createHash('sha256').update(token).digest('hex');
  if (one('SELECT 1 FROM reset_tokens WHERE token_hash=? AND used=1', tokenHash)) return null;
  const email = Buffer.from(emailB64, 'base64url').toString('utf8').trim().toLowerCase();
  const envAdmin = getEnvAdmin();
  if (envAdmin.email && !safeEqualText(email, envAdmin.email)) return null;
  return { email, exp, tokenHash };
}
function stripHeader(v) { return String(v ?? '').replace(/[\r\n]+/g, ' ').trim(); }
function sendGmail({ to, subject, html }) {
  const gmail = getGmailConfig();
  if (!gmail.ok) return Promise.reject(new Error('Gmail SMTP is not configured.'));
  const cleanTo = stripHeader(to);
  const cleanFrom = stripHeader(gmail.user);
  const cleanSubject = stripHeader(subject);
  if (!/^[^\s@<>]+@[^\s@<>]+\.[^\s@<>]+$/.test(cleanTo)) return Promise.reject(new Error('Invalid recipient email.'));
  const normalizedBody = String(html || '').replace(/\r?\n/g, '\r\n').replace(/^\./gm, '..');
  const message = [
    `From: "Mr. Clarity Admin" <${cleanFrom}>`,
    `To: <${cleanTo}>`,
    `Subject: ${cleanSubject}`,
    `Date: ${new Date().toUTCString()}`,
    'MIME-Version: 1.0',
    'Content-Type: text/html; charset=UTF-8',
    '',
    normalizedBody,
    '.',
    '',
  ].join('\r\n');
  return new Promise((resolve, reject) => {
    let settled = false, buf = '', step = 0;
    const finish = (err) => {
      if (settled) return;
      settled = true;
      try { socket.end(); socket.destroy(); } catch {}
      if (err) reject(err); else resolve(true);
    };
    const socket = tls.connect({ host: 'smtp.gmail.com', port: 465, servername: 'smtp.gmail.com', rejectUnauthorized: true });
    socket.setTimeout(10000, () => finish(new Error('Gmail SMTP timed out.')));
    socket.on('error', (err) => finish(err));
    const sendCmd = (line) => socket.write(line + '\r\n');
    const cmds = [
      () => sendCmd('EHLO localhost'),
      () => sendCmd('AUTH LOGIN'),
      () => sendCmd(Buffer.from(cleanFrom, 'utf8').toString('base64')),
      () => sendCmd(Buffer.from(gmail.appPassword, 'utf8').toString('base64')),
      () => sendCmd(`MAIL FROM:<${cleanFrom}>`),
      () => sendCmd(`RCPT TO:<${cleanTo}>`),
      () => sendCmd('DATA'),
      () => socket.write(message),
      () => { sendCmd('QUIT'); finish(); },
    ];
    const expect = [220, 250, 334, 334, 235, 250, 250, 354, 250];
    socket.on('data', (chunk) => {
      buf += chunk.toString('utf8');
      const lines = buf.split('\r\n');
      buf = lines.pop() || '';
      for (const line of lines) {
        if (!/^\d{3} /.test(line)) continue;
        const code = Number(line.slice(0, 3));
        if (code !== expect[step]) return finish(new Error(`SMTP error (${code}) at step ${step}`));
        const next = cmds[step++];
        if (next) next();
      }
    });
  });
}
function resetEmailHtml(link) {
  const safeLink = esc(link);
  return `<!doctype html><html><body style="font-family:Arial,sans-serif;background:#f7f7f4;padding:24px;color:#111"><div style="max-width:520px;margin:0 auto;background:#fff;border:2px solid #101010;border-radius:12px;padding:26px"><h2 style="margin:0 0 12px">Reset your admin password</h2><p style="line-height:1.6">We received a request to reset the admin password for your <strong>Mr. Clarity</strong> website.</p><p style="margin:24px 0"><a href="${safeLink}" style="display:inline-block;background:#ffd600;color:#101010;text-decoration:none;font-weight:700;padding:14px 24px;border-radius:8px">Choose a new password</a></p><p style="font-size:13px;color:#555;line-height:1.5">This link expires in 15 minutes and can only be used once. If you did not request this, you can safely ignore this email.</p><p style="font-size:12px;color:#777;word-break:break-all">${safeLink}</p></div></body></html>`;
}

const PIXEL_ID = (process.env.OPENAI_PIXEL_ID || 'XU8sUrbbRCRqD3Y5wfaM1C').trim();
const PIXEL_DEBUG = process.env.OPENAI_PIXEL_DEBUG !== 'false';
const PIXEL_SCRIPT = PIXEL_ID
  ? `<script>!function(w,d,s,u){if(w.oaiq)return;var q=function(){q.q.push(arguments)};q.q=[];w.oaiq=q;var j=d.createElement(s);j.async=1;j.src=u;var f=d.getElementsByTagName(s)[0];f.parentNode.insertBefore(j,f);}(window,document,"script","https://bzrcdn.openai.com/sdk/oaiq.min.js");oaiq("init",{pixelId:${JSON.stringify(PIXEL_ID).replace(/</g, '\\u003c')},debug:${PIXEL_DEBUG}});</script>`
  : '';
const sha256 = v => crypto.createHash('sha256').update(String(v)).digest('hex');
async function sendCapiEvent(type, { id, email, phone, name, customData }) {
  const apiKey = process.env.OPENAI_ADS_API_KEY;
  if (!apiKey || !PIXEL_ID) return;
  const parts = String(name || '').trim().split(/\s+/).filter(Boolean);
  const user_data = {};
  if (email) user_data.email = sha256(String(email).trim().toLowerCase());
  if (phone) user_data.phone = sha256('+' + String(phone).replace(/\D/g, ''));
  if (parts[0]) user_data.first_name = sha256(parts[0].toLowerCase());
  if (parts.length > 1) user_data.last_name = sha256(parts.slice(1).join(' ').toLowerCase());
  try {
    const resp = await fetch(`https://bzr.openai.com/v1/events?pid=${encodeURIComponent(PIXEL_ID)}`, {
      method: 'POST',
      headers: {
        'Authorization': `Bearer ${apiKey}`,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({
        events: [{
          id,
          type,
          timestamp_ms: Date.now(),
          user_data,
          ...(customData ? { custom_data: customData } : {}),
        }],
      }),
      signal: AbortSignal.timeout(4000),
    });
    if (!resp.ok) console.warn('[OpenAI CAPI] Non-OK response:', resp.status);
  } catch (err) {
    console.warn('[OpenAI CAPI] Delivery error:', err.message);
  }
}

const TITLE = 'How to Become a Daily Income Earner in 2027';
const esc = v => String(v ?? '').replace(/[&<>"']/g, c => `&#${c.charCodeAt(0)};`);
const naira = n => '₦' + Number(n || 0).toLocaleString('en-NG');
const when = t => new Date(t).toLocaleString('en-GB', { timeZone: 'Africa/Lagos', dateStyle: 'medium', timeStyle: 'short' });
const now = () => new Date().toISOString();
function cfg() {
  const s = Object.fromEntries(all('SELECT * FROM settings').map(r => [r.k, r.v]));
  s.live = s.offer === 'on' && (!s.deadline || Date.parse(s.deadline) > Date.now());
  s.price = +(s.live ? s.promo : s.regular);
  return s;
}

const CSS = `*{box-sizing:border-box}html{scroll-behavior:smooth}body{margin:0;font:17px/1.68 Inter,system-ui,-apple-system,sans-serif;color:#141414;background:#fff;-webkit-font-smoothing:antialiased}
h1,h2,h3,h4{font-family:Montserrat,system-ui,sans-serif;line-height:1.18;margin:0 0 14px}
h1{font-size:clamp(30px,5.2vw,54px);letter-spacing:-0.015em}
h2{font-size:clamp(26px,4vw,38px);letter-spacing:-0.02em}
h3{font-size:20px;letter-spacing:-0.01em}
p{margin:0 0 16px}
a{color:inherit}
section{padding:76px 20px;border-bottom:1px solid #ececec;background:#fff}
section>div,main{max-width:1060px;margin:0 auto}
main{padding:32px 20px 64px}
.narrow{max-width:560px}
.alt{background:#f7f7f4}
.dark{background:#101010;color:#fff;border-bottom:1px solid #222}
.dark .small,.dark small{color:#bdbdbd}
.dark h2:after{background:#ffd600}
.sec-head{max-width:740px;margin-bottom:34px}
.eyebrow{display:inline-block;font:700 12px/1 Montserrat,sans-serif;letter-spacing:.12em;text-transform:uppercase;color:#101010;background:#ffd600;padding:6px 12px;border-radius:4px;margin-bottom:14px}
h2:after{content:"";display:block;width:64px;height:4px;background:#ffd600;margin-top:14px;border-radius:2px}
.lead-copy{font-size:18px;color:#444;max-width:680px}
.dark .lead-copy{color:#d0d0d0}
.grid{display:grid;gap:20px;grid-template-columns:repeat(auto-fit,minmax(min(270px,100%),1fr));align-items:stretch}
.grid-2{display:grid;gap:32px;grid-template-columns:repeat(auto-fit,minmax(min(300px,100%),1fr));align-items:center}
.card{background:#fff;border:1px solid #e6e4d8;border-top:4px solid #ffd600;border-radius:12px;padding:24px;box-shadow:0 8px 24px #0000000a;transition:transform .18s ease,box-shadow .18s ease}
.card:hover{transform:translateY(-2px);box-shadow:0 14px 32px #00000014}
.card p:last-child,.card ul:last-child{margin-bottom:0}
.pain svg{width:44px;height:44px;padding:10px;border-radius:10px;background:#101010;fill:none;stroke:#ffd600;stroke-width:2;margin-bottom:14px}
.step-card{background:#fff;border:1px solid #e6e4d8;border-radius:12px;padding:22px;position:relative;box-shadow:0 6px 18px #00000008}
.step-num{display:inline-flex;align-items:center;justify-content:center;width:40px;height:40px;border-radius:50%;background:#101010;color:#ffd600;font:800 18px Montserrat,sans-serif;margin-bottom:12px}
.tool-card{background:#191919;border:1px solid #2e2e2e;border-top:4px solid #ffd600;border-radius:12px;padding:24px;color:#fff}
.tool-card .tag{display:inline-block;font:700 11px/1 Montserrat,sans-serif;text-transform:uppercase;letter-spacing:.1em;color:#101010;background:#ffd600;padding:5px 9px;border-radius:4px;margin-bottom:12px}
.tool-card p{color:#cfcfcf;margin:0}
.for-card{border-top-width:5px}
.for-yes{border-top-color:#16a34a}
.for-no{border-top-color:#dc2626}
.check-list{list-style:none;padding:0;margin:0}
.check-list li{position:relative;padding-left:28px;margin:10px 0}
.check-list li:before{content:"✓";position:absolute;left:0;top:0;font-weight:800;color:#16a34a}
.x-list{list-style:none;padding:0;margin:0}
.x-list li{position:relative;padding-left:28px;margin:10px 0;color:#4a4a4a}
.x-list li:before{content:"✕";position:absolute;left:0;top:0;font-weight:800;color:#dc2626}
.dark .check-list li:before{color:#ffd600}
.stuck-grid{display:grid;gap:12px;grid-template-columns:repeat(auto-fit,minmax(min(260px,100%),1fr));margin:22px 0}
.stuck-item{background:#fff;border:1px solid #e6e4d8;border-left:4px solid #101010;border-radius:8px;padding:14px 16px;font-weight:600;display:flex;gap:12px;align-items:flex-start}
.stuck-item b{color:#b45309;font-family:Montserrat,sans-serif;min-width:22px}
.time-card{border-top-color:#101010;background:#fafaf8}
.time-card .label{display:inline-block;font:800 12px/1 Montserrat,sans-serif;text-transform:uppercase;letter-spacing:.08em;color:#ffd600;background:#101010;padding:6px 10px;border-radius:4px;margin-bottom:12px}
.offer{background:#101010;color:#fff;border:3px solid #ffd600;border-radius:16px;padding:34px 28px;text-align:center;box-shadow:0 20px 50px #00000026}
.offer h2{margin:0 auto 12px;color:#fff}
.offer h2:after{margin-inline:auto;background:#ffd600}
.offer .small{color:#cfcfcf}
.save-badge{display:inline-block;background:#ffd600;color:#101010;font:800 13px/1 Montserrat,sans-serif;padding:7px 14px;border-radius:999px;margin-bottom:12px;letter-spacing:.03em;text-transform:uppercase}
.price{font-size:clamp(38px,6vw,50px);font-weight:800;font-family:Montserrat,sans-serif;line-height:1.1;margin:6px 0}
.old-price{color:#9ca3af;font-size:18px;text-decoration:line-through;margin:0}
.offer .check-list{text-align:left;max-width:380px;margin:20px auto 24px;border-top:1px solid #2b2b2b;padding-top:16px}
.offer-timer{display:inline-flex;align-items:center;gap:8px;background:#1d1d1d;border:1px solid #ffd60066;border-radius:8px;padding:8px 14px;margin:10px 0 18px;font:700 14px/1 Montserrat,sans-serif;color:#ffd600;font-variant-numeric:tabular-nums}
.compare{width:100%;border-collapse:collapse;margin-top:20px;background:#fff;border-radius:12px;overflow:hidden;box-shadow:0 8px 24px #0000000a}
.compare th,.compare td{padding:16px 18px;border-bottom:1px solid #ececec;text-align:left;white-space:normal}
.compare th{background:#101010;color:#fff;font:700 14px Montserrat,sans-serif;text-transform:uppercase;letter-spacing:.05em}
.compare th.hl{background:#ffd600;color:#101010}
.compare tr:last-child td{border-bottom:0}
.topbar{background:#ffd600;color:#101010;padding:10px 14px;text-align:center;font:700 13px/1.3 Montserrat,sans-serif;position:sticky;top:0;z-index:40;border-bottom:2px solid #101010;box-shadow:0 4px 14px #00000022}
.topbar-inner{max-width:1060px;margin:0 auto;display:flex;align-items:center;justify-content:center;gap:10px;flex-wrap:wrap}
.topbar-label{text-transform:uppercase;letter-spacing:.06em;font-weight:800}
.cd-boxes{display:inline-flex;align-items:center;gap:5px;font-variant-numeric:tabular-nums}
.cd-box{background:#101010;color:#ffd600;padding:4px 8px;border-radius:6px;min-width:44px;font:800 14px/1.2 Montserrat,sans-serif}
.cd-sep{font-weight:800;color:#101010}
header{background:#101010;color:#fff;padding:14px 20px;border-bottom:1px solid #262626}
header>div{max-width:1060px;margin:0 auto;display:flex;justify-content:space-between;align-items:center;gap:12px}
.brand{font:800 20px Montserrat,sans-serif;letter-spacing:-0.02em;text-decoration:none;color:#fff}
.brand span{color:#ffd600}
.nav-links{display:flex;gap:18px;align-items:center;font:600 14px Inter,sans-serif;color:#d6d6d6}
.nav-links a{text-decoration:none}.nav-links a:hover{color:#ffd600}
.hero{background:radial-gradient(ellipse at 50% 65%,#ffd6002e 0%,#101010 62%);background-color:#101010;color:#fff;text-align:center;padding:56px 16px 64px;border-bottom:1px solid #242424}
.hero>div{max-width:1120px;margin:0 auto}
.hero-kicker{display:inline-block;border:1px solid #ffd60070;color:#ffd600;font:700 12px/1 Montserrat,sans-serif;letter-spacing:.12em;text-transform:uppercase;padding:7px 14px;border-radius:999px;margin-bottom:22px}
.hero h1{font:400 clamp(32px,5.8vw,58px)/1.28 Anton,Impact,sans-serif;letter-spacing:.015em;text-transform:uppercase;color:#fff;max-width:860px;margin:0 auto 18px}
.hero h1 mark,.hero h3 mark{background:#ffd600;color:#101010;text-decoration:none;padding:2px 10px;border-radius:6px;-webkit-box-decoration-break:clone;box-decoration-break:clone}
.hero h3{font:700 clamp(20px,3vw,26px)/1.38 Montserrat,sans-serif;color:#f5f5f5;max-width:780px;margin:0 auto 16px}
.hero-body{font-size:clamp(17px,2.2vw,19px);color:#d4d4d4;max-width:680px;margin:0 auto 32px;line-height:1.68}
.hero-cover-wrap{display:flex;justify-content:center;position:relative;width:100%;max-width:1060px;margin:0 auto}
.hero .shot{width:100%;max-width:min(100%,88vh);height:auto;border:6px solid #ffd600;border-radius:16px;box-shadow:0 32px 84px #000000cc,0 0 64px #ffd60033}
.highlights{background:#191919;color:#fff;padding:22px 20px;border-bottom:3px solid #ffd600}
.highlights>div{max-width:1060px;margin:0 auto;display:grid;gap:14px;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));text-align:center}
.highlights strong{display:block;font:800 18px Montserrat,sans-serif;color:#ffd600}
.highlights span{font-size:13px;color:#cfcfcf}
img{max-width:100%;height:auto;border-radius:10px;display:block;margin-inline:auto}
.shot{width:100%;border-radius:12px;border:4px solid #ffd600;box-shadow:0 18px 40px #00000022}
.btn{display:inline-flex;align-items:center;justify-content:center;gap:10px;background:#ffd600;color:#101010;border:0;border-radius:10px;padding:16px 30px;font:800 16px/1.25 Montserrat,sans-serif;text-decoration:none;cursor:pointer;letter-spacing:.01em;box-shadow:0 8px 20px #ffd60038;transition:transform .15s ease,background .15s ease,box-shadow .15s ease}
.btn:hover{background:#f2c900;transform:translateY(-1px);box-shadow:0 12px 26px #ffd6004a}
.btn-full{width:100%}
.btn-wa{background:#16a34a;color:#fff;box-shadow:0 8px 22px #16a34a40}
.btn-wa:hover{background:#15803d;box-shadow:0 12px 28px #16a34a55}
.btn-copy{background:#101010;color:#ffd600;box-shadow:none;padding:12px 22px;font-size:14px}
.btn-copy:hover{background:#222;color:#ffd600}
.small,small{color:#555;font-size:14px}
.author-tags{display:flex;flex-wrap:wrap;gap:8px;margin-top:16px}
.author-tags span{background:#f0eee2;border:1px solid #dfd9be;color:#222;font:600 13px Inter,sans-serif;padding:5px 12px;border-radius:999px}
details{background:#fff;border:1px solid #e4e1d3;border-left:5px solid #ffd600;border-radius:10px;padding:16px 20px;margin:10px 0;transition:border-color .15s}
details[open]{border-color:#101010;border-left-color:#ffd600}
summary{font:700 16px/1.4 Montserrat,sans-serif;cursor:pointer;list-style:none;display:flex;justify-content:space-between;align-items:center;gap:12px}
summary::-webkit-details-marker{display:none}
summary:after{content:"+";font:800 20px/1 Montserrat,sans-serif;color:#101010;background:#ffd600;width:26px;height:26px;border-radius:50%;display:inline-flex;align-items:center;justify-content:center;flex-shrink:0}
details[open] summary:after{content:"−"}
details p{margin:12px 0 0;color:#444;font-size:15.5px}
.ch-num{display:inline-block;background:#101010;color:#ffd600;font:700 11px/1 Montserrat,sans-serif;padding:5px 8px;border-radius:4px;margin-right:10px;letter-spacing:.05em;text-transform:uppercase;vertical-align:middle}
label{display:block;font:600 14px Inter,sans-serif;color:#222}
input,select,textarea{width:100%;padding:14px 15px;font:inherit;border:1.5px solid #c9c9c9;border-radius:10px;margin:6px 0 16px;background:#fff;color:#101010;transition:border-color .15s,box-shadow .15s}
input:focus,select:focus,textarea:focus{outline:none;border-color:#101010;box-shadow:0 0 0 3px #ffd60066}
input[type=checkbox]{width:auto}
.pw-wrap{position:relative;margin:6px 0 16px}
.pw-wrap input{margin:0;padding-right:50px}
.pw-toggle{position:absolute;right:8px;top:50%;transform:translateY(-50%);background:none;border:0;padding:6px;cursor:pointer;color:#444;display:inline-flex;align-items:center;justify-content:center;border-radius:6px}
.pw-toggle:hover,.pw-toggle:focus{color:#101010;background:#f0eee2;outline:none}
.checkout-card{background:#fafaf7;border:1.5px solid #e6e4d8;border-radius:14px;padding:18px;display:flex;gap:16px;align-items:center;margin-bottom:22px}
.checkout-card img{width:78px;border:2px solid #ffd600;border-radius:8px;margin:0;flex-shrink:0}
.form-card{background:#fff;border:2px solid #101010;border-radius:16px;padding:26px;box-shadow:0 16px 36px #00000012}
.auto-note{display:flex;align-items:center;gap:8px;background:#f4fce3;border:1px solid #d8f5a2;color:#2b5400;padding:10px 14px;border-radius:8px;font-size:13.5px;margin-bottom:18px}
.pay-card{background:#fff;border:3px solid #101010;border-top:8px solid #1DCF9F;border-radius:16px;padding:26px;box-shadow:0 18px 42px #00000014;margin:20px 0 24px}
.pay-row{padding:14px 0;border-bottom:1px dashed #dcdcdc;text-align:center}
.pay-row:last-of-type{border-bottom:0}
.pay-label{font:700 12px/1 Montserrat,sans-serif;text-transform:uppercase;letter-spacing:.1em;color:#555;margin-bottom:8px}
.opay-brand{display:inline-flex;align-items:center;justify-content:center;gap:10px}
.opay-word{font:800 28px/1 Montserrat,sans-serif;color:#210F60;letter-spacing:-0.02em}
.acct-num{font:800 clamp(30px,7vw,42px)/1.1 Montserrat,sans-serif;color:#101010;letter-spacing:.04em;font-variant-numeric:tabular-nums;margin:4px 0}
.acct-name{font:800 clamp(19px,4vw,24px)/1.25 Montserrat,sans-serif;color:#101010;margin:4px 0}
.pay-steps{background:#f7f7f4;border-radius:12px;padding:18px 20px 18px 36px;margin:20px 0}
.pay-steps li{margin:8px 0;font-weight:500}
.order-meta{display:grid;gap:10px;grid-template-columns:repeat(auto-fit,minmax(140px,1fr));background:#101010;color:#fff;padding:16px 18px;border-radius:12px;margin:16px 0}
.order-meta span{display:block;font-size:12px;color:#b8b8b8;text-transform:uppercase;letter-spacing:.06em}
.order-meta strong{font:800 16px Montserrat,sans-serif;color:#ffd600}
.scroll{overflow-x:auto}
table{border-collapse:collapse;width:100%;font-size:14px}
td,th{padding:8px;border-bottom:1px solid #ddd;text-align:left;white-space:nowrap}
.bar{background:#101010;height:10px;border-radius:4px}
footer{background:#101010;color:#d0d0d0!important;padding:34px 20px;border-top:1px solid #242424;text-align:center}
footer a{color:#ffd600;text-decoration:none}
footer a:hover{text-decoration:underline}
.admin-lock{display:inline-flex;align-items:center;justify-content:center;vertical-align:middle;margin-left:10px;width:30px;height:30px;border-radius:999px;color:#fff!important;opacity:.45;transition:opacity .2s,background .2s;border:1px solid transparent}
.admin-lock:hover,.admin-lock:focus{opacity:.95;background:#ffffff18;text-decoration:none;border-color:#ffffff33}
.admin-main{max-width:1080px;margin:0 auto;padding:24px 16px 48px}
.admin-hdr{display:flex;justify-content:space-between;align-items:center;gap:12px;flex-wrap:wrap}
.admin-hdr h2{margin:0;font-size:clamp(22px,5vw,28px)}
.admin-hdr .btn,.admin-logout-btn{padding:10px 18px;font-size:14px;width:auto}
.admin-panel{background:#fff;border:1px solid #e6e4d8;border-radius:14px;padding:18px;margin:18px 0;box-shadow:0 6px 20px #00000008}
.admin-panel h3{margin:0 0 14px;font-size:17px}
.kpi-grid{display:grid;gap:12px;grid-template-columns:repeat(3,1fr);margin:16px 0}
.kpi-card{background:#fff;border:1px solid #e6e4d8;border-top:4px solid #ffd600;border-radius:12px;padding:16px;box-shadow:0 4px 14px #00000008}
.kpi-card span{display:block;font:600 12px/1.3 Inter,sans-serif;color:#555;text-transform:uppercase;letter-spacing:.04em;margin-bottom:6px}
.kpi-card strong{display:block;font:800 clamp(18px,4vw,24px)/1.2 Montserrat,sans-serif;color:#101010;word-break:break-word}
.funnel-row{margin:10px 0}
.funnel-label{display:flex;justify-content:space-between;font-size:14px;font-weight:600;margin-bottom:4px}
.funnel-track{background:#f0eee2;height:10px;border-radius:999px;overflow:hidden}
.funnel-fill{background:#101010;height:100%;border-radius:999px}
.admin-main .scroll{-webkit-overflow-scrolling:touch;border:1px solid #eee;border-radius:10px}
.admin-main table tr:nth-child(even) td{background:#fafaf7}
.admin-main table th{background:#101010;color:#fff;font-size:12px;text-transform:uppercase;letter-spacing:.04em;padding:10px 12px}
.admin-main table td{padding:10px 12px}
.admin-meta{background:#101010;color:#f5f5f5;border-radius:14px;padding:18px;margin:16px 0;line-height:1.7}
.admin-actions{display:flex;gap:10px;flex-wrap:wrap;margin:14px 0}
.admin-actions .btn{flex:1;min-width:150px;padding:12px 16px;font-size:14px}
.sticky{display:none}
@media(max-width:720px){
  section{padding:52px 18px}
  .hero{padding:40px 10px 44px}
  .btn{width:100%}
  .nav-links .hide-sm{display:none}
  .offer{padding:26px 20px}
  .sticky{display:block;position:fixed;left:0;right:0;bottom:0;background:#101010;padding:10px 14px;border-top:2px solid #ffd600;z-index:35;transform:translateY(110%);transition:transform .25s ease;box-shadow:0 -8px 24px #00000040}
  .sticky.show{transform:translateY(0)}
  body.has-sticky footer{padding-bottom:108px}
  .admin-lock{display:inline-flex;margin:14px auto 0;width:44px;height:44px;opacity:.75;border:1px solid #ffffff38;background:#ffffff12}
  .admin-lock svg{width:20px;height:20px}
  .footer-break{display:block;height:0}
  .kpi-grid{grid-template-columns:repeat(2,1fr);gap:10px}
  .kpi-card{padding:13px}
  .admin-main{padding:18px 12px 44px}
  .admin-panel{padding:14px}
  .admin-hdr .btn,.admin-logout-btn{width:auto}
  .admin-main input,.admin-main select,.admin-main textarea{font-size:16px}
}`;
function siteUrl(req) {
  if (process.env.SITE_URL) return process.env.SITE_URL.replace(/\/+$/, '');
  if (process.env.VERCEL_PROJECT_PRODUCTION_URL) return 'https://' + process.env.VERCEL_PROJECT_PRODUCTION_URL.replace(/\/+$/, '');
  if (process.env.VERCEL_URL) return 'https://' + process.env.VERCEL_URL.replace(/\/+$/, '');
  if (!req) return '';
  const proto = (req.headers['x-forwarded-proto'] || 'http').split(',')[0].trim();
  const host = (req.headers['x-forwarded-host'] || req.headers.host || '').split(',')[0].trim();
  return host ? `${proto}://${host}` : '';
}
const page = (title, body, index, baseUrl = '', includePixel = true) => `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">${includePixel ? PIXEL_SCRIPT : ''}<title>${esc(title)}</title>
<meta name="description" content="Discover practical ways to build consistent income, start with little capital, find customers and manage your money with Mr. Clarity's 55-page ebook.">
${index ? `<meta property="og:title" content="${esc(title)}"><meta property="og:description" content="A practical 55-page ebook by Mr. Clarity."><meta property="og:image" content="${esc(baseUrl)}/cover.png"><meta name="twitter:card" content="summary_large_image">` : '<meta name="robots" content="noindex,nofollow">'}
<link href="https://fonts.googleapis.com/css2?family=Inter:wght@400;600&family=Anton&family=Montserrat:wght@700;800&display=swap" rel="stylesheet"><style>${CSS}</style></head><body>${body}
<footer class="small">© ${new Date().getFullYear()} Onifade Sulaiman · <a href="/privacy">Privacy</a> · <a href="/terms">Terms</a> · <a href="https://wa.me/${esc(cfg().whatsapp)}">Support</a>${index ? `<span class="footer-break"></span><a href="/admin" class="admin-lock" rel="nofollow" aria-label="Admin login" title="Admin"><svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="5" y="11" width="14" height="10" rx="2"/><path d="M8 11V7a4 4 0 0 1 8 0v4"/></svg></a>` : ''}</footer></body></html>`;

const sec = (h, inner, cls = '', eyebrow = '', id = '') => `<section${id ? ` id="${id}"` : ''} class="${cls}"><div><div class="sec-head">${eyebrow ? `<span class="eyebrow">${eyebrow}</span>` : ''}<h2>${h}</h2></div>${inner}</div></section>`;
const cards = (list, cls = '') => `<div class="grid">${list.map(([h, t], i) => `<div class="card ${cls}">${cls === 'pain' ? `<svg viewBox="0 0 24 24" aria-hidden="true"><path d="${ICONS[i]}"/></svg>` : ''}<h3>${h}</h3><p>${t}</p></div>`).join('')}</div>`;
const ICONS = ['M12 7v5l3 2M3 12a9 9 0 1018 0 9 9 0 10-18 0','M4 5h16v11H9l-5 4z','M2 12s4-7 10-7 10 7 10 7-4 7-10 7S2 12 2 12zm10-3v6','M9 18h6M10 21h4M7 10a5 5 0 1110 0c0 3-2 3-2 5H9c0-2-2-2-2-5','M4 10v4l12 5V5zM19 9v6','M3 7l6 6 4-4 8 8M21 11v6h-6'];
const ul = (s, cls = 'check-list') => `<ul class="${cls}">${s.split('|').map(x => `<li>${x}</li>`).join('')}</ul>`;
const OPAY_LOGO = `<span class="opay-brand"><svg width="34" height="34" viewBox="0 0 40 40" aria-hidden="true"><circle cx="20" cy="20" r="16" fill="none" stroke="#1DCF9F" stroke-width="6"/><rect x="2" y="16" width="10" height="8" rx="4" fill="#210F60"/></svg><span class="opay-word">OPay</span></span>`;
const CHAPTERS = [
  ['Understanding Money and Daily Income', 'The difference between waiting for month end and earning regularly, and what actually makes money move.'],
  ['Why Most People Struggle to Make Money', 'The everyday habits and blind spots that keep smart, hardworking people broke.'],
  ['The Mindset of a Daily Income Earner', 'Simple shifts in how you think, show up and solve problems so you stop sitting on the fence.'],
  ['How to Discover Profitable Opportunities Around You', 'How to look around you and spot problems people already pay to fix.'],
  ['How to Start with Little or No Capital', 'Low-cost ways to start and how to pick one that fits your time, skills and pocket right now.'],
  ['Turning Your Smartphone and Skills into Money', 'How to package what you already know and stop letting your phone only drain data.'],
  ['How to Find Customers and Make Consistent Sales', 'Straightforward offers, follow-ups and trust habits that turn viewers into paying buyers.'],
  ['Building Multiple Streams of Income', 'When and how to add a second stream without killing the first one.'],
  ['How to Manage the Money You Make', 'How to separate sales, profit and personal spending so your capital stays alive.'],
  ['Scams, Financial Traps and Mistakes to Avoid', 'Clear warning signs that save you from quick-money traps and expensive mistakes.']
];
function landing(c, baseUrl = '') {
  const btn = (text, at) => `<p><a class="btn" href="/checkout?cta=${at}">${text}</a></p>`;
  const buy = `GET THE BOOK FOR ${naira(c.price)}`;
  const save = c.regular - c.price;
  const pctOff = c.regular > 0 ? Math.round(save / c.regular * 100) : 0;
  const prices = c.live && save > 0
    ? `<span class="save-badge">Save ${naira(save)} (${pctOff}% OFF)</span><p class="old-price">Regular price: ${naira(c.regular)}</p><p class="price">${naira(c.price)}</p>`
    : `<p class="price">${naira(c.price)}</p>`;
  const deadlineAttr = c.live && c.deadline && Date.parse(c.deadline) > Date.now() && (Date.parse(c.deadline) - Date.now()) <= 864e5
    ? esc(c.deadline) : '';
  const cover = `<img class="shot" src="/cover.png" alt="Book cover of ${TITLE} by Onifade Sulaiman">`;
  const topbar = `<div class="topbar" role="region" aria-label="Happy New Discount Bonus countdown"><div class="topbar-inner"><span class="topbar-label">HAPPY NEW DISCOUNT BONUS: Ends In</span><span class="cd-boxes" id="top-cd" data-end="${deadlineAttr}"><span class="cd-box" id="cd-h">12h</span><span class="cd-sep">:</span><span class="cd-box" id="cd-m">00m</span><span class="cd-sep">:</span><span class="cd-box" id="cd-s">00s</span></span></div></div>`;
  const header = `<header><div><a class="brand" href="/">Mr. <span>Clarity</span></a><nav class="nav-links" aria-label="Page sections"><a class="hide-sm" href="#inside">Inside</a><a class="hide-sm" href="#author">Author</a><a class="hide-sm" href="#faq">FAQ</a><a href="#offer" style="color:#ffd600;font-weight:700">Get the Guide</a></nav></div></header>`;
  const hero = `<section class="hero"><div><span class="hero-kicker">Practical Guide · Digital Ebook</span><h1>How long will you keep <mark>waiting for money</mark> to enter your account?</h1><h3>Learn how to become a <mark>daily income earner</mark> in 2027.</h3><p class="hero-body">Nobody teaches you how to make money show up every day instead of once a month. This guide breaks down how to spot problems people gladly pay to solve, find buyers without begging, and actually keep what you earn. Plain English. Real Nigerian examples.</p><div class="hero-cover-wrap">${cover}</div></div></section>`;
  const highlights = `<div class="highlights"><div><div><strong>55 Pages</strong><span>Short enough to finish this weekend</span></div><div><strong>10 Chapters</strong><span>Zero fluff, zero big grammar</span></div><div><strong>30-Day Plan</strong><span>One simple move each day</span></div><div><strong>Trackers Included</strong><span>Worksheets you can fill immediately</span></div></div></div>`;
  const pain = sec('Let us be real with each other. Being broke is exhausting.', cards([
    ['Checking your balance twice', 'Hoping something changed since morning. Hoping the week ends before your last note does.'],
    ['Sending that awkward message', 'Calling home, texting a friend, asking a relative again for transport, data, or food.'],
    ['Scrolling past other people\'s wins', 'Hours online every single day, watching people sell and earn while your own phone only drains data.'],
    ['Five ideas, zero action', 'You keep writing business plans in your head. Six months later, you still have not started one.'],
    ['Posting every day, hearing crickets', 'Your WhatsApp status is full of flyers. Your bank alert is silent.'],
    ['Hustling hard, staying flat', 'Money comes in today, disappears by Friday, and you honestly cannot explain where it went.']
  ], 'pain') + '<p class="lead-copy" style="margin-top:26px">You do not need another loud motivational video telling you to wake up at 4am. You need a clear, honest plan you can actually follow this week.</p>', '', 'The Reality');
  const waiting = sec('Think about what the next 90 days will look like if nothing changes.', `<div class="grid">${[
    ['In 30 days', 'Still saving reels, watching tips, and telling yourself you will start next Monday.'],
    ['In 90 days', 'Still relying on the exact same unpredictable pocket money or salary.'],
    ['In 365 days', 'Closing another year asking the same money questions with nothing solid built yet.']
  ].map(([l, t]) => `<div class="card time-card"><span class="label">${l}</span><p>${t}</p></div>`).join('')}</div><p class="lead-copy" style="margin-top:24px">No book can do the hustle for you. But the right playbook stops you from wasting another year guessing.</p>`, 'alt', 'Think Ahead');
  const stuck = sec('Honestly, most people are not lazy. They are just scattered.', `<div class="stuck-grid">${[
    'Watching endless tutorials without testing a single idea.',
    'Switching businesses every time a new trend pops up.',
    'Starting what your friend sells without checking if people want it.',
    'Buying guides and leaving them unopened in your downloads folder.',
    'Waiting to save big capital before solving one small problem.',
    'Shouting "buy from me" instead of showing why buyers need it.',
    'Trying to build five income streams before the first one pays a naira.'
  ].map((t, i) => `<div class="stuck-item"><b>0${i + 1}</b><span>${t}</span></div>`).join('')}</div><p class="lead-copy">Unapplied advice does not pay bills. This book puts everything in the exact order that actually works.</p>`, '', 'Why People Stay Stuck');
  const intro = sec(`Meet ${TITLE}`, `<div class="grid-2"><div>${cover}</div><div><p class="lead-copy">I wrote this for anyone who is tired of working hard and still feeling stuck. Earning every day is not luck and it is not magic. It comes down to spotting a real need, making a clear offer, reaching people who care, managing the profit, and repeating what works.</p>${ul('Everyday Nigerian stories and real examples|Plain English from page 1 to page 55|Simple money math so you stop guessing your profit|Action steps, worksheets and daily challenges')}<div style="margin-top:22px">${btn('YES, I WANT MY COPY', 'intro')}</div></div></div>`, 'alt', 'The Solution');
  const learn = sec('Here is what clicks once you read this book', cards([
    ['You never know what to sell', 'Learn how to notice small, everyday problems people already spend money fixing around you.'],
    ['You think you need huge capital', 'See low-cost and no-capital options you can test with what is already in your hands.'],
    ['You have a skill, no buyers', 'Package what you know properly so strangers understand why they should pay you.'],
    ['You make sales, still stay broke', 'Stop mixing up revenue, profit, and upkeep money so your business capital stays intact.'],
    ['Your phone eats your time', 'Turn the phone in your palm from a distraction into a tool that brings leads and sales.'],
    ['You start strong, then disappear', 'Build a realistic daily habit backed by a step-by-step 30-day plan.']
  ]), '', 'What Changes');
  const inside = sec('Every single chapter inside', CHAPTERS.map(([t, d], i) => `<details><summary><span><span class="ch-num">Chapter ${i + 1}</span>${t}</span></summary><p>${d}</p></details>`).join(''), 'alt', 'Table of Contents', 'inside');
  const tools = sec('What else comes inside the PDF', `<div class="grid">${[
    ['Action Plan', '30-Day Daily Income Plan', 'No guessing what to do tomorrow. Open to today\'s page and follow one simple task.'],
    ['Worksheets', 'Opportunity Discovery Sheets', 'Test whether an idea can actually sell before you spend a single naira on it.'],
    ['Trackers', 'Income & Expense Trackers', 'Write down what enters, what leaves, and what is genuinely yours to keep.'],
    ['Checklists', 'Customer & Offer Prompts', 'Tighten your pitch so people respond with "how much?" instead of leaving you on read.']
  ].map(([tag, h, t]) => `<div class="tool-card"><span class="tag">${tag}</span><h3>${h}</h3><p>${t}</p></div>`).join('')}</div><div style="margin-top:28px;text-align:center">${btn('GET THE BOOK AND ALL TOOLS', 'tools')}</div>`, 'dark', 'Included Tools');
  const value = sec(`Put ${naira(c.price)} next to what you spend without thinking`, `<p class="lead-copy">Think about the last extra data plan, meat pie and drink, or quick outing you paid for. It felt good for an hour, then it was gone.</p><div class="scroll"><table class="compare"><thead><tr><th>Money That Vanishes Fast</th><th class="hl">${TITLE}</th></tr></thead><tbody><tr><td>Extra data bundle, snacks, or a night out</td><td><strong>55-page practical PDF you keep for life</strong></td></tr><tr><td>Finished before tomorrow morning</td><td>Worksheets and checklists you can reuse anytime</td></tr><tr><td>Leaves you in the exact same spot</td><td>10 clear chapters plus a 30-day action plan</td></tr><tr><td>Costs the same or more</td><td><strong>Pay ${naira(c.price)} once</strong> (no subscription)</td></tr></tbody></table></div><p class="small" style="margin-top:12px">Honest note: This is a practical guide, not a get-rich-quick scheme. Results depend on what you actually apply.</p><div style="margin-top:20px">${btn(`GET MY COPY FOR ${naira(c.price)}`, 'value')}</div>`, '', 'Perspective');
  const who = sec('Read this only if it sounds like you', `<div class="grid"><div class="card for-card for-yes"><h3>Grab this book if</h3>${ul('You want money coming in consistently|You are ready to read and actually try things|You are starting small with little cash|You have a skill and need steady customers|You want to stop losing track of your money|You want to stand on your own two feet|You prefer real steps over loud hype')}</div><div class="card for-card for-no"><h3>Please skip it if</h3>${ul('You are looking for overnight magic money|You want cash without offering any value|You want shortcuts, scams, or shady tricks|You expect someone else to do the work|You know you will never apply what you read', 'x-list')}</div></div>`, 'alt', 'Right Fit');
  const author = sec('Who wrote this? Meet Onifade Sulaiman (Mr. Clarity)', `<div class="grid-2"><div style="max-width:380px;margin:0 auto;width:100%"><img class="shot" src="/author.jpg" alt="Onifade Sulaiman (Mr. Clarity)"></div><div><p class="lead-copy">I am Onifade Sulaiman, a Computer Science student at Olabisi Onabanjo University, digital entrepreneur, marketing strategist, mentor, and founder of Clarity Digital Academy.</p><p>I spend my days working on branding, digital marketing, social media, advertising, and practical AI-assisted solutions. More than anything, I love helping young people cut through noise and find real direction in school, work, and business.</p><p><b>"Still learning. Still building. Still becoming."</b></p><div class="author-tags"><span>Computer Science (OOU)</span><span>Digital Marketing Strategist</span><span>Founder, Clarity Digital Academy</span></div></div></div>`, '', 'About the Author', 'author');
  const proof = sec('What you can verify right now', `<div class="card" style="max-width:760px"><p style="margin:0">Ten complete chapters, a 30-day action plan, worksheets, and money trackers across 55 pages, all listed clearly above. <b>No photoshopped bank alerts or made-up reviews.</b> Reader testimonials will only appear here once real buyers share them.</p></div>`, 'alt', 'Honesty First');
  const pricing = `<section id="offer"><div class="offer narrow" style="margin:0 auto"><span class="eyebrow">Ready To Start?</span><h2>${TITLE}</h2>${prices}<div class="offer-timer">Bonus price ends in <span id="offer-cd">12h 00m 00s</span></div>${ul('55-page practical PDF ebook|10 plain-English chapters|30-day action plan and worksheets|Pay once, keep it forever|Read on phone, tablet, or laptop')}${btn(`SECURE MY COPY FOR ${naira(c.price)}`, 'pricing')}<p class="small">Simple OPay transfer. Delivered after confirmation.</p></div></section>`;
  const faq = sec('Quick answers before you decide', [
    ['Can I use this if I have zero money to start?', 'Yes, it covers options that need little or no capital. Some still take your time, internet, effort, or a basic skill.'],
    ['Can I read it on my phone?', 'Yes. Phone, tablet, or laptop all work cleanly.'],
    ['Does this guarantee I will make money every day?', 'No. Anyone promising guaranteed daily cash is lying to you. What you earn depends on your effort, skill, consistency, and market.'],
    ['How many pages is it?', '55 focused, practical pages.'],
    ['Is it just for students?', 'Not at all. Graduates, workers, freelancers, and small business owners can put it to work too.'],
    ['How do I get my copy after paying?', 'Fill the 3 quick fields, transfer via OPay, and send your receipt on WhatsApp. We confirm and send the PDF right over.'],
    ['Can I print it?', 'Yes, for your own personal use.'],
    ['Is it a hardcopy book?', 'No, it is a digital PDF you can read anywhere right away.'],
    ['Will the price stay this low?', `Right now it is ${naira(c.price)} during the bonus window. It can go up anytime.`],
    ['What if I have a question?', 'Tap the WhatsApp support link at the bottom of this page.'],
    ['What about refunds?', 'Please message support on WhatsApp before buying if you want to check refund terms.']
  ].map(([q, a]) => `<details><summary>${q}</summary><p>${a}</p></details>`).join(''), 'alt', 'FAQ', 'faq');
  const closing = sec('Wait for the "perfect time," or start today with what you have.', `<div class="grid-2"><div style="max-width:340px;margin:0 auto;width:100%">${cover}</div><div><p class="lead-copy">Reading the book gets you clear. Putting the steps to work gets you paid.</p>${btn(`GET MY COPY FOR ${naira(c.price)}`, 'final')}<p class="small">One-time payment. Digital PDF. Verified quickly via WhatsApp.</p><p><em>"Start small, but start. Clarity grows when you move."</em> <b>Mr. Clarity</b></p></div></div>`, 'dark', 'Your Move');
  const scripts = `<div class="sticky" id="sticky-cta"><a class="btn btn-full" href="/checkout?cta=sticky">${buy}</a></div><script>(function(){var TWELVE=12*3600*1000,top=document.getElementById('top-cd'),h=document.getElementById('cd-h'),m=document.getElementById('cd-m'),s=document.getElementById('cd-s'),o=document.getElementById('offer-cd'),end=0;if(top&&top.dataset.end){var p=Date.parse(top.dataset.end);if(!isNaN(p)&&p>Date.now())end=p}if(!end){try{var saved=Number(localStorage.getItem('di_12h_end'));if(saved>Date.now()&&saved-Date.now()<=TWELVE)end=saved}catch(e){}if(!end){end=Date.now()+TWELVE;try{localStorage.setItem('di_12h_end',String(end))}catch(e){}}}function pad(n){return(n<10?'0':'')+n}function tick(){var left=Math.max(0,Math.floor((end-Date.now())/1000));if(left===0){end=Date.now()+TWELVE;try{localStorage.setItem('di_12h_end',String(end))}catch(e){}left=12*3600}var hh=pad(Math.floor(left/3600)),mm=pad(Math.floor((left%3600)/60)),ss=pad(left%60);if(h)h.textContent=hh+'h';if(m)m.textContent=mm+'m';if(s)s.textContent=ss+'s';if(o)o.textContent=hh+'h '+mm+'m '+ss+'s'}tick();setInterval(tick,1000);var st=document.getElementById('sticky-cta');if(st){document.body.classList.add('has-sticky');window.addEventListener('scroll',function(){st.classList.toggle('show',window.scrollY>520)},{passive:true})}})();</script>`;
  return page(`${TITLE} | Mr. Clarity`, topbar + header + hero + highlights + pain + waiting + stuck + intro + learn + inside + tools + value + who + author + proof + pricing + faq + closing + scripts, true, baseUrl);
}

function checkout(c, o = {}, err = '') {
  const localPhone = o.phone ? (String(o.phone).startsWith('234') && String(o.phone).length === 13 ? '0' + String(o.phone).slice(3) : '+' + String(o.phone)) : '';
  return page('Checkout', `<header><div><a class="brand" href="/">Mr. <span>Clarity</span></a><span style="font:600 13px Inter,sans-serif;color:#cfcfcf">Fast Checkout</span></div></header><main class="narrow"><h2 style="margin-bottom:8px">Almost there. Just 3 quick details.</h2><p class="small">Takes under 20 seconds to see your payment details.</p><div class="checkout-card"><img src="/cover.png" alt="Book cover"><div><b>${TITLE}</b><br><span class="small" style="text-decoration:line-through">Regular ${naira(c.regular)}</span><br><b style="font-size:20px;color:#101010">${naira(o.price || c.price)}</b> <span class="small">· One-time PDF</span></div></div><div class="auto-note">✓ Autofill ready. Your country code and order details are picked up automatically.</div>${err ? `<p role="alert" style="color:#b91c1c;font-weight:600;background:#fef2f2;border:1px solid #fecaca;padding:10px 14px;border-radius:8px">${esc(err)}</p>` : ''}
<form method="post" action="/checkout" class="form-card" id="co-form" onfocusin="if(!this.s){this.s=1;fetch('/event?n=form_start',{method:'POST'})}">
<input type="hidden" name="tz_code" id="tz_code" value="234">
<label for="f-name">Full name<input id="f-name" name="name" autocomplete="name" placeholder="e.g. Chinedu Okafor" required minlength="3" maxlength="80" value="${esc(o.name)}"></label>
<label for="f-email">Email address<input id="f-email" type="email" name="email" autocomplete="email" inputmode="email" placeholder="e.g. you@gmail.com" required maxlength="120" value="${esc(o.email)}"></label>
<label for="f-phone">WhatsApp number<input id="f-phone" type="tel" name="phone" autocomplete="tel" inputmode="tel" placeholder="e.g. 0803 123 4567" required value="${esc(localPhone)}"></label>
<button class="btn btn-full" type="submit">CONTINUE TO PAYMENT →</button>
<p class="small" style="text-align:center;margin:14px 0 0">By continuing, you agree to our <a href="/privacy">Privacy Policy</a> and <a href="/terms">Terms</a>. Your details are used only to deliver your ebook.</p>
</form></main>
<script>(function(){var map={'Africa/Lagos':'234','Africa/Accra':'233','Africa/Nairobi':'254','Africa/Johannesburg':'27','Europe/London':'44','America/New_York':'1','America/Chicago':'1','America/Denver':'1','America/Los_Angeles':'1','America/Toronto':'1'};try{var tz=Intl.DateTimeFormat().resolvedOptions().timeZone;var el=document.getElementById('tz_code');if(el&&tz&&map[tz])el.value=map[tz]}catch(e){}['name','email','phone'].forEach(function(k){var inp=document.getElementById('f-'+k);if(!inp)return;try{if(!inp.value){var v=localStorage.getItem('di_co_'+k);if(v)inp.value=v}}catch(e){}inp.addEventListener('input',function(){try{localStorage.setItem('di_co_'+k,inp.value)}catch(e){}})})})();</script>`);
}
function payment(c, o, fireLead = false) {
  const msg = `Hello Mr. Clarity,\n\nI just made a payment for your ebook, ${TITLE.toUpperCase()}.\n\nOrder ID: ${o.ref}\nFull Name: ${o.name}\nEmail Address: ${o.email}\nAmount Paid: ${naira(o.price)}\n\nI have attached my payment receipt for verification.\nPlease confirm my payment and send me my ebook.\n\nThank you.`;
  const leadScript = fireLead && PIXEL_ID
    ? `<script>if(typeof oaiq==="function"){oaiq("measure","lead_created",{type:"customer_action"},{event_id:${JSON.stringify('lead_' + o.ref).replace(/</g, '\\u003c')}});}</script>`
    : '';
  const isOpay = String(c.bank || '').trim().toLowerCase() === 'opay';
  const bankDisplay = isOpay ? OPAY_LOGO : `<strong style="font:800 26px Montserrat,sans-serif;color:#101010">${esc(c.bank)}</strong>`;
  return page('Complete your payment', `<header><div><a class="brand" href="/">Mr. <span>Clarity</span></a><span style="font:600 13px Inter,sans-serif;color:#ffd600">Secure Transfer</span></div></header><main class="narrow"><h2>Complete your payment</h2><p>Thank you for taking the first step, <b>${esc(o.name)}</b>. Transfer the exact amount below to receive your copy of <b>${TITLE}</b>.</p>
<div class="order-meta"><div><span>Order ID</span><strong>${esc(o.ref)}</strong></div><div><span>Amount to Pay</span><strong>${naira(o.price)}</strong></div></div>
<div class="pay-card">
  <div class="pay-row"><div class="pay-label">Bank Name</div>${bankDisplay}</div>
  <div class="pay-row"><div class="pay-label">Account Number</div><p class="acct-num">${esc(c.account)}</p><button class="btn btn-copy" id="copy" type="button">Copy account number</button><p id="ok" role="status" style="margin:8px 0 0;font-weight:600;color:#15803d;font-size:14px"></p></div>
  <div class="pay-row"><div class="pay-label">Account Name</div><p class="acct-name">${esc(c.holder)}</p></div>
</div>
<ol class="pay-steps"><li>Copy the account number above.</li><li>Open your banking app and select <b>${esc(c.bank)}</b>.</li><li>Transfer exactly <b>${naira(o.price)}</b> to <b>${esc(c.holder)}</b>.</li><li>Save your payment receipt or screenshot.</li><li>Tap the WhatsApp button below, attach your receipt and send.</li></ol>
<p style="text-align:center;font-weight:600;margin-bottom:18px">Your ebook will be delivered after your payment has been confirmed.</p>
<p><a class="btn btn-wa btn-full" id="wa" target="_blank" rel="noopener" href="https://wa.me/${esc(c.whatsapp)}?text=${encodeURIComponent(msg)}">SEND PAYMENT RECEIPT ON WHATSAPP</a></p></main>
${leadScript}<script>const log=n=>fetch('/event?n='+n+'&t='+${JSON.stringify(o.token).replace(/</g, '\\u003c')},{method:'POST',keepalive:true});copy.onclick=async()=>{try{await navigator.clipboard.writeText(${JSON.stringify(c.account).replace(/</g, '\\u003c')});ok.textContent='✓ Account number copied';log('copy')}catch{ok.textContent='Press and hold the number to copy it'}};wa.onclick=()=>log('whatsapp')</script>`);
}
function status(c, o) {
  const step = o.delivered_at ? 3 : o.paid_at ? 2 : 1;
  const head = o.status === 'cancelled' ? 'This order was cancelled' : step === 3 ? 'Payment confirmed and ebook delivered' : step === 2 ? 'Payment confirmed. Your ebook is on the way' : 'Your payment is awaiting verification';
  return page('Order status', `<main class="narrow"><h2>${head}</h2><p>Thank you, ${esc(o.name)}.</p><p>Order ID: ${o.ref}<br>Product: ${TITLE}<br>Amount expected: ${naira(o.price)}<br>Status: ${esc(o.status.replace('_', ' '))}</p>
<ol>${['Order created', 'Payment awaiting verification', 'Payment confirmed and ebook delivered'].map((t, i) => `<li>${i < step ? `<b><mark>${t}</mark></b>` : t}</li>`).join('')}</ol>
${step === 1 ? `<p>Not sent your receipt? <a href="/payment/${o.token}">Return to the payment page</a>.</p>` : ''}<a class="btn" href="https://wa.me/${esc(c.whatsapp)}?text=${encodeURIComponent('Hello, I need help with order ' + o.ref)}">WhatsApp support</a></main>`);
}

function admin(c, q) {
  const from = q.get('from') || new Date(Date.now() - 29 * 864e5).toISOString().slice(0, 10), to = q.get('to') || now().slice(0, 10);
  const range = [from, to + 'T99'];
  const count = n => one('SELECT COUNT(DISTINCT sid) c FROM events WHERE name=? AND at BETWEEN ? AND ?', n, ...range).c;
  const m = one(`SELECT COUNT(*) leads, COUNT(paid_at) paid, COUNT(delivered_at) delivered, SUM(status='cancelled') cancelled, SUM(status='reported') pending, COALESCE(SUM(CASE WHEN status!='cancelled' THEN verified END),0) revenue FROM orders WHERE created BETWEEN ? AND ?`, ...range);
  const visitors = count('view'), pct = (a, b) => b ? (a / b * 100).toFixed(1) + '%' : '0%';
  const funnel = [['Visitors', visitors], ['Purchase clicks', count('cta')], ['Checkout completed', count('lead')], ['Payment page', count('payment_view')], ['Account copied', count('copy')], ['WhatsApp clicked', count('whatsapp')], ['Reported paid', count('reported')], ['Confirmed (verified)', m.paid], ['Delivered (verified)', m.delivered]];
  const s = q.get('s') || '', f = q.get('f') || '', like = `%${s}%`;
  const sort = { new: 'created DESC', old: 'created', amount: 'price DESC' }[q.get('sort')] || 'created DESC';
  const rows = all(`SELECT * FROM orders WHERE (name||email||phone||ref) LIKE ? AND (?='' OR status=?) ORDER BY ${sort} LIMIT 200`, like, f, f);
  const daily = all(`SELECT d, SUM(v) v, SUM(l) l, SUM(p) p, SUM(r) r FROM (SELECT substr(at,1,10) d, COUNT(DISTINCT sid) v,0 l,0 p,0 r FROM events WHERE name='view' GROUP BY d UNION ALL SELECT substr(created,1,10),0,COUNT(*),0,0 FROM orders GROUP BY 1 UNION ALL SELECT substr(paid_at,1,10),0,0,COUNT(*),SUM(verified) FROM orders WHERE paid_at IS NOT NULL AND status!='cancelled' GROUP BY 1) WHERE d BETWEEN ? AND ? GROUP BY d ORDER BY d DESC`, from, to);
  const table = (h, r) => `<div class="scroll"><table><tr>${h.map(x => `<th>${x}</th>`).join('')}</tr>${r.map(x => `<tr>${x.map(y => `<td>${y}</td>`).join('')}</tr>`).join('') || `<tr><td colspan="${h.length}">Nothing yet</td></tr>`}</table></div>`;
  const kpis = [['Verified revenue', naira(m.revenue)], ['Average order', naira(m.paid ? Math.round(m.revenue / m.paid) : 0)], ['Leads / Pending / Cancelled', `${m.leads} / ${m.pending || 0} / ${m.cancelled || 0}`], ['Visitor to lead', pct(m.leads, visitors)], ['Lead to paid', pct(m.paid, m.leads)], ['Visitor to paid', pct(m.paid, visitors)]];
  const adminBar = `<header><div><a class="brand" href="/admin">Mr. <span>Clarity</span> · Admin</a><form method="post" action="/admin/logout" style="margin:0"><button class="btn admin-logout-btn" type="submit">Log out</button></form></div></header>`;
  const pwMsg = q.get('pw') === 'updated' ? '<p role="status" style="background:#f4fce3;border:1px solid #d8f5a2;color:#2b5400;padding:12px 14px;border-radius:10px;font-weight:600">Password updated. All older sessions were signed out.</p>'
    : q.get('pw') === 'sent' ? '<p role="status" style="background:#f4fce3;border:1px solid #d8f5a2;color:#2b5400;padding:12px 14px;border-radius:10px;font-weight:600">A 15-minute password reset link has been sent to your Gmail inbox.</p>'
    : q.get('pw') === 'gmail_missing' ? '<p role="alert" style="background:#fef2f2;border:1px solid #fecaca;color:#b91c1c;padding:12px 14px;border-radius:10px;font-weight:600">Gmail reset is not configured yet. Add GMAIL_USER and GMAIL_APP_PASSWORD in your environment variables and redeploy.</p>'
    : q.get('pw') === 'send_fail' ? '<p role="alert" style="background:#fef2f2;border:1px solid #fecaca;color:#b91c1c;padding:12px 14px;border-radius:10px;font-weight:600">Could not send email via Gmail. Double-check your GMAIL_USER and 16-character App Password.</p>'
    : q.get('pw') === 'bad_current' ? '<p role="alert" style="background:#fef2f2;border:1px solid #fecaca;color:#b91c1c;padding:12px 14px;border-radius:10px;font-weight:600">Current password is incorrect.</p>'
    : q.get('pw') === 'bad_new' ? '<p role="alert" style="background:#fef2f2;border:1px solid #fecaca;color:#b91c1c;padding:12px 14px;border-radius:10px;font-weight:600">New passwords must match and be at least 8 characters long.</p>'
    : '';
  const gmailCfg = getGmailConfig();
  const gmailStatus = gmailCfg.ok
    ? `<p style="background:#f4fce3;border:1px solid #d8f5a2;color:#2b5400;padding:10px 14px;border-radius:8px;font-size:14px;font-weight:600">Gmail reset emails are active for ${esc(gmailCfg.user)}.</p>`
    : `<div style="background:#fff8db;border:1px solid #f5d96a;color:#5c4400;padding:12px 14px;border-radius:8px;font-size:14px;line-height:1.55"><strong>Gmail reset not connected yet.</strong> To enable password reset links to your Gmail:<ol style="margin:8px 0 0;padding-left:18px"><li>Open your Google Account &rarr; <b>Security</b> &rarr; turn on <b>2-Step Verification</b>.</li><li>Search for <b>App passwords</b>, create one for this site, and copy the 16-character code.</li><li>In your hosting Environment Variables (e.g. Vercel), add <b>GMAIL_USER</b> (your Gmail address) and <b>GMAIL_APP_PASSWORD</b> (the 16-character code), then redeploy.</li></ol></div>`;
  const vercelNote = isVercel ? '<p class="small" style="margin:10px 0 0">Note: On Vercel, temporary storage resets on cold starts. After resetting your password, also update <b>ADMIN_PASSWORD</b> in Vercel Environment Variables to keep it permanent.</p>' : '';
  return page('Admin', `${adminBar}<main class="admin-main"><div class="admin-hdr"><h2>Dashboard</h2><a href="/" class="small" style="font-weight:600;text-decoration:underline">View landing page</a></div>${pwMsg}
<div class="kpi-grid">${kpis.map(([l, v]) => `<div class="kpi-card"><span>${l}</span><strong>${v}</strong></div>`).join('')}</div>
<div class="admin-panel"><h3>Filter Orders &amp; Stats</h3><form class="grid"><label>From<input type="date" name="from" value="${esc(from)}"></label><label>To<input type="date" name="to" value="${esc(to)}"></label><label>Search<input name="s" placeholder="Name, email, phone, ref" value="${esc(s)}"></label><label>Status<select name="f"><option value="">All</option>${['new', 'payment_viewed', 'whatsapp_clicked', 'reported', 'review', 'confirmed', 'delivered', 'cancelled'].map(x => `<option ${x === f ? 'selected' : ''}>${x}</option>`).join('')}</select></label><label>Sort<select name="sort"><option value="new"${q.get('sort') === 'new' ? ' selected' : ''}>Newest</option><option value="old"${q.get('sort') === 'old' ? ' selected' : ''}>Oldest</option><option value="amount"${q.get('sort') === 'amount' ? ' selected' : ''}>Amount</option></select></label><div style="display:flex;align-items:flex-end"><button class="btn btn-full" style="margin-bottom:16px">Apply</button></div></form></div>
<div class="admin-panel"><h3>Funnel</h3>${funnel.map(([n, v]) => `<div class="funnel-row"><div class="funnel-label"><span>${n}</span><span>${v}</span></div><div class="funnel-track"><div class="funnel-fill" style="width:${Math.min(100, v / (visitors || 1) * 100)}%"></div></div></div>`).join('')}</div>
<div class="admin-panel"><h3>Orders (${rows.length})</h3><p class="small" style="margin:0 0 10px">Swipe sideways on smaller screens to see all columns.</p>${table(['Order', 'Name', 'Email', 'Phone', 'Price', 'Status', 'Source', 'Form filled (Lagos)', 'Last activity'], rows.map(o => [`<a href="/admin/order/${o.token}" style="font-weight:700;text-decoration:underline">${o.ref}</a>`, esc(o.name), esc(o.email), o.phone, naira(o.price), o.status, esc(o.source), when(o.created), when(o.updated)]))}</div>
<div class="admin-panel"><h3>Button clicks by section</h3>${table(['Section', 'Visitors'], all(`SELECT token, COUNT(DISTINCT sid) c FROM events WHERE name='cta' AND at BETWEEN ? AND ? GROUP BY token ORDER BY c DESC`, ...range).map(r => [esc(r.token), r.c]))}</div>
<div class="admin-panel"><h3>Daily (UTC)</h3>${table(['Date', 'Visitors', 'Leads', 'Sales', 'Revenue'], daily.map(r => [r.d, r.v, r.l, r.p, naira(r.r)]))}</div>
<div class="admin-panel"><h3>Settings</h3><form method="post" action="/admin/settings" class="grid">${Object.keys(defaults).map(k => `<label>${k}${k === 'deadline' ? ' (e.g. 2027-01-15T23:59+01:00)' : k === 'offer' ? ' (on/off)' : ''}<input name="${k}" value="${esc(c[k])}"></label>`).join('')}<div style="display:flex;align-items:flex-end"><button class="btn btn-full" style="margin-bottom:16px" onclick="return confirm('Save settings?')">Save settings</button></div></form></div>
<div class="admin-panel" id="security"><h3>Password &amp; Gmail Reset</h3>${gmailStatus}${vercelNote}<form method="post" action="/admin/send-reset" style="margin:14px 0"><button class="btn" type="submit"${gmailCfg.ok ? '' : ' disabled style="opacity:.55;cursor:not-allowed"'}>Send password reset link to my Gmail</button></form><hr style="border:0;border-top:1px solid #ececec;margin:18px 0"><h4 style="margin:0 0 12px;font-family:Montserrat,sans-serif">Change password now</h4><form method="post" action="/admin/change-password" class="grid"><label>Current password<input type="password" name="current_password" autocomplete="current-password" required></label><label>New password (8+ chars)<input type="password" name="new_password" autocomplete="new-password" minlength="8" required></label><label>Confirm new password<input type="password" name="confirm_password" autocomplete="new-password" minlength="8" required></label><div style="display:flex;align-items:flex-end"><button class="btn btn-full" style="margin-bottom:16px" type="submit">Update password</button></div></form></div></main>`, false, '', false);
}
function orderPage(o) {
  const wa = `https://wa.me/${o.phone}?text=${encodeURIComponent(`Hello ${o.name},\n\nThank you for purchasing ${TITLE.toUpperCase()}.\n${o.paid_at ? 'Your payment has been confirmed.\nYour ebook is ready for delivery.' : 'We are checking your payment.'}\nThank you for supporting Mr. Clarity.`)}`;
  const timeline = all('SELECT name, at FROM events WHERE token=? ORDER BY at', o.token);
  const adminBar = `<header><div><a class="brand" href="/admin">Mr. <span>Clarity</span> · Admin</a><form method="post" action="/admin/logout" style="margin:0"><button class="btn admin-logout-btn" type="submit">Log out</button></form></div></header>`;
  return page('Order ' + o.ref, `${adminBar}<main class="admin-main" style="max-width:720px"><div class="admin-hdr"><h2>Order ${o.ref}</h2><a href="/admin" class="small" style="font-weight:700;text-decoration:underline">&larr; Back to dashboard</a></div>
<div class="admin-meta"><strong>${esc(o.name)}</strong><br>${esc(o.email)}<br>+${o.phone}<br>Amount: <b>${naira(o.price)}</b> &middot; Status: <b>${esc(o.status)}</b><br>Form filled: ${when(o.created)}<br>Paid: ${o.paid_at || 'no'}<br>Delivered: ${o.delivered_at || 'no'}</div>
<div class="admin-actions"><a class="btn btn-wa" href="${wa}" target="_blank" rel="noopener">WhatsApp customer</a><a class="btn" href="mailto:${esc(o.email)}">Email customer</a></div>
<div class="admin-panel"><h3>Update Order</h3><form method="post" onsubmit="return confirm('Apply this change?')"><label>Action<select name="action"><option value="">Save note only</option><option value="confirmed">Mark payment confirmed</option><option value="delivered">Mark delivered</option><option value="review">Flag for review</option><option value="cancelled">Cancel</option></select></label><label>Amount received (for confirmation)<input type="number" name="amount" value="${o.verified || o.price}"></label><label>Transaction reference<input name="txref" value="${esc(o.txref)}"></label><label>Internal notes<textarea name="notes" rows="4">${esc(o.notes)}</textarea></label><button class="btn btn-full">Save changes</button></form></div>
<div class="admin-panel"><h3>Timeline</h3><ul style="margin:0;padding-left:20px">${timeline.map(e => `<li>${e.at.slice(0, 16)} ${e.name}</li>`).join('') || '<li>No events yet</li>'}</ul></div></main>`, false, '', false);
}

const hits = new Map();
const limited = (key, max) => { const t = Date.now(), a = (hits.get(key) || []).filter(x => t - x < 9e5); a.push(t); hits.set(key, a); return a.length > max; };
const body = req => {
  if (req.body !== undefined) {
    if (req.body instanceof URLSearchParams) return Promise.resolve(req.body);
    if (typeof req.body === 'string' || Buffer.isBuffer(req.body)) return Promise.resolve(new URLSearchParams(req.body.toString()));
    if (req.body && typeof req.body === 'object') return Promise.resolve(new URLSearchParams(Object.entries(req.body).map(([k, v]) => [k, String(v ?? '')])));
  }
  return new Promise((ok, no) => { let d = ''; req.on('data', x => { d += x; if (d.length > 2e4) { req.destroy(); no(Error('Too large')); } }); req.on('end', () => ok(new URLSearchParams(d))); req.on('error', no); });
};

const readAsset = name => {
  const pub = path.join(__dirname, 'public', name);
  return fs.readFileSync(fs.existsSync(pub) ? pub : path.join(__dirname, name));
};

async function handler(req, res) {
  try {
    const baseUrl = siteUrl(req);
    const url = new URL(req.url, baseUrl || 'http://x'), p = url.pathname, post = req.method === 'POST', c = cfg();
    const jar = Object.fromEntries((req.headers.cookie || '').split(';').map(x => x.trim()).filter(Boolean).map(x => { const i = x.indexOf('='); return i < 0 ? [x, ''] : [x.slice(0, i).trim(), x.slice(i + 1).trim()]; }));
    const proto = (req.headers['x-forwarded-proto'] || '').split(',')[0].trim().toLowerCase();
    const isHttps = isVercel || proto === 'https' || Boolean(req.socket?.encrypted);
    const sameSite = isVercel ? 'SameSite=Lax; Secure' : isHttps ? 'SameSite=None; Secure; Partitioned' : 'SameSite=Lax';
    const cookies = [];
    const cookie = (k, v, maxAge) => { cookies.push(`${k}=${v}; Path=/; HttpOnly; ${sameSite}; Max-Age=${maxAge ?? (k === 'admin' ? 28800 : 2592000)}`); res.setHeader('Set-Cookie', cookies); };
    const sid = /^[a-f0-9]{16}$/.test(jar.sid) ? jar.sid : rand(8); if (sid !== jar.sid) cookie('sid', sid);
    const utm = ['source', 'medium', 'campaign', 'content', 'term'].map(k => url.searchParams.get('utm_' + k)).filter(Boolean).join('/').slice(0, 150);
    if (utm) cookie('src', encodeURIComponent(utm));
    const source = utm || decodeURIComponent(jar.src || '') || 'direct';
    const log = (name, token = '') => run('INSERT INTO events VALUES(?,?,?,?,?)', sid, name, token, source, now());
    const send = (html, code = 200, type = 'text/html; charset=utf-8', extraHeaders = {}) => { res.writeHead(code, { 'Content-Type': type, 'X-Content-Type-Options': 'nosniff', 'Referrer-Policy': 'same-origin', ...(cookies.length ? { 'Set-Cookie': cookies } : {}), ...extraHeaders }); res.end(html); };
    const sendAdmin = (html, code = 200) => send(html, code, 'text/html; charset=utf-8', { 'Cache-Control': 'no-store, no-cache, must-revalidate, private', 'Pragma': 'no-cache', 'X-Robots-Tag': 'noindex, nofollow, noarchive' });
    const go = to => { res.writeHead(303, { Location: to, 'Cache-Control': 'no-store', ...(cookies.length ? { 'Set-Cookie': cookies } : {}) }); res.end(); };
    const find = t => one('SELECT * FROM orders WHERE token=?', t || '');
    const move = (o, st, from) => { if (from.includes(o.status)) run('UPDATE orders SET status=?, updated=? WHERE token=?', st, now(), o.token); };
    if (post && req.headers.origin) {
      let originHost = '';
      try { originHost = new URL(req.headers.origin).host.toLowerCase(); } catch {}
      const allowedHosts = new Set([
        ...(req.headers['x-forwarded-host'] || '').split(',').map(h => h.trim().toLowerCase()),
        String(req.headers.host || '').trim().toLowerCase(),
      ].filter(Boolean));
      try { if (baseUrl) allowedHosts.add(new URL(baseUrl).host.toLowerCase()); } catch {}
      if (!originHost || !allowedHosts.has(originHost)) return send('Forbidden', 403);
    }
    const ip = (req.headers['x-forwarded-for'] || '').split(',')[0].trim() || req.socket?.remoteAddress || 'unknown';

    if (p === '/') { log('view'); return send(landing(c, baseUrl)); }
    if (p === '/author.jpg') return send(readAsset('author.jpg'), 200, 'image/jpeg');
    if (p === '/cover.png') return send(readAsset('cover.png'), 200, 'image/png');
    if (p === '/robots.txt') return send('User-agent: *\nDisallow: /admin\nDisallow: /payment\nDisallow: /order-status\nSitemap: ' + baseUrl + '/sitemap.xml', 200, 'text/plain');
    if (p === '/sitemap.xml') return send(`<?xml version="1.0"?><urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9"><url><loc>${esc(baseUrl)}/</loc></url></urlset>`, 200, 'application/xml');
    if (p === '/privacy') return send(page('Privacy policy', '<main class="narrow"><h2>Privacy policy</h2><p>We collect your name, email, WhatsApp number, order details and basic first-party visit data (cookies and campaign tags) to process orders, deliver the ebook, support you and improve this site. Only the seller and authorised administrators can access it. It is protected by restricted login. We do not sell it or share it for unrelated marketing. To correct or delete your data, or to contact the seller, use the WhatsApp support link.</p></main>'));
    if (p === '/terms') return send(page('Terms of purchase', '<main class="narrow"><h2>Terms of purchase</h2><p>This is a 55-page PDF ebook for your personal use. It is protected by copyright; do not resell or redistribute it. Payment is by bank transfer and checked manually. The ebook is sent by WhatsApp or email after confirmation. No earnings are guaranteed. Ask about refund eligibility before buying. For support, use the WhatsApp link.</p></main>'));
    if (p === '/event' && post) { const n = url.searchParams.get('n'), o = find(url.searchParams.get('t')); if (['form_start', 'copy', 'whatsapp'].includes(n) && !limited('e' + ip, 100)) { log(n, o?.token); if (o && n === 'whatsapp') move(o, 'whatsapp_clicked', ['new', 'payment_viewed']); } return send('', 204); }
    if (p === '/checkout') {
      let o = find(jar.order); if (o && (o.paid_at || !['new', 'payment_viewed'].includes(o.status))) o = undefined;
      if (!post) { const cta = url.searchParams.get('cta'); if (['hero', 'intro', 'tools', 'value', 'pricing', 'final', 'sticky'].includes(cta)) log('cta', cta); log('checkout_view'); return send(checkout(c, o)); }
      if (limited('c' + ip, 20)) return send('Too many attempts. Try again later.', 429);
      const f = await body(req), name = (f.get('name') || '').trim(), email = (f.get('email') || '').trim().toLowerCase(), raw = (f.get('phone') || '').replace(/[\s()-]/g, '');
      const code = (f.get('code') || f.get('tz_code') || '234').replace(/\D/g, '') || '234';
      const phone = raw.startsWith('+') ? raw.slice(1).replace(/\D/g, '') : raw.startsWith('00') ? raw.slice(2).replace(/\D/g, '') : (raw.length === 13 && raw.startsWith('234')) ? raw : code + raw.replace(/^0/, '').replace(/\D/g, '');
      if (name.length < 3 || name.length > 80 || email.length > 120 || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) || !/^\d{8,15}$/.test(phone) || (phone.startsWith('234') && phone.length !== 13)) return send(checkout(c, { name, email, phone: '' }, 'Please check your full name, email address, and WhatsApp number.'), 400);
      let token = o?.token;
      if (o) run('UPDATE orders SET name=?,email=?,phone=?,updated=? WHERE token=?', name, email, phone, now(), token);
      else {
        token = rand(16);
        const ref = 'DI-' + rand(4).toUpperCase();
        run('INSERT INTO orders(token,ref,name,email,phone,price,status,source,created,updated) VALUES(?,?,?,?,?,?,?,?,?,?)', token, ref, name, email, phone, c.price, 'new', source, now(), now());
        log('lead', token);
        cookie('oai_lead', token, 600);
        await sendCapiEvent('lead_created', { id: 'lead_' + ref, email, phone, name, customData: { type: 'customer_action' } });
      }
      cookie('order', token); return go('/payment/' + token);
    }
    let m = p.match(/^\/(payment|order-status|reported)\/([a-f0-9]{32})$/);
    if (m) {
      const o = find(m[2]); if (!o) return send('Order not found', 404);
      if (m[1] === 'reported' && post) { move(o, 'reported', ['new', 'payment_viewed', 'whatsapp_clicked']); log('reported', o.token); return go('/order-status/' + o.token); }
      if (m[1] === 'payment') {
        if (o.paid_at || o.status === 'cancelled') return go('/order-status/' + o.token);
        log('payment_view', o.token);
        move(o, 'payment_viewed', ['new']);
        const fireLead = jar.oai_lead === o.token;
        if (fireLead) cookie('oai_lead', '', 0);
        return send(payment(c, o, fireLead));
      }
      return send(status(c, o));
    }
    if (p === '/admin/forgot' || p === '/admin/forgot/') {
      run('DELETE FROM reset_tokens WHERE expires<=?', Date.now());
      let msg = '', isErr = false;
      const gmail = getGmailConfig();
      if (post) {
        if (limited('fg' + ip, 5)) return sendAdmin('Too many attempts. Wait 15 minutes.', 429);
        if (!gmail.ok) {
          isErr = true;
          msg = 'Gmail reset is not configured yet. Add GMAIL_USER and GMAIL_APP_PASSWORD (Google App Password) in your environment variables and redeploy.';
        } else {
          const f = await body(req);
          const inputEmail = (f.get('email') || '').trim().toLowerCase();
          const adminEmail = getAdminEmail();
          msg = 'If that email matches the admin account, a 15-minute password reset link has been sent to your Gmail inbox.';
          if (adminEmail && safeEqualText(inputEmail, adminEmail)) {
            const token = signResetToken(adminEmail);
            const resetLink = `${baseUrl}/admin/reset?token=${encodeURIComponent(token)}`;
            try {
              await sendGmail({ to: adminEmail, subject: 'Reset your Mr. Clarity admin password', html: resetEmailHtml(resetLink) });
            } catch (e) {
              console.warn('[Gmail Reset] Send failed:', e.message);
            }
          }
        }
      } else if (!gmail.ok) {
        isErr = true;
        msg = 'Gmail reset is not configured yet. Add GMAIL_USER and GMAIL_APP_PASSWORD (Google App Password) in your environment variables and redeploy.';
      }
      return sendAdmin(page('Reset password', `<main class="narrow"><h2>Reset admin password</h2><p class="small">Enter your admin email to receive a 15-minute reset link via Gmail.</p>${msg ? `<p role="alert" style="${isErr ? 'color:#b91c1c;background:#fef2f2;border:1px solid #fecaca' : 'color:#2b5400;background:#f4fce3;border:1px solid #d8f5a2'};font-weight:600;padding:12px 14px;border-radius:10px">${esc(msg)}</p>` : ''}<form method="post" action="/admin/forgot" class="form-card"><label for="fg-email">Admin email<input id="fg-email" type="email" name="email" autocomplete="username" autocapitalize="none" autocorrect="off" spellcheck="false" required></label><button class="btn btn-full" type="submit">Send reset link to Gmail</button><p style="text-align:center;margin:14px 0 0"><a href="/admin/login" class="small" style="font-weight:600;text-decoration:underline">&larr; Back to login</a></p></form></main>`, false, '', false));
    }
    if (p === '/admin/reset' || p === '/admin/reset/') {
      run('DELETE FROM reset_tokens WHERE expires<=?', Date.now());
      const eyeOpen = `<svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M1 12s4-8 11-8 11 8 11 8-4 8-11 8-11-8-11-8z"/><circle cx="12" cy="12" r="3"/></svg>`;
      const eyeClosed = `<svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M17.94 17.94A10.07 10.07 0 0 1 12 20c-7 0-11-8-11-8a18.45 18.45 0 0 1 5.06-5.94"/><path d="M9.9 4.24A9.12 9.12 0 0 1 12 4c7 0 11 8 11 8a18.5 18.5 0 0 1-2.16 3.19"/><path d="M14.12 14.12a3 3 0 1 1-4.24-4.24"/><line x1="1" y1="1" x2="23" y2="23"/></svg>`;
      const sendResetPage = (html, code = 200) => send(html, code, 'text/html; charset=utf-8', { 'Cache-Control': 'no-store, no-cache, must-revalidate, private', 'Pragma': 'no-cache', 'X-Robots-Tag': 'noindex, nofollow, noarchive', 'Referrer-Policy': 'no-referrer' });
      const rawToken = post ? ((await body(req))) : null;
      const token = post ? String(rawToken.get('token') || '') : String(url.searchParams.get('token') || '');
      const check = verifyResetToken(token);
      if (!check) {
        return sendResetPage(page('Link expired', `<main class="narrow"><h2>Reset link invalid or expired</h2><p class="small">This reset link has already been used or has expired after 15 minutes.</p><p><a class="btn btn-full" href="/admin/forgot">Request a new reset link</a></p><p style="text-align:center"><a href="/admin/login" class="small" style="font-weight:600;text-decoration:underline">&larr; Back to login</a></p></main>`, false, '', false), 400);
      }
      let err = '';
      if (post) {
        if (limited('rs' + ip, 10)) return sendResetPage('Too many attempts. Wait 15 minutes.', 429);
        const npw = String(rawToken.get('password') || '');
        const cpw = String(rawToken.get('confirm_password') || '');
        if (npw.length < 8) err = 'Password must be at least 8 characters long.';
        else if (!safeEqualText(npw, cpw)) err = 'Passwords do not match.';
        else {
          run('INSERT OR REPLACE INTO reset_tokens(token_hash,email,expires,used) VALUES(?,?,?,1)', check.tokenHash, check.email, check.exp);
          updateAdminPassword(check.email, npw);
          cookie('admin', '', 0);
          return sendResetPage(page('Password updated', `<main class="narrow"><h2>Password updated</h2><p style="background:#f4fce3;border:1px solid #d8f5a2;color:#2b5400;padding:12px 14px;border-radius:10px;font-weight:600">Your new admin password is now active. All previous sessions have been signed out.</p><p><a class="btn btn-full" href="/admin/login">Log in with new password</a></p></main>`, false, '', false));
        }
      }
      return sendResetPage(page('Choose new password', `<main class="narrow"><h2>Choose a new password</h2><p class="small">Resetting password for <b>${esc(check.email)}</b>.</p>${err ? `<p role="alert" style="color:#b91c1c;font-weight:600">${esc(err)}</p>` : ''}<form method="post" action="/admin/reset" class="form-card"><input type="hidden" name="token" value="${esc(token)}"><label for="r-pw">New password (8+ characters)<div class="pw-wrap"><input id="r-pw" type="password" name="password" autocomplete="new-password" minlength="8" required><button type="button" class="pw-toggle" data-target="r-pw" aria-label="Show password" aria-pressed="false">${eyeClosed}</button></div></label><label for="r-cpw">Confirm new password<div class="pw-wrap"><input id="r-cpw" type="password" name="confirm_password" autocomplete="new-password" minlength="8" required><button type="button" class="pw-toggle" data-target="r-cpw" aria-label="Show password" aria-pressed="false">${eyeClosed}</button></div></label><button class="btn btn-full" type="submit">Save new password</button></form></main><script>(function(){var open=${JSON.stringify(eyeOpen).replace(/</g, '\\u003c')},closed=${JSON.stringify(eyeClosed).replace(/</g, '\\u003c')};document.querySelectorAll('.pw-toggle').forEach(function(btn){btn.addEventListener('click',function(){var inp=document.getElementById(btn.dataset.target);if(!inp)return;var show=inp.type==='password';inp.type=show?'text':'password';btn.innerHTML=show?open:closed;btn.setAttribute('aria-label',show?'Hide password':'Show password');btn.setAttribute('aria-pressed',show?'true':'false');inp.focus({preventScroll:true})})})})();</script>`, false, '', false));
    }
    if (p === '/admin/login' || p === '/admin/login/') {
      let err = '';
      run('DELETE FROM sessions WHERE expires<=?', Date.now());
      const hasAdmin = getEnvAdmin().ok || Boolean(one('SELECT 1 FROM admins'));
      if (post) {
        if (limited('l' + ip, 8)) return sendAdmin('Too many attempts. Wait 15 minutes.', 429);
        if (!hasAdmin) {
          err = 'Admin account is not configured yet. Set ADMIN_EMAIL and ADMIN_PASSWORD (8+ characters) on the server.';
        } else {
          const f = await body(req);
          const email = (f.get('email') || '').trim().toLowerCase();
          const pw = f.get('password') || '';
          if (verifyAdminCredentials(email, pw)) {
            const signed = signAdminToken(email);
            cookie('admin', signed, Math.floor(SESSION_TTL_MS / 1000));
            return go('/admin');
          }
          err = 'Wrong email or password.';
        }
      } else if (!hasAdmin) {
        err = 'Admin account is not configured yet. Set ADMIN_EMAIL and ADMIN_PASSWORD (8+ characters) on the server.';
      }
      const eyeOpen = `<svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M1 12s4-8 11-8 11 8 11 8-4 8-11 8-11-8-11-8z"/><circle cx="12" cy="12" r="3"/></svg>`;
      const eyeClosed = `<svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M17.94 17.94A10.07 10.07 0 0 1 12 20c-7 0-11-8-11-8a18.45 18.45 0 0 1 5.06-5.94"/><path d="M9.9 4.24A9.12 9.12 0 0 1 12 4c7 0 11 8 11 8a18.5 18.5 0 0 1-2.16 3.19"/><path d="M14.12 14.12a3 3 0 1 1-4.24-4.24"/><line x1="1" y1="1" x2="23" y2="23"/></svg>`;
      return sendAdmin(page('Admin login', `<main class="narrow"><h2>Admin login</h2><p role="alert" style="color:#b91c1c;font-weight:600">${esc(err)}</p><form method="post" action="/admin/login" class="form-card"><label for="a-email">Email<input id="a-email" type="email" name="email" autocomplete="username" autocapitalize="none" autocorrect="off" spellcheck="false" required></label><label for="a-pw">Password<div class="pw-wrap"><input id="a-pw" type="password" name="password" autocomplete="current-password" required><button type="button" class="pw-toggle" id="pw-toggle" aria-label="Show password" aria-pressed="false">${eyeClosed}</button></div></label><button class="btn btn-full" type="submit">Log in</button><p style="text-align:center;margin:14px 0 0"><a href="/admin/forgot" class="small" style="font-weight:600;text-decoration:underline">Forgot password? Reset via Gmail</a></p></form></main><script>(function(){var inp=document.getElementById('a-pw'),btn=document.getElementById('pw-toggle'),open=${JSON.stringify(eyeOpen).replace(/</g, '\\u003c')},closed=${JSON.stringify(eyeClosed).replace(/</g, '\\u003c')};if(!inp||!btn)return;btn.addEventListener('click',function(){var show=inp.type==='password';inp.type=show?'text':'password';btn.innerHTML=show?open:closed;btn.setAttribute('aria-label',show?'Hide password':'Show password');btn.setAttribute('aria-pressed',show?'true':'false');inp.focus({preventScroll:true})})})();</script>`, false, '', false));
    }
    if (p.startsWith('/admin')) {
      run('DELETE FROM sessions WHERE expires<=?', Date.now());
      const verified = verifyAdminToken(jar.admin || '');
      if (!verified) return post ? sendAdmin('Unauthorized', 401) : go('/admin/login');
      if (p === '/admin/logout' && post) {
        run('INSERT OR REPLACE INTO sessions VALUES(?,?)', 'rev:' + verified.nonce, verified.exp);
        cookie('admin', '', 0);
        return go('/admin/login');
      }
      if (p === '/admin/send-reset' && post) {
        if (limited('sr' + verified.email, 3)) return sendAdmin('Too many reset emails sent. Wait 15 minutes.', 429);
        const gmail = getGmailConfig();
        if (!gmail.ok) return go('/admin?pw=gmail_missing#security');
        const token = signResetToken(verified.email);
        const resetLink = `${baseUrl}/admin/reset?token=${encodeURIComponent(token)}`;
        try {
          await sendGmail({ to: verified.email, subject: 'Reset your Mr. Clarity admin password', html: resetEmailHtml(resetLink) });
          return go('/admin?pw=sent#security');
        } catch (e) {
          console.warn('[Gmail Reset] Send failed:', e.message);
          return go('/admin?pw=send_fail#security');
        }
      }
      if (p === '/admin/change-password' && post) {
        const f = await body(req);
        const cur = String(f.get('current_password') || '');
        const npw = String(f.get('new_password') || '');
        const cpw = String(f.get('confirm_password') || '');
        if (!verifyAdminCredentials(verified.email, cur)) return go('/admin?pw=bad_current#security');
        if (npw.length < 8 || !safeEqualText(npw, cpw)) return go('/admin?pw=bad_new#security');
        updateAdminPassword(verified.email, npw);
        cookie('admin', signAdminToken(verified.email), Math.floor(SESSION_TTL_MS / 1000));
        return go('/admin?pw=updated#security');
      }
      if (p === '/admin/settings' && post) { const f = await body(req); for (const k of Object.keys(defaults)) if (f.has(k)) { const v = f.get(k).trim(); if (['regular', 'promo'].includes(k) && !(Number.isInteger(+v) && +v > 0)) continue; if (k === 'deadline' && v && isNaN(Date.parse(v))) continue; run('UPDATE settings SET v=? WHERE k=?', v, k); } return go('/admin'); }
      if ((m = p.match(/^\/admin\/order\/([a-f0-9]{32})$/))) {
        const o = find(m[1]); if (!o) return sendAdmin('Not found', 404);
        if (!post) return sendAdmin(orderPage(o));
        const f = await body(req), a = f.get('action'), t = now();
        const notes = String(f.get('notes') || '').slice(0, 2000);
        const txref = String(f.get('txref') || '').slice(0, 120);
        run('UPDATE orders SET notes=?,txref=?,updated=? WHERE token=?', notes, txref, t, o.token);
        const set = (sql, ...v) => { run(`UPDATE orders SET ${sql} WHERE token=?`, ...v, o.token); log(a, o.token); };
        const amt = Math.round(Number(f.get('amount')));
        if (a === 'confirmed' && !o.paid_at && Number.isFinite(amt) && amt > 0) {
          set("status='confirmed',paid_at=?,verified=?", t, amt);
          await sendCapiEvent('order_created', { id: 'order_' + o.ref, email: o.email, phone: o.phone, name: o.name, customData: { value: amt, currency: 'NGN' } });
        }
        if (a === 'delivered' && o.paid_at && o.status !== 'cancelled') set("status='delivered',delivered_at=?", t);
        if (['review', 'cancelled'].includes(a)) set('status=?', a);
        return go(p);
      }
      if (p === '/admin') return sendAdmin(admin(c, url.searchParams));
      return sendAdmin('Not found', 404);
    }
    send('Page not found', 404);
  } catch (e) { console.error(e); if (!res.headersSent) res.writeHead(500); res.end('Something went wrong. Please try again.'); }
}

module.exports = handler;

if (require.main === module) {
  const port = Number(process.env.PORT) || 3000;
  http.createServer(handler).listen(port, '0.0.0.0', () => console.log('Running on port ' + port));
}
