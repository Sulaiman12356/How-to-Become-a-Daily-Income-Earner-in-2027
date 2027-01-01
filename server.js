// Needs Node 22.13+ (built-in SQLite). No npm packages.
const http = require('node:http'), fs = require('node:fs'), path = require('node:path'), crypto = require('node:crypto');
const { DatabaseSync } = require('node:sqlite');
const isVercel = Boolean(process.env.VERCEL);
const dbFile = process.env.DB_FILE || (isVercel ? path.join('/tmp', 'data.db') : path.join(__dirname, 'data.db'));
const db = new DatabaseSync(dbFile);
db.exec(`
CREATE TABLE IF NOT EXISTS settings(k TEXT PRIMARY KEY, v TEXT);
CREATE TABLE IF NOT EXISTS admins(email TEXT PRIMARY KEY, salt TEXT, hash TEXT);
CREATE TABLE IF NOT EXISTS sessions(id TEXT PRIMARY KEY, expires INTEGER);
CREATE TABLE IF NOT EXISTS orders(token TEXT PRIMARY KEY, ref TEXT UNIQUE, name TEXT, email TEXT, phone TEXT, price INTEGER, status TEXT, source TEXT, verified INTEGER, txref TEXT, paid_at TEXT, delivered_at TEXT, notes TEXT DEFAULT '', created TEXT, updated TEXT);
CREATE TABLE IF NOT EXISTS events(sid TEXT, name TEXT, token TEXT, source TEXT, at TEXT);
CREATE INDEX IF NOT EXISTS ev ON events(at,name);`);
const defaults = { regular: '12500', promo: '2000', offer: 'on', deadline: '', bank: 'OPay', account: '8120525609', holder: 'Onifade Sulaiman Ipesola', whatsapp: '2348051780169' };
for (const [k, v] of Object.entries(defaults)) db.prepare('INSERT OR IGNORE INTO settings VALUES(?,?)').run(k, v);
const run = (q, ...a) => db.prepare(q).run(...a), one = (q, ...a) => db.prepare(q).get(...a), all = (q, ...a) => db.prepare(q).all(...a);
const scrypt = (p, s) => crypto.scryptSync(p, s, 64).toString('hex'), rand = n => crypto.randomBytes(n).toString('hex');
const { ADMIN_EMAIL: envAdminEmail, ADMIN_PASSWORD: envAdminPassword } = process.env;
if (envAdminEmail && envAdminPassword && envAdminPassword.length >= 10) {
  const emailLower = envAdminEmail.trim().toLowerCase();
  const existing = one('SELECT email, salt, hash FROM admins WHERE email=?', emailLower);
  if (!existing) {
    const s = rand(16);
    run('INSERT INTO admins VALUES(?,?,?)', emailLower, s, scrypt(envAdminPassword, s));
  }
} else if (!one('SELECT 1 FROM admins')) {
  console.warn('No admin yet: set ADMIN_EMAIL and ADMIN_PASSWORD (10+ characters) and restart.');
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
footer{background:#101010;color:#d0d0d0!important;padding:34px 20px;border-top:1px solid #242424}
footer a{color:#ffd600;text-decoration:none}
footer a:hover{text-decoration:underline}
.sticky{display:none}
@media(max-width:720px){
  section{padding:52px 18px}
  .hero{padding:40px 10px 44px}
  .btn{width:100%}
  .nav-links .hide-sm{display:none}
  .offer{padding:26px 20px}
  .sticky{display:block;position:fixed;left:0;right:0;bottom:0;background:#101010;padding:10px 14px;border-top:2px solid #ffd600;z-index:35;transform:translateY(110%);transition:transform .25s ease;box-shadow:0 -8px 24px #00000040}
  .sticky.show{transform:translateY(0)}
  body.has-sticky footer{padding-bottom:88px}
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
<footer class="small" style="text-align:center;padding:30px">© ${new Date().getFullYear()} Onifade Sulaiman · <a href="/privacy">Privacy</a> · <a href="/terms">Terms</a> · <a href="https://wa.me/${esc(cfg().whatsapp)}">Support</a>${index ? `<a href="/admin" rel="nofollow" aria-label="Admin login" title="Admin" style="display:inline-flex;vertical-align:middle;margin-left:10px;opacity:0.28;color:#fff;transition:opacity .2s" onmouseover="this.style.opacity=0.8" onmouseout="this.style.opacity=0.28" onfocus="this.style.opacity=0.8" onblur="this.style.opacity=0.28"><svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="5" y="11" width="14" height="10" rx="2"/><path d="M8 11V7a4 4 0 0 1 8 0v4"/></svg></a>` : ''}</footer></body></html>`;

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
  const hero = `<section class="hero"><div><span class="hero-kicker">Practical Guide · Digital Ebook</span><h1>How long will you keep <mark>waiting for money</mark> to enter your account?</h1><h3>Learn how to become a <mark>daily income earner</mark> in 2027.</h3><p class="hero-body">The practical guide to earning every single day. Learn to spot problems people pay to solve, bring in real customers, and keep track of your money. Written in plain English with everyday Nigerian examples.</p><div class="hero-cover-wrap">${cover}</div></div></section>`;
  const highlights = `<div class="highlights"><div><div><strong>55 Pages</strong><span>Short, practical, straight to the point</span></div><div><strong>10 Chapters</strong><span>Plain English, no big grammar</span></div><div><strong>30-Day Plan</strong><span>Clear daily steps to follow</span></div><div><strong>Trackers Included</strong><span>Worksheets & money sheets</span></div></div></div>`;
  const steps = sec('How to get your copy in 3 simple steps', `<div class="grid">${[
    ['1', 'Fill 3 quick fields', 'Just your name, email and WhatsApp number. Takes less than 20 seconds.'],
    ['2', 'Pay by OPay transfer', 'Transfer the exact amount to the account details shown on screen and save your receipt.'],
    ['3', 'Receive your PDF', 'Tap WhatsApp to send your receipt. Your 55-page ebook comes to you after confirmation.']
  ].map(([n, h, t]) => `<div class="step-card"><span class="step-num">${n}</span><h3>${h}</h3><p>${t}</p></div>`).join('')}</div>`, 'alt', 'Simple Delivery', 'how');
  const pain = sec('Let us be honest. Being broke is not a comfortable lifestyle.', cards([
    ['Waiting for month end', 'Your balance says the week will be long. Your salary says "not yet".'],
    ['Asking again', 'Every basic expense means another message to a parent, relative or friend.'],
    ['Watching others', 'Hours of scrolling other people\'s wins, with nothing earned from your own phone.'],
    ['Ideas, no direction', 'You have five business ideas and have started none.'],
    ['Posting, not selling', 'Your WhatsApp status is busy. Your sales are quiet.'],
    ['Working, not moving', 'You work hard, the money comes, and by next week it has gone.']
  ], 'pain') + '<p class="lead-copy" style="margin-top:26px">You may not need another motivational speech. You need clarity, practical knowledge, a workable plan and consistent action.</p>', '', 'The Reality');
  const waiting = sec('What will another 90 days of doing nothing cost you?', `<div class="grid">${[
    ['After 30 days', 'Still consuming information without testing one practical opportunity.'],
    ['After 90 days', 'Possibly still depending on the same unreliable source of money.'],
    ['After 365 days', 'Perhaps asking the same money questions, with no practical skill or system built.']
  ].map(([l, t]) => `<div class="card time-card"><span class="label">${l}</span><p>${t}</p></div>`).join('')}</div><p class="lead-copy" style="margin-top:24px">Money pressures are real, and progress depends on your action and circumstances. A book cannot do the work, but it can help you decide what to do next.</p>`, 'alt', 'Think Ahead');
  const stuck = sec('The problem is not always that you are lazy.', `<div class="stuck-grid">${[
    'You watch endless videos and never act.',
    'You jump from idea to idea.',
    'You copy trending businesses without checking demand.',
    'You buy courses and do not practise.',
    'You wait for capital before looking for opportunities.',
    'You post products without knowing what customers need.',
    'You chase many income streams before one is stable.'
  ].map((t, i) => `<div class="stuck-item"><b>0${i + 1}</b><span>${t}</span></div>`).join('')}</div><p class="lead-copy">Information you do not apply rarely pays. This book puts these issues in clear order.</p>`, '', 'The Real Bottleneck');
  const intro = sec(`Introducing ${TITLE}`, `<div class="grid-2"><div>${cover}</div><div><p class="lead-copy">For anyone tired of money confusion. Earning is not only about working harder. It is about solving problems, creating value, building skills, attracting customers, managing money and repeating what works.</p>${ul('Nigerian examples and practical stories|Written in simple, plain English|Real business opportunities and money calculations|Action steps, worksheets and daily challenges')}<div style="margin-top:22px">${btn('YES, I WANT THE BOOK', 'intro')}</div></div></div>`, 'alt', 'The Solution');
  const learn = sec('What you will learn inside', cards([
    ['You do not know what to sell', 'Find problems people will pay to solve, so you can choose a product or service.'],
    ['You think you need big capital', 'Explore options needing little or no money, and pick one that fits your resources.'],
    ['You have skills but no customers', 'Position your skill and shape an offer that helps you find paying customers.'],
    ['You sell but stay broke', 'Understand revenue, profit, expenses and cash flow, and protect your capital.'],
    ['Your phone takes your time', 'Turn your smartphone into a working business tool.'],
    ['You start and stop', 'Build a routine and work through a 30-day action plan.']
  ]), '', 'Key Takeaways');
  const inside = sec('A look inside all 10 chapters', CHAPTERS.map(([t, d], i) => `<details><summary><span><span class="ch-num">Chapter ${i + 1}</span>${t}</span></summary><p>${d}</p></details>`).join(''), 'alt', 'Table of Contents', 'inside');
  const tools = sec('Practical tools included in the PDF', `<div class="grid">${[
    ['Action Plan', '30-Day Daily Income Roadmap', 'Structured daily steps that help you move from learning to taking real action.'],
    ['Worksheets', 'Opportunity Discovery Sheets', 'Evaluate problems, demand and starting costs before spending money on any idea.'],
    ['Trackers', 'Income & Expense Trackers', 'Simple tables to separate sales, profit, costs and savings clearly.'],
    ['Exercises', 'Customer & Offer Checklists', 'Practical prompts to refine what you offer and reach paying customers consistently.']
  ].map(([tag, h, t]) => `<div class="tool-card"><span class="tag">${tag}</span><h3>${h}</h3><p>${t}</p></div>`).join('')}</div><div style="margin-top:28px;text-align:center">${btn('GET THE COMPLETE GUIDE & TOOLS', 'tools')}</div>`, 'dark', 'Bonus Tools');
  const value = sec(`Why it is worth your ${naira(c.price)}`, `<p class="lead-copy">Think about everyday spending that disappears in hours versus a practical reference you can keep returning to while you build.</p><div class="scroll"><table class="compare"><thead><tr><th>Typical Everyday Spending</th><th class="hl">${TITLE}</th></tr></thead><tbody><tr><td>Extra data bundle, snacks or a night out</td><td><strong>55-page practical PDF you keep for life</strong></td></tr><tr><td>Gone in hours or a single day</td><td>Return to worksheets and checklists anytime</td></tr><tr><td>Does not help you pick what to sell or track cash</td><td>10 structured chapters + 30-day action plan</td></tr><tr><td>Costs about the same or more</td><td><strong>One-time ${naira(c.price)}</strong> (no subscription)</td></tr></tbody></table></div><p class="small" style="margin-top:12px">Note: This ebook is an educational resource and does not guarantee any financial return.</p><div style="margin-top:20px">${btn(`GET MY COPY FOR ${naira(c.price)}`, 'value')}</div>`, '', 'Value Breakdown');
  const who = sec('Is this book right for you?', `<div class="grid"><div class="card for-card for-yes"><h3>This book is for you if</h3>${ul('You want consistent income|You are willing to learn and act|You have little starting capital|You have a skill and need customers|You want to manage earnings better|You want more financial independence|You are ready to start small and improve')}</div><div class="card for-card for-no"><h3>It is NOT for you if</h3>${ul('You expect overnight wealth|You want money without giving value|You want illegal or deceptive methods|You expect the author to do the work|You will not apply what you read', 'x-list')}</div></div>`, 'alt', 'Right Fit');
  const author = sec('Meet the author: Onifade Sulaiman (Mr. Clarity)', `<div class="grid-2"><div style="max-width:380px;margin:0 auto;width:100%"><img class="shot" src="/author.jpg" alt="Onifade Sulaiman (Mr. Clarity)"></div><div><p class="lead-copy">Onifade Sulaiman is a Computer Science student at Olabisi Onabanjo University, a digital entrepreneur, digital marketing strategist, digital skills mentor and founder of Clarity Digital Academy.</p><p>His experience covers branding, digital marketing, social media management, advertising and AI-assisted digital solutions. He cares about helping young people find clarity in academics, careers, enterprise and personal growth.</p><p><b>"Still learning. Still building. Still becoming."</b></p><div class="author-tags"><span>Computer Science (OOU)</span><span>Digital Marketing Strategist</span><span>Founder, Clarity Digital Academy</span></div></div></div>`, '', 'About the Author', 'author');
  const proof = sec('What you can check before buying', `<div class="card" style="max-width:760px"><p style="margin:0">You get ten complete chapters, a 30-day action plan, worksheets and trackers across 55 pages, exactly as listed above. <b>No fake screenshots or made-up reviews.</b> Reader feedback will only go up here after real buyers send theirs.</p></div>`, 'alt', 'Honesty First');
  const pricing = `<section id="offer"><div class="offer narrow" style="margin:0 auto"><span class="eyebrow">Instant Digital Access</span><h2>${TITLE}</h2>${prices}<div class="offer-timer">Offer ends in <span id="offer-cd">12h 00m 00s</span></div>${ul('55-page practical PDF ebook|10 chapters in plain English|30-day action plan & worksheets|Pay once, no monthly subscription|Read on phone, tablet or computer')}${btn(`SECURE MY COPY FOR ${naira(c.price)}`, 'pricing')}<p class="small">Manual OPay transfer verification. Delivered after confirmation.</p></div></section>`;
  const faq = sec('Questions people ask', [
    ['Can I use it with no money?', 'It covers options needing little or no capital. Some still need time, internet, skills or other resources.'],
    ['Can I read it on my phone?', 'Yes. Phone, tablet or computer.'],
    ['Will I make money every day?', 'No guarantee. Results depend on your actions, skills, circumstances and opportunities.'],
    ['How many pages?', '55.'],
    ['Is it only for students?', 'No. Graduates, salary earners, freelancers and business owners can use it too.'],
    ['How do I receive it?', 'Fill the 3 quick fields, transfer via OPay and send your receipt on WhatsApp. It is delivered after verification.'],
    ['Can I print it?', 'Yes, for personal use, unless the seller states otherwise.'],
    ['Is it a physical book?', 'No. It is a digital PDF ebook.'],
    ['Will the price stay the same?', `Today it is ${naira(c.price)}. It may be reviewed or increased.`],
    ['What if I need help?', 'Use the WhatsApp support link in the footer below.'],
    ['Are refunds available?', 'Please ask the seller about refund eligibility before you buy.']
  ].map(([q, a]) => `<details><summary>${q}</summary><p>${a}</p></details>`).join(''), 'alt', 'FAQ', 'faq');
  const closing = sec('You can keep waiting for the perfect time, or you can start building today.', `<div class="grid-2"><div style="max-width:340px;margin:0 auto;width:100%">${cover}</div><div><p class="lead-copy">Buying is only the first step. Putting it to work is what counts.</p>${btn(`GET MY COPY FOR ${naira(c.price)}`, 'final')}<p class="small">One-time payment. Digital ebook. Manual payment verification.</p><p><em>"Start small, but start. Clarity grows when you move."</em> <b>Mr. Clarity</b></p></div></div>`, 'dark', 'Take Action');
  const scripts = `<div class="sticky" id="sticky-cta"><a class="btn btn-full" href="/checkout?cta=sticky">${buy}</a></div><script>(function(){var TWELVE=12*3600*1000,top=document.getElementById('top-cd'),h=document.getElementById('cd-h'),m=document.getElementById('cd-m'),s=document.getElementById('cd-s'),o=document.getElementById('offer-cd'),end=0;if(top&&top.dataset.end){var p=Date.parse(top.dataset.end);if(!isNaN(p)&&p>Date.now())end=p}if(!end){try{var saved=Number(localStorage.getItem('di_12h_end'));if(saved>Date.now()&&saved-Date.now()<=TWELVE)end=saved}catch(e){}if(!end){end=Date.now()+TWELVE;try{localStorage.setItem('di_12h_end',String(end))}catch(e){}}}function pad(n){return(n<10?'0':'')+n}function tick(){var left=Math.max(0,Math.floor((end-Date.now())/1000));if(left===0){end=Date.now()+TWELVE;try{localStorage.setItem('di_12h_end',String(end))}catch(e){}left=12*3600}var hh=pad(Math.floor(left/3600)),mm=pad(Math.floor((left%3600)/60)),ss=pad(left%60);if(h)h.textContent=hh+'h';if(m)m.textContent=mm+'m';if(s)s.textContent=ss+'s';if(o)o.textContent=hh+'h '+mm+'m '+ss+'s'}tick();setInterval(tick,1000);var st=document.getElementById('sticky-cta');if(st){document.body.classList.add('has-sticky');window.addEventListener('scroll',function(){st.classList.toggle('show',window.scrollY>520)},{passive:true})}})();</script>`;
  return page(`${TITLE} | Mr. Clarity`, topbar + header + hero + highlights + steps + pain + waiting + stuck + intro + learn + inside + tools + value + who + author + proof + pricing + faq + closing + scripts, true, baseUrl);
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
  const table = (h, r) => `<div class="scroll"><table><tr>${h.map(x => `<th>${x}</th>`).join('')}</tr>${r.map(x => `<tr>${x.map(y => `<td>${y}</td>`).join('')}</tr>`).join('') || '<tr><td>Nothing yet</td></tr>'}</table></div>`;
  return page('Admin', `<main><div style="display:flex;justify-content:space-between;align-items:center;gap:12px;flex-wrap:wrap"><h2>Dashboard</h2><form method="post" action="/admin/logout"><button class="btn" type="submit">Log out</button></form></div><form class="grid"><label>From<input type="date" name="from" value="${esc(from)}"></label><label>To<input type="date" name="to" value="${esc(to)}"></label><label>Search<input name="s" value="${esc(s)}"></label><label>Status<select name="f"><option value="">All</option>${['new', 'payment_viewed', 'whatsapp_clicked', 'reported', 'review', 'confirmed', 'delivered', 'cancelled'].map(x => `<option ${x === f ? 'selected' : ''}>${x}</option>`).join('')}</select></label><label>Sort<select name="sort"><option value="new">Newest</option><option value="old">Oldest</option><option value="amount">Amount</option></select></label><button class="btn">Apply</button></form>
${cards([['Verified revenue', naira(m.revenue)], ['Average order', naira(m.paid ? Math.round(m.revenue / m.paid) : 0)], ['Leads / pending / cancelled', `${m.leads} / ${m.pending || 0} / ${m.cancelled || 0}`], ['Visitor to lead', pct(m.leads, visitors)], ['Lead to paid', pct(m.paid, m.leads)], ['Visitor to paid', pct(m.paid, visitors)]])}
<h3>Funnel</h3>${funnel.map(([n, v]) => `${n}: ${v}<div class="bar" style="width:${Math.min(100, v / (visitors || 1) * 100)}%"></div>`).join('')}
<h3>Button clicks by section</h3>${table(['Section', 'Visitors'], all(`SELECT token, COUNT(DISTINCT sid) c FROM events WHERE name='cta' AND at BETWEEN ? AND ? GROUP BY token ORDER BY c DESC`, ...range).map(r => [esc(r.token), r.c]))}
<h3>Daily (UTC)</h3>${table(['Date', 'Visitors', 'Leads', 'Sales', 'Revenue'], daily.map(r => [r.d, r.v, r.l, r.p, naira(r.r)]))}
<h3>Orders</h3>${table(['Order', 'Name', 'Email', 'Phone', 'Price', 'Status', 'Source', 'Form filled (Lagos)', 'Last activity'], rows.map(o => [`<a href="/admin/order/${o.token}">${o.ref}</a>`, esc(o.name), esc(o.email), o.phone, naira(o.price), o.status, esc(o.source), when(o.created), when(o.updated)]))}
<h3>Settings</h3><form method="post" action="/admin/settings" class="grid">${Object.keys(defaults).map(k => `<label>${k}${k === 'deadline' ? ' (e.g. 2027-01-15T23:59+01:00)' : k === 'offer' ? ' (on/off)' : ''}<input name="${k}" value="${esc(c[k])}"></label>`).join('')}<button class="btn" onclick="return confirm('Save settings?')">Save</button></form></main>`, false, '', false);
}
function orderPage(o) {
  const wa = `https://wa.me/${o.phone}?text=${encodeURIComponent(`Hello ${o.name},\n\nThank you for purchasing ${TITLE.toUpperCase()}.\n${o.paid_at ? 'Your payment has been confirmed.\nYour ebook is ready for delivery.' : 'We are checking your payment.'}\nThank you for supporting Mr. Clarity.`)}`;
  const timeline = all('SELECT name, at FROM events WHERE token=? ORDER BY at', o.token);
  return page('Order ' + o.ref, `<main class="narrow"><div style="display:flex;justify-content:space-between;align-items:center;gap:12px"><a href="/admin">Back</a><form method="post" action="/admin/logout"><button class="btn" type="submit" style="padding:8px 16px;font-size:14px">Log out</button></form></div><h2>${o.ref}</h2><p>${esc(o.name)}<br>${esc(o.email)}<br>+${o.phone}<br>${naira(o.price)}, ${o.status}<br>Form filled: ${when(o.created)}<br>Paid: ${o.paid_at || 'no'}<br>Delivered: ${o.delivered_at || 'no'}</p><p><a href="${wa}" target="_blank" rel="noopener">WhatsApp customer</a> · <a href="mailto:${esc(o.email)}">Email</a></p>
<form method="post" onsubmit="return confirm('Apply this change?')"><label>Action<select name="action"><option value="">Save note only</option><option value="confirmed">Mark payment confirmed</option><option value="delivered">Mark delivered</option><option value="review">Flag for review</option><option value="cancelled">Cancel</option></select></label><label>Amount received (for confirmation)<input type="number" name="amount" value="${o.verified || o.price}"></label><label>Transaction reference<input name="txref" value="${esc(o.txref)}"></label><label>Internal notes<textarea name="notes">${esc(o.notes)}</textarea></label><button class="btn">Save</button></form><h3>Timeline</h3><ul>${timeline.map(e => `<li>${e.at.slice(0, 16)} ${e.name}</li>`).join('')}</ul></main>`, false, '', false);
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
    const jar = Object.fromEntries((req.headers.cookie || '').split('; ').filter(Boolean).map(x => { const i = x.indexOf('='); return i < 0 ? [x, ''] : [x.slice(0, i), x.slice(i + 1)]; }));
    const isHttps = isVercel || process.env.NODE_ENV === 'production' || (req.headers['x-forwarded-proto'] || '').split(',')[0].trim() === 'https';
    const sameSite = isVercel ? 'SameSite=Lax; Secure' : isHttps ? 'SameSite=None; Secure; Partitioned' : 'SameSite=Lax';
    const cookies = [];
    const cookie = (k, v, maxAge) => { cookies.push(`${k}=${v}; Path=/; HttpOnly; ${sameSite}; Max-Age=${maxAge ?? (k === 'admin' ? 28800 : 2592000)}`); res.setHeader('Set-Cookie', cookies); };
    const sid = /^[a-f0-9]{16}$/.test(jar.sid) ? jar.sid : rand(8); if (sid !== jar.sid) cookie('sid', sid);
    const utm = ['source', 'medium', 'campaign', 'content', 'term'].map(k => url.searchParams.get('utm_' + k)).filter(Boolean).join('/').slice(0, 150);
    if (utm) cookie('src', encodeURIComponent(utm));
    const source = utm || decodeURIComponent(jar.src || '') || 'direct';
    const log = (name, token = '') => run('INSERT INTO events VALUES(?,?,?,?,?)', sid, name, token, source, now());
    const send = (html, code = 200, type = 'text/html; charset=utf-8', extraHeaders = {}) => { res.writeHead(code, { 'Content-Type': type, 'X-Content-Type-Options': 'nosniff', 'Referrer-Policy': 'same-origin', ...extraHeaders }); res.end(html); };
    const sendAdmin = (html, code = 200) => send(html, code, 'text/html; charset=utf-8', { 'Cache-Control': 'no-store, no-cache, must-revalidate, private', 'Pragma': 'no-cache', 'X-Robots-Tag': 'noindex, nofollow, noarchive' });
    const go = to => { res.writeHead(303, { Location: to, 'Cache-Control': 'no-store' }); res.end(); };
    const find = t => one('SELECT * FROM orders WHERE token=?', t || '');
    const move = (o, st, from) => { if (from.includes(o.status)) run('UPDATE orders SET status=?, updated=? WHERE token=?', st, now(), o.token); };
    if (post && req.headers.origin) { const expectedHost = (req.headers['x-forwarded-host'] || req.headers.host || '').split(',')[0].trim(); let originHost = ''; try { originHost = new URL(req.headers.origin).host; } catch {} if (originHost !== expectedHost && originHost !== req.headers.host) return send('Forbidden', 403); }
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
    if (p === '/admin/login') {
      let err = '';
      run('DELETE FROM sessions WHERE expires<=?', Date.now());
      const hasAdmin = Boolean(one('SELECT 1 FROM admins'));
      if (post) {
        if (limited('l' + ip, 8)) return sendAdmin('Too many attempts. Wait 15 minutes.', 429);
        if (!hasAdmin) {
          err = 'Admin account is not configured yet. Set ADMIN_EMAIL and ADMIN_PASSWORD (10+ characters) on the server.';
        } else {
          const f = await body(req), a = one('SELECT * FROM admins WHERE email=?', (f.get('email') || '').trim().toLowerCase());
          if (a) {
            const candidate = Buffer.from(scrypt(f.get('password') || '', a.salt));
            const stored = Buffer.from(a.hash);
            if (candidate.length === stored.length && crypto.timingSafeEqual(candidate, stored)) {
              if (jar.admin && /^[a-f0-9]{64}$/.test(jar.admin)) run('DELETE FROM sessions WHERE id=?', jar.admin);
              const id = rand(32);
              run('INSERT INTO sessions VALUES(?,?)', id, Date.now() + 288e5);
              cookie('admin', id);
              return go('/admin');
            }
          }
          err = 'Wrong email or password.';
        }
      } else if (!hasAdmin) {
        err = 'Admin account is not configured yet. Set ADMIN_EMAIL and ADMIN_PASSWORD (10+ characters) on the server.';
      }
      return sendAdmin(page('Admin login', `<main class="narrow"><h2>Admin login</h2><p role="alert">${esc(err)}</p><form method="post"><label>Email<input type="email" name="email" autocomplete="username" required></label><label>Password<input type="password" name="password" autocomplete="current-password" required></label><button class="btn">Log in</button></form></main>`, false, '', false));
    }
    if (p.startsWith('/admin')) {
      run('DELETE FROM sessions WHERE expires<=?', Date.now());
      const adminToken = /^[a-f0-9]{64}$/.test(jar.admin || '') ? jar.admin : '';
      const authed = adminToken && Boolean(one('SELECT 1 FROM sessions WHERE id=? AND expires>?', adminToken, Date.now()));
      if (!authed) return post ? sendAdmin('Unauthorized', 401) : go('/admin/login');
      if (p === '/admin/logout' && post) {
        run('DELETE FROM sessions WHERE id=?', adminToken);
        cookie('admin', '', 0);
        return go('/admin/login');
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
