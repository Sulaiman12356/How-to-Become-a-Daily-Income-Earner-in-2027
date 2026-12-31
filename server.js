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

const CSS = `*{box-sizing:border-box}body{margin:0;font:17px/1.65 Inter,system-ui,sans-serif;color:#101010;background:#fff}
h1,h2,h3{font-family:Montserrat,sans-serif;line-height:1.2}h1{font-size:clamp(32px,5vw,54px)}h2{font-size:clamp(28px,4vw,40px)}
section{padding:56px 20px}section>div,main{max-width:1040px;margin:auto}main{padding:24px 20px}.narrow{max-width:520px}.alt{background:#f5f5f5}
.grid{display:grid;gap:18px;grid-template-columns:repeat(auto-fit,minmax(min(280px,100%),1fr));align-items:start}
.card{background:#fff;border:1px solid #e4e4e4;border-radius:10px;padding:20px}.pain{border-top:4px solid #ffd600}.offer{background:#fff4b3;text-align:center}
img{max-width:100%;border-radius:10px}mark{background:linear-gradient(transparent 62%,#ffd600 62%)}
.btn{display:inline-block;background:#ffd600;color:#101010;border:0;border-radius:8px;padding:15px 26px;font:700 17px Montserrat,sans-serif;text-decoration:none;cursor:pointer}
.btn:hover{background:#f0c900}.small,small{color:#555;font-size:14px}.price{font-size:40px;font-weight:800}
input,select,textarea{width:100%;padding:13px;font:inherit;border:1px solid #999;border-radius:8px;margin:4px 0 14px}input[type=checkbox]{width:auto}
details{border-bottom:1px solid #ddd;padding:14px 0}summary{font-weight:600;cursor:pointer}.scroll{overflow-x:auto}table{border-collapse:collapse;width:100%;font-size:14px}td,th{padding:8px;border-bottom:1px solid #ddd;text-align:left;white-space:nowrap}
.bar{background:#ffd600;height:10px}.sticky{display:none}
@media(max-width:700px){.btn{width:100%;text-align:center}.sticky{display:block;position:sticky;bottom:0;background:#fff;padding:10px;border-top:1px solid #ddd}}
header{padding:12px 20px;border-bottom:1px solid #ddd}header>div{max-width:1040px;margin:auto;display:flex;justify-content:space-between;align-items:center;font:800 20px Montserrat,sans-serif}header .btn{width:auto;padding:9px 18px;font-size:14px}
section{padding:80px 20px;background:#fff;border-bottom:1px solid #eee}.alt{background:#fff}h2{margin-top:0;max-width:760px}h2:after{content:"";display:block;width:72px;height:5px;background:#101010;margin-top:14px}
section:nth-of-type(14){background:#101010;color:#fff}section:nth-of-type(14) h2:after{background:#fff}section:nth-of-type(14) .small{color:#ccc}
mark{background:none;color:inherit;text-decoration:underline;text-underline-offset:6px}
.card{color:#101010;box-shadow:0 10px 24px #00000012}.card h2{margin:0 auto 10px}.card h2:after{margin-inline:auto}
.pain{border-top:4px solid #101010}.offer{background:#fff;border:3px solid #101010;box-shadow:10px 10px 0 #101010}
.pain svg{width:44px;height:44px;padding:9px;border-radius:50%;background:#101010;fill:none;stroke:#fff;stroke-width:2}
.shot{width:100%;box-shadow:0 18px 40px #00000026}.bar{background:#101010}
details{border:1px solid #ddd;border-left:5px solid #101010;border-radius:8px;padding:16px 18px;margin:10px 0}
li{margin:8px 0}footer{background:#101010;color:#fff!important}footer a{color:#fff}
@media(max-width:700px){section{padding:52px 20px}}
header{background:#ffd600;border:0}header .btn,.hero .btn{background:#101010;color:#fff}
.hero{background:#ffd600;text-align:center;padding-top:24px}.hero>div{max-width:780px}.hero .shot{max-width:440px;border:6px solid #101010;box-shadow:0 24px 48px #00000055}
h1{background:#101010;color:#fff;text-transform:uppercase;font:400 clamp(32px,6vw,58px)/1.25 Anton,Impact,sans-serif;letter-spacing:1px;padding:28px 20px;border-radius:14px;margin:36px 0 18px}
.buy{background:#fff;border:3px solid #101010;border-radius:16px;padding:8px 20px;max-width:520px;margin:24px auto}
.ticks{list-style:none;padding:0;display:flex;flex-wrap:wrap;justify-content:center;gap:10px}.ticks li{background:#fff;border-radius:30px;padding:6px 16px;font-weight:600;margin:0}.ticks li:before{content:"✓ "}
.steps{display:flex;gap:10px;justify-content:center}.steps p{flex:1;font-size:14px;font-weight:600}.steps b{display:block;width:38px;height:38px;line-height:38px;margin:0 auto 6px;border-radius:50%;background:#101010;color:#ffd600}
h2:after,section:nth-of-type(14) h2:after{background:#ffd600}.card,.pain{border:2px solid #ffd600;border-top-width:6px}.pain svg{background:#ffd600;stroke:#101010}.shot{border-radius:12px}section:not(.hero) .shot{border:4px solid #ffd600}
.offer{border:4px solid #ffd600;box-shadow:10px 10px 0 #ffd600}details{border:2px solid #ffd600;border-left-width:8px}li::marker{color:#e0bc00}
header{background:#101010;color:#fff;border-bottom:1px solid #333}header .btn,.hero .btn{background:#ffd600;color:#101010}
section.hero{background:#101010;color:#fff}.hero h1{background:none;padding:0;line-height:1.45}
.hero h1 mark,.hero h3 mark{background:#ffd600;color:#101010;text-decoration:none;padding:0 10px;border-radius:6px;-webkit-box-decoration-break:clone;box-decoration-break:clone}
.hero .shot{border-color:#ffd600}.hero .buy{background:none;border-color:#ffd600;color:#fff}.hero .price,.hero .price mark{color:#fff;text-decoration:none}.hero .small{color:#ccc}
.hero .ticks li{background:none;border:1px solid #ffd600}.hero .steps b{background:#ffd600;color:#101010}`;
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

const sec = (h, inner, cls = '') => `<section class="${cls}"><div><h2>${h}</h2>${inner}</div></section>`;
const cards = (list, cls = '') => `<div class="grid">${list.map(([h, t], i) => `<div class="card ${cls}">${cls === 'pain' ? `<svg viewBox="0 0 24 24" aria-hidden="true"><path d="${ICONS[i]}"/></svg>` : ''}<h3>${h}</h3><p>${t}</p></div>`).join('')}</div>`;
const ICONS = ['M12 7v5l3 2M3 12a9 9 0 1018 0 9 9 0 10-18 0','M4 5h16v11H9l-5 4z','M2 12s4-7 10-7 10 7 10 7-4 7-10 7S2 12 2 12zm10-3v6','M9 18h6M10 21h4M7 10a5 5 0 1110 0c0 3-2 3-2 5H9c0-2-2-2-2-5','M4 10v4l12 5V5zM19 9v6','M3 7l6 6 4-4 8 8M21 11v6h-6'];
const ul = s => `<ul>${s.split('|').map(x => `<li>${x}</li>`).join('')}</ul>`;
function landing(c, baseUrl = '') {
  const btn = (text, at) => `<p><a class="btn" href="/checkout?cta=${at}">${text}</a></p>`;
  const buy = `GET THE BOOK FOR ${naira(c.price)}`;
  const save = c.regular - c.price;
  const prices = c.live && save > 0 ? `<p><s>Regular price: ${naira(c.regular)}</s><br><span class="price"><mark>${naira(c.price)}</mark></span><br>You save ${naira(save)} (${Math.round(save / c.regular * 100)}% off)</p>` : `<p class="price">${naira(c.price)}</p>`;
  const urgency = !c.live ? '' : c.deadline ? `<p><b>Offer ends in <span id="cd" data-end="${esc(c.deadline)}"></span></b></p>` : '<p class="small">Current promotional price. Offer subject to change.</p>';
  const cover = `<img class="shot" src="/cover.png" alt="Yellow book cover of ${TITLE} by Onifade Sulaiman">`;
  return page(`${TITLE} | Mr. Clarity`,
`<header><div><span>Mr. Clarity</span><a class="btn" href="/checkout?cta=hero">Get the book</a></div></header><section class="hero"><div>${cover}<h1>How long will you keep <mark>waiting for money</mark> to enter your account?</h1><h3>Learn how to become a <mark>daily income earner</mark> in 2027.</h3><p>The Practical Guide to Making Money Every Single Day. Learn to spot problems people pay to solve, find customers and keep track of what you earn.</p><div class="buy">${prices}${urgency}${btn(buy, 'hero')}<p class="small">One-time payment. Digital PDF. Delivered after payment verification.</p></div><ul class="ticks"><li>55-page practical ebook</li><li>10 chapters in plain English</li><li>30-day action plan</li><li>Worksheets and money trackers</li></ul><div class="steps">${['Fill your details', 'Pay by bank transfer', 'Send receipt, get your book'].map((t, n) => `<p><b>${n + 1}</b>${t}</p>`).join('')}</div></div></section>` +
sec('Let us be honest. Being broke is not a comfortable lifestyle.', cards([['Waiting for month end', 'Your balance says the week will be long. Your salary says "not yet".'], ['Asking again', 'Every basic expense means another message to a parent, relative or friend.'], ['Watching others', 'Hours of scrolling other people\'s wins, with nothing earned from your own phone.'], ['Ideas, no direction', 'You have five business ideas and have started none.'], ['Posting, not selling', 'Your WhatsApp status is busy. Your sales are quiet.'], ['Working, not moving', 'You work hard, the money comes, and by next week it has gone.']], 'pain') + '<p>You may not need another motivational speech. You need clarity, practical knowledge, a workable plan and consistent action.</p>', 'alt') +
sec('What will another 90 days of doing nothing cost you?', cards([['After 30 days', 'Still consuming information without testing one opportunity.'], ['After 90 days', 'Possibly still depending on the same unreliable source of money.'], ['After 365 days', 'Perhaps asking the same money questions, with no practical skill or system built.']]) + '<p>Money pressures are real, and progress depends on your action and circumstances. A book cannot do the work, but it can help you decide what to do next.</p>') +
sec('The problem is not always that you are lazy.', ul('You watch endless videos and never act.|You jump from idea to idea.|You copy trending businesses without checking demand.|You buy courses and do not practise.|You wait for capital before looking for opportunities.|You post products without knowing what customers need.|You chase many income streams before one is stable.') + '<p>Information you do not apply rarely pays. This book puts these issues in order.</p>', 'alt') +
sec(`Introducing ${TITLE}`, `<div class="grid">${cover}<div><p>For anyone tired of money confusion. Earning is not only about working harder. It is about solving problems, creating value, building skills, attracting customers, managing money and repeating what works.</p>${ul('Nigerian examples and stories|Plain English|Business opportunities and money calculations|Action steps, worksheets and challenges')}${btn('YES, I WANT THE BOOK', 'intro')}</div></div>`) +
sec('What you will learn', cards([['You do not know what to sell', 'Find problems people will pay to solve, so you can choose a product or service.'], ['You think you need big capital', 'Explore options needing little or no money, and pick one that fits your resources.'], ['You have skills but no customers', 'Position your skill and shape an offer that helps you find paying customers.'], ['You sell but stay broke', 'Understand revenue, profit, expenses and cash flow, and protect your capital.'], ['Your phone takes your time', 'Turn your smartphone into a working business tool.'], ['You start and stop', 'Build a routine and work through a 30-day action plan.']]), 'alt') +
sec('What is inside', 'Understanding Money and Daily Income|Why Most People Struggle to Make Money|The Mindset of a Daily Income Earner|How to Discover Profitable Opportunities Around You|How to Start with Little or No Capital|Turning Your Smartphone and Skills into Money|How to Find Customers and Make Consistent Sales|Building Multiple Streams of Income|How to Manage the Money You Make|Scams, Financial Traps and Mistakes to Avoid'.split('|').map((t, i) => `<details><summary>Chapter ${i + 1}: ${t}</summary></details>`).join('') + '<p>Also inside: a 30-day action plan, opportunity worksheets, income and expense trackers, customer exercises, evaluation checklists and Nigerian examples.</p>') +
sec(`Why it is worth your ${naira(c.price)}`, `<p>Think of an extra data bundle, a round of snacks and drinks, or a night of entertainment. Those finish. This is a resource you can return to while you build. It does not guarantee a financial return.</p>${prices}${btn(`GET MY COPY FOR ${naira(c.price)}`, 'value')}`, 'alt') +
sec('Is this for you?', cards([['This book is for you if', ul('You want consistent income|You will learn and act|You have little capital|You have a skill and need customers|You want to manage earnings better|You want more financial independence|You will start small and improve')], ['It is not for you if', ul('You expect overnight wealth|You want money without giving value|You want illegal or deceptive methods|You expect the author to do the work|You will not apply what you read')]])) +
sec('Meet the author: Onifade Sulaiman (Mr. Clarity)', '<div class="grid"><div><img class="shot" src="/author.jpg" alt="Onifade Sulaiman (Mr. Clarity)"></div><div><p>Onifade Sulaiman is a Computer Science student at Olabisi Onabanjo University, a digital entrepreneur, digital marketing strategist, digital skills mentor and founder of Clarity Digital Academy.</p><p>His experience covers branding, digital marketing, social media management, advertising and AI-assisted digital solutions. He cares about helping young people find clarity in academics, careers, enterprise and personal growth.</p><p><b>Still learning. Still building. Still becoming.</b></p></div></div>', 'alt') +
sec('What you can check before buying', '<p>Ten chapters, a 30-day plan and practical worksheets across 55 pages, as listed above. Reader reviews will appear here only after real customers give them.</p>') +
`<section><div class="card offer narrow" style="margin:auto"><h2>${TITLE}</h2>${prices}${urgency}${btn(`SECURE MY COPY FOR ${naira(c.price)}`, 'pricing')}<p class="small">One-time payment. No subscription. Digital PDF.</p></div></section>` +
sec('Questions people ask', [['Can I use it with no money?', 'It covers options needing little or no capital. Some still need time, internet, skills or other resources.'], ['Can I read it on my phone?', 'Yes. Phone, tablet or computer.'], ['Will I make money every day?', 'No guarantee. Results depend on your actions, skills, circumstances and opportunities.'], ['How many pages?', '55.'], ['Is it only for students?', 'No. Graduates, salary earners, freelancers and business owners can use it too.'], ['How do I receive it?', 'Fill the form, pay by transfer and send your receipt on WhatsApp. It is delivered after verification.'], ['Can I print it?', 'Yes, for personal use, unless the seller states otherwise.'], ['Is it a physical book?', 'No. It is a PDF.'], ['Will the price stay the same?', `Today it is ${naira(c.price)}. It may be reviewed or increased.`], ['What if I need help?', 'Use the WhatsApp support link below.'], ['Are refunds available?', 'Please ask the seller about refund eligibility before you buy.']].map(([q, a]) => `<details><summary>${q}</summary><p>${a}</p></details>`).join(''), 'alt') +
sec('You can keep waiting for the perfect time, or you can start building today.', `<div class="grid">${cover}<div><p>Buying is only the first step. Applying it is what matters.</p>${prices}${btn(`GET MY COPY FOR ${naira(c.price)}`, 'final')}<p class="small">One-time payment. Digital ebook. Manual payment verification.</p><p>"Start small, but start. Clarity grows when you move." Mr. Clarity</p></div></div>`) +
`<div class="sticky"><a class="btn" href="/checkout?cta=sticky">${buy}</a></div><script>const e=document.getElementById('cd');if(e)setInterval(()=>{let s=Math.floor((Date.parse(e.dataset.end)-Date.now())/1000);if(s<0)return location.reload();e.textContent=Math.floor(s/3600)+'h '+Math.floor(s/60)%60+'m '+s%60+'s'},1000)</script>`, true, baseUrl);
}

function checkout(c, o = {}, err = '') {
  return page('Checkout', `<main class="narrow"><h2>Your details</h2><div class="card"><img src="/cover.png" alt="Book cover" width="90"><br><b>${TITLE}</b><br><small>Regular ${naira(c.regular)}</small><br><b>Amount to pay: ${naira(o.price || c.price)}</b></div><p role="alert">${esc(err)}</p>
<form method="post" action="/checkout" onfocusin="if(!this.s){this.s=1;fetch('/event?n=form_start',{method:'POST'})}">
<label>Full name<input name="name" required minlength="3" maxlength="80" value="${esc(o.name)}"></label>
<label>Email address<input type="email" name="email" required maxlength="120" value="${esc(o.email)}"></label>
<label>Country code<select name="code">${['234 Nigeria', '233 Ghana', '254 Kenya', '27 South Africa', '44 UK', '1 US/Canada'].map(x => { const v = x.split(' ')[0]; return `<option value="${v}">+${x}</option>`; }).join('')}</select></label>
<label>WhatsApp number<input type="tel" name="phone" required value="${o.phone ? '+' + esc(o.phone) : ''}"></label>
<p class="small">Your information will only be used to process your order, deliver your ebook and provide purchase support.</p>
<label><input type="checkbox" required name="consent"> I agree to the <a href="/privacy">privacy policy</a> and <a href="/terms">terms</a>.</label><p><button class="btn">CONTINUE TO PAYMENT</button></p></form></main>`);
}
function payment(c, o, fireLead = false) {
  const msg = `Hello Mr. Clarity,\n\nI just made a payment for your ebook, ${TITLE.toUpperCase()}.\n\nOrder ID: ${o.ref}\nFull Name: ${o.name}\nEmail Address: ${o.email}\nAmount Paid: ${naira(o.price)}\n\nI have attached my payment receipt for verification.\nPlease confirm my payment and send me my ebook.\n\nThank you.`;
  const leadScript = fireLead && PIXEL_ID
    ? `<script>if(typeof oaiq==="function"){oaiq("measure","lead_created",{type:"customer_action"},{event_id:${JSON.stringify('lead_' + o.ref).replace(/</g, '\\u003c')}});}</script>`
    : '';
  return page('Complete your payment', `<main class="narrow"><h2>Complete your payment</h2><p>Thank you for taking the first step, ${esc(o.name)}.</p><p><b>${TITLE}</b><br>Order ID: ${o.ref}<br>Amount: <b>${naira(o.price)}</b></p>
<div class="card offer"><p>${esc(c.bank)}</p><p class="price">${esc(c.account)}</p><p>${esc(c.holder)}</p><button class="btn" id="copy">Copy account number</button><p id="ok" role="status"></p></div>
<ol><li>Copy the account number.</li><li>Open your banking app.</li><li>Transfer exactly ${naira(o.price)}.</li><li>Save your receipt.</li><li>Tap the WhatsApp button.</li><li>Attach your receipt yourself and send. The website cannot attach it for you.</li></ol><p><b>Your ebook will be delivered after your payment has been confirmed.</b></p>
<p><a class="btn" id="wa" target="_blank" rel="noopener" href="https://wa.me/${esc(c.whatsapp)}?text=${encodeURIComponent(msg)}">SEND PAYMENT RECEIPT ON WHATSAPP</a></p>
<form method="post" action="/reported/${o.token}"><button class="btn">I HAVE SENT MY RECEIPT</button></form></main>
${leadScript}<script>const log=n=>fetch('/event?n='+n+'&t='+${JSON.stringify(o.token).replace(/</g, '\\u003c')},{method:'POST',keepalive:true});copy.onclick=async()=>{try{await navigator.clipboard.writeText(${JSON.stringify(c.account).replace(/</g, '\\u003c')});ok.textContent='Account number copied';log('copy')}catch{ok.textContent='Press and hold the number to copy it'}};wa.onclick=()=>log('whatsapp')</script>`);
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
      if (!post) { const cta = url.searchParams.get('cta'); if (['hero', 'intro', 'value', 'pricing', 'final', 'sticky'].includes(cta)) log('cta', cta); log('checkout_view'); return send(checkout(c, o)); }
      if (limited('c' + ip, 20)) return send('Too many attempts. Try again later.', 429);
      const f = await body(req), name = (f.get('name') || '').trim(), email = (f.get('email') || '').trim().toLowerCase(), raw = (f.get('phone') || '').replace(/[\s()-]/g, ''), code = (f.get('code') || '').replace(/\D/g, '');
      const phone = raw.startsWith('+') ? raw.slice(1) : code + raw.replace(/^0/, '');
      if (name.length < 3 || name.length > 80 || email.length > 120 || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) || !/^\d{8,15}$/.test(phone) || (phone.startsWith('234') && phone.length !== 13) || !f.get('consent')) return send(checkout(c, { name, email }, 'Check your name, email, WhatsApp number and consent box.'), 400);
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
