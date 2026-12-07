'use strict';

/* HelpDesk — support ticket console.
 *
 * Scenario: anyone can file a support ticket. A support agent reviews new tickets
 * in the internal console at /admin. The agent's browser holds a session cookie.
 * The ticket body is rendered in the agent's console through a "rich text" sanitiser.
 *
 * Goal (blind / stored XSS): get your stored payload to run in the AGENT's session and
 * exfiltrate their session cookie to your collector at /collect. When the agent's
 * cookie reaches /collect, the challenge is solved. This is the classic XSS Hunter flow:
 * you never see the agent — you wait for the out-of-band callback.
 */

const express = require('express');
const crypto = require('crypto');
const { chromium } = require('playwright-core');

const PORT = Number(process.env.PORT || 3006);
const ORIGIN = `http://localhost:${PORT}`;
const CHROME = process.env.CHROME_PATH ||
  '/root/.cache/ms-playwright/chromium-1255/chrome-linux64/chrome';

// The agent's secret session cookie. Stealing this value = solved.
const AGENT_COOKIE = `agent_session=${'FLAG{xss_c6_blind_' + crypto.randomBytes(6).toString('hex') + '}'}`;
const AGENT_FLAG = AGENT_COOKIE.split('=')[1];
const COMPLETION_FLAG = `FLAG{xss_challenge6_complete_${crypto.randomBytes(5).toString('hex')}}`;

const app = express();
app.disable('x-powered-by');
app.use(express.urlencoded({ extended: false, limit: '64kb' }));

let tickets = [];                 // {id, subject, body, at}
let collectorLog = [];            // {at, url, caughtFlag}
let solved = false;
let busy = false;

const escapeHtml = (s) => String(s == null ? '' : s)
  .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
  .replace(/"/g, '&quot;').replace(/'/g, '&#39;');

// RichClean v2 — strips script blocks and a blacklist of event handlers from ticket bodies.
function richClean(input) {
  let s = String(input == null ? '' : input);
  s = s.replace(/<\s*script\b[\s\S]*?<\s*\/\s*script\s*>/gi, '');     // whole <script> blocks
  s = s.replace(/<\s*\/?\s*(script|iframe|object|embed|base)\b[^>]*>/gi, ''); // dangerous tags
  s = s.replace(/\s(onerror|onload|onclick|onmouseover|onmouseenter|onsubmit|onfocus)\s*=\s*("[^"]*"|'[^']*'|[^\s>]+)/gi, ''); // handler blacklist
  s = s.replace(/javascript:/gi, '');                                 // js: URIs
  return s;
}

const page = (title, body) => `<!doctype html><html><head><meta charset="utf-8"><title>${title}</title>
<style>body{font-family:system-ui,sans-serif;max-width:820px;margin:32px auto;padding:0 20px;color:#1f2937}
header{display:flex;align-items:center;gap:10px;border-bottom:2px solid #2563eb;padding-bottom:10px;margin-bottom:20px}
.logo{font-weight:800;color:#2563eb;font-size:20px}textarea,input{width:100%;padding:8px;font-family:inherit;box-sizing:border-box}
label{display:block;margin:12px 0 4px;font-weight:600}button{margin-top:12px;padding:9px 16px;background:#2563eb;color:#fff;border:0;border-radius:6px;cursor:pointer}
.box{background:#f1f5f9;border:1px solid #e2e8f0;border-radius:8px;padding:14px;margin:12px 0}
.t{border:1px solid #e2e8f0;border-radius:8px;padding:12px;margin:10px 0}.meta{color:#64748b;font-size:13px}
a{color:#2563eb}code{background:#e2e8f0;padding:1px 5px;border-radius:4px}</style></head>
<body><header><span class="logo">🎫 HelpDesk</span><span class="meta">support console</span></header>${body}</body></html>`;

// --- Public: file a ticket ------------------------------------------------
app.get('/', (req, res) => {
  res.send(page('HelpDesk — New ticket', `
    <p>Submit a support ticket. An agent reviews new tickets in the internal console shortly after they arrive.</p>
    <form method="post" action="/tickets">
      <label>Subject</label><input name="subject" value="Login issue" maxlength="120">
      <label>Describe your problem (basic HTML formatting is supported)</label>
      <textarea name="body" rows="6">I cannot <b>log in</b> to my account.</textarea>
      <button>Submit ticket</button>
    </form>
    <div class="box"><b>Hunting this lab:</b> the agent's console is at <a href="/admin">/admin</a> (you can read it, but the
    agent's session cookie is only present in <em>their</em> browser). Your collector is <code>GET /collect?…</code> —
    anything it receives shows up on <a href="/status">/status</a>. Solve = the agent's <code>agent_session</code>
    cookie value arrives at your collector.</div>`));
});

app.post('/tickets', async (req, res) => {
  const id = tickets.length + 1;
  tickets.push({ id, subject: String(req.body.subject || '').slice(0, 120), body: String(req.body.body || '').slice(0, 20000), at: new Date().toISOString() });
  await reviewTickets().catch(() => {});   // the agent reviews new tickets
  res.send(page('Ticket received', `<div class="box">Thanks — ticket <b>#${id}</b> received. An agent has reviewed the queue.</div>
    <p><a href="/">File another</a> · <a href="/status">Collector / status</a></p>`));
});

// --- The agent's internal console (the victim page) -----------------------
app.get('/admin', (req, res) => {
  const list = tickets.length
    ? tickets.map(t => `<div class="t"><div class="meta">#${t.id} · ${t.at}</div>
        <h3>${escapeHtml(t.subject)}</h3><div class="body">${richClean(t.body)}</div></div>`).join('')
    : '<p class="meta">No tickets in the queue.</p>';
  res.send(page('Agent console', `<p class="meta">Reviewing ${tickets.length} ticket(s).</p>${list}`));
});

// --- Your out-of-band collector (stand-in for an XSS Hunter payload URL) ---
app.get('/collect', (req, res) => {
  const blob = JSON.stringify(req.query);
  const caught = blob.includes(AGENT_FLAG);
  collectorLog.push({ at: new Date().toISOString(), url: req.originalUrl, caughtFlag: caught });
  if (collectorLog.length > 100) collectorLog = collectorLog.slice(-100);
  if (caught && !solved) { solved = true; console.log('[solved] agent cookie exfiltrated to collector'); }
  res.type('gif').send(Buffer.from('R0lGODlhAQABAAAAACw=', 'base64')); // 1x1, like a tracking pixel
});

app.get('/status', (req, res) => {
  const hits = collectorLog.slice().reverse().map(h =>
    `<div class="t"><div class="meta">${h.at} ${h.caughtFlag ? '✅ flag caught' : ''}</div><code>${escapeHtml(h.url)}</code></div>`).join('') || '<p class="meta">No callbacks received yet.</p>';
  res.send(page('Collector / status', `
    <div class="box">${solved
      ? `🎉 <b>Solved.</b> You exfiltrated the agent's session cookie.<br>Completion flag: <code>${COMPLETION_FLAG}</code>`
      : 'Not solved yet. Get the agent\'s <code>agent_session</code> cookie to reach your collector.'}</div>
    <h3>Collector callbacks</h3>${hits}
    <p><a href="/">New ticket</a> · <a href="/admin">Agent console</a></p>`));
});

// --- The agent bot: headless browser with the session cookie, visits /admin ---
async function reviewTickets() {
  if (busy) return;
  busy = true;
  let browser;
  try {
    browser = await chromium.launch({ executablePath: CHROME, headless: true,
      args: ['--no-sandbox', '--disable-dev-shm-usage', '--disable-gpu'] });
    const ctx = await browser.newContext();
    const [name, value] = AGENT_COOKIE.split('=');
    await ctx.addCookies([{ name, value, url: ORIGIN, httpOnly: false }]); // not HttpOnly — readable by JS
    const p = await ctx.newPage();
    p.on('dialog', d => d.dismiss().catch(() => {}));
    await p.goto(`${ORIGIN}/admin`, { waitUntil: 'load', timeout: 8000 }).catch(() => {});
    await p.waitForTimeout(2500); // let any stored payload fire + beacon out
  } finally {
    busy = false;
    if (browser) await browser.close().catch(() => {});
  }
}

// test hook: clear state between self-test runs
app.post('/__reset', (req, res) => { tickets = []; collectorLog = []; solved = false; res.json({ ok: true }); });

app.listen(PORT, () => console.log(`HelpDesk on ${ORIGIN} — agent flag ${AGENT_FLAG}`));
