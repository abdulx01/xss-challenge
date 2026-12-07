'use strict';

/* XSS Ladder — progressive lab. Solve a level via the checker to unlock the next. */

const express = require('express');
const crypto = require('crypto');
const { chromium } = require('playwright-core');

const PORT = Number(process.env.PORT || 3005);
const ORIGIN = `http://localhost:${PORT}`;
const CHROME = process.env.CHROME_PATH ||
  `${process.env.HOME}/.cache/ms-playwright/chromium_headless_shell-1255/chrome-headless-shell-linux64/chrome-headless-shell`;

const app = express();
app.disable('x-powered-by');
app.use(express.urlencoded({ extended: false, limit: '16kb' }));

// shortcut: progress is in memory, restarting the server resets it.
let current = Number(process.env.START_LEVEL || 1);
const flags = {};
const flag = (n) => (flags[n] ||= `FLAG{xss_l${n}_${crypto.randomBytes(6).toString('hex')}}`);

const page = (title, body, head = '') => `<!doctype html><html><head><meta charset="utf-8">
<title>${title}</title>${head}<style>body{font-family:system-ui,sans-serif;max-width:760px;margin:40px auto;padding:0 20px;color:#222}
header{border-bottom:1px solid #ddd;margin-bottom:20px}input{padding:6px}a{color:#2563eb}.box{background:#f5f5f5;padding:14px;border-radius:6px}</style></head>
<body><header><h2>${title}</h2></header>${body}<p><a href="/">&larr; levels</a></p></body></html>`;

const q = (req, k) => (typeof req.query[k] === 'string' ? req.query[k] : '');
const escapeHtml = (s) => String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;').replace(/'/g, '&#39;');

// ---------------------------------------------------------------------------
// Levels. Each handler serves /lN. Locked levels return 403.
// ---------------------------------------------------------------------------
const levels = {
  1: { name: 'Product search', handler: (req, res) => {
    const term = q(req, 'q');
    res.send(page('Product search', `<form><input name="q" value=""><button>Search</button></form>
      <div class="box">${term ? `No results for <b>${term}</b>` : 'Type something to search.'}</div>`));
  } },

  2: { name: 'Profile card', handler: (req, res) => {
    const name = q(req, 'name').replace(/[<>]/g, '');
    res.send(page('Profile card', `<form>Display name: <input name="name" value="${name}"><button>Save</button></form>
      <div class="box">Preview updates after save.</div>`));
  } },

  3: { name: 'Referral tracker', handler: (req, res) => {
    // "Escapes" quotes for the JS string and HTML-encodes angle brackets.
    const ref = q(req, 'ref').replace(/'/g, "\\'").replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
    res.send(page('Referral tracker', `<div class="box" id="out">Tracking...</div>
      <script>var ref = '${ref}'; document.getElementById('out').textContent = 'Referred by: ' + (ref || 'nobody');</script>`));
  } },

  4: { name: 'Image gallery (DOM)', handler: (req, res) => {
    res.send(page('Image gallery', `<p>Caption is taken from the URL fragment, e.g. <code>/l4#Sunset</code>.</p>
      <div class="box" id="cap"></div>
      <script>
        function clean(s) {
          s = s.replace(/<script[^>]*>[\\s\\S]*?<\\/script>/gi, '');
          s = s.replace(/on\\w+\\s*=/gi, '');
          s = s.replace(/javascript:/gi, '');
          return s;
        }
        function render() { document.getElementById('cap').innerHTML = clean(decodeURIComponent(location.hash.slice(1))); }
        window.addEventListener('hashchange', render); render();
      </script>`));
  } },

  5: { name: 'Status board (CSP)', handler: (req, res) => {
    res.set('Content-Security-Policy', "default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'none'");
    const msg = q(req, 'msg');
    res.send(page('Status board', `<p>Message of the day:</p><div class="box">${msg || 'All systems normal.'}</div>
      <script src="/l5/api/status?cb=showStatus"></script>`,
      `<script src="/l5/app.js"></script>`));
  } },

  6: { name: 'Preferences (client-side)', handler: (req, res) => {
    res.send(page('Preferences', `<p>Preferences are loaded from the query string, e.g. <code>/l6?theme=dark&amp;lang=en</code>.</p>
      <div class="box" id="prefs"></div><div id="notice"></div>
      <script>
        function parseQuery(qs) {
          var out = {};
          new URLSearchParams(qs).forEach(function (val, key) {
            var path = key.split(/[\\[\\]]+/).filter(Boolean), o = out;
            if (path.indexOf('__proto__') !== -1) return; // security fix #142
            for (var i = 0; i < path.length - 1; i++) { o[path[i]] = o[path[i]] || {}; o = o[path[i]]; }
            o[path[path.length - 1]] = val;
          });
          return out;
        }
        var prefs = parseQuery(location.search);
        document.getElementById('prefs').textContent = 'theme=' + (prefs.theme || 'light') + ', lang=' + (prefs.lang || 'en');
        var opts = {};
        if (opts.notice) document.getElementById('notice').innerHTML = opts.notice;
      </script>`));
  } },

  7: { name: 'Analytics payload (script context)', handler: (req, res) => {
    // Proper JS-string escaping: backslash and double-quote are neutralised.
    const qv = q(req, 'q').replace(/\\/g, '\\\\').replace(/"/g, '\\"');
    res.send(page('Analytics payload', `<div class="box" id="out">Logging search term…</div>
      <script>var data = {"term":"${qv}"}; document.getElementById('out').textContent = 'Logged: ' + data.term;</script>`));
  } },

  8: { name: 'Comment preview (mXSS)', handler: (req, res) => {
    // Hash-based. Sanitiser strips script tags + event handlers, then the DOM is re-normalised.
    res.send(page('Comment preview', `<p>Live preview from <code>/l8#your+comment</code>.</p>
      <div class="box" id="c"></div>
      <script>
        function clean(s){ return s.replace(/<\\s*script/gi, '').replace(/\\son\\w+\\s*=/gi, ' '); }
        var el = document.getElementById('c');
        function render(){ el.innerHTML = clean(decodeURIComponent(location.hash.slice(1))); el.innerHTML = el.innerHTML; }
        window.addEventListener('hashchange', render); render();
      </script>`));
  } },

  9: { name: 'Widget loader (DOM clobbering)', handler: (req, res) => {
    res.set('Content-Security-Policy', "default-src 'self'; script-src 'self' data:; object-src 'none'");
    const html = q(req, 'html').replace(/<\s*script/gi, '').replace(/\son\w+\s*=/gi, ' ').replace(/javascript:/gi, '');
    res.send(page('Widget loader', `<div class="box">Dashboard widgets:</div>
      <div id="widgets">${html}</div>
      <script src="/l9/loader.js"></script>`));
  } },

  10: { name: 'Rich notes (Trusted Types)', handler: (req, res) => {
    res.set('Content-Security-Policy', "require-trusted-types-for 'script'; script-src 'self' 'unsafe-inline'");
    const note = q(req, 'note');
    res.send(page('Rich notes', `<p>Notes render through a Trusted Types default policy.</p>
      <div class="box" id="note" data-note="${escapeHtml(note)}"></div>
      <script src="/l10/app.js"></script>`));
  } },
};
const MAX = Object.keys(levels).length;

app.get('/l9/widgets.js', (req, res) => res.type('js').send('/* widgets */'));
app.get('/l9/loader.js', (req, res) => res.type('js').send(
  // Integrators may override the bundle source via an element with id="loader".
  'var s=document.createElement("script");s.src=(window.loader&&window.loader.src)||"/l9/widgets.js";document.body.appendChild(s);'));
app.get('/l10/app.js', (req, res) => res.type('js').send(
  // Default policy sanitises every sink: blocks <script>, keeps "formatting".
  'trustedTypes.createPolicy("default",{createHTML:function(s){return s.replace(/<\\s*script/gi,"")}});' +
  'var n=document.getElementById("note");n.innerHTML=n.getAttribute("data-note")||"No notes.";'));
app.get('/l5/app.js', (req, res) => res.type('js').send('function showStatus(d){console.log("status",d)}'));
app.get('/l5/api/status', (req, res) => {
  const cb = q(req, 'cb');
  if (!/^[\w.]{1,30}$/.test(cb)) return res.status(400).type('js').send('// bad callback');
  res.type('js').send(`${cb}({"status":"ok","uptime":99.98});`);
});

app.get('/l:n', (req, res, next) => {
  const n = Number(req.params.n);
  if (!levels[n]) return next();
  if (n > current) return res.status(403).send(page('Locked', `<p>Level ${n} is locked. Solve level ${current} first.</p>`));
  levels[n].handler(req, res);
});

app.get('/', (req, res) => {
  const rows = Object.entries(levels).map(([n, l]) => {
    n = Number(n);
    const state = n < current ? '✅ solved' : n === current ? '🎯 current' : '🔒 locked';
    return `<li>${n <= current ? `<a href="/l${n}">Level ${n}: ${l.name}</a>` : `Level ${n}: ${l.name}`} — ${state}</li>`;
  }).join('');
  res.send(page('XSS Ladder', `<p>Goal: make the checker's browser execute <code>alert()</code> (any JS dialog) on the current level.</p>
    <ol>${rows}</ol>
    <h3>Checker</h3>
    <form method="post" action="/report"><input name="url" size="70" placeholder="${ORIGIN}/l${Math.min(current, MAX)}?..."><button>Submit to checker</button></form>
    <p>API: <code>curl -s -X POST ${ORIGIN}/report --data-urlencode "url=${ORIGIN}/l${Math.min(current, MAX)}?..."</code></p>`));
});

// ---------------------------------------------------------------------------
// Checker: a headless browser visits the URL; a JS dialog on the lab origin = solved.
// ---------------------------------------------------------------------------
let busy = false;
app.post('/report', async (req, res) => {
  const url = String(req.body.url || '');
  if (current > MAX) return res.json({ ok: true, message: 'All levels solved. Wait for harder levels.' });
  let u;
  try { u = new URL(url); } catch { return res.status(400).json({ ok: false, message: 'invalid url' }); }
  if (u.origin !== ORIGIN || u.pathname !== `/l${current}`) {
    return res.status(400).json({ ok: false, message: `url must be ${ORIGIN}/l${current} (current level)` });
  }
  if (busy) return res.status(429).json({ ok: false, message: 'checker busy, retry' });
  busy = true;
  let browser, fired = null;
  try {
    browser = await chromium.launch({ executablePath: CHROME, headless: true,
      args: ['--no-sandbox', '--disable-dev-shm-usage', '--disable-gpu'] });
    const p = await browser.newPage();
    p.on('dialog', async (d) => { if (new URL(p.url()).origin === ORIGIN) fired ||= `${d.type()}(${d.message()})`; await d.dismiss().catch(() => {}); });
    await p.goto(url, { waitUntil: 'load', timeout: 8000 }).catch(() => {});
    await p.waitForTimeout(2000);
  } catch (e) {
    return res.status(500).json({ ok: false, message: 'checker error: ' + e.message });
  } finally {
    busy = false;
    if (browser) await browser.close().catch(() => {});
  }
  if (!fired) return res.json({ ok: false, level: current, message: 'No JS execution detected.' });
  const solved = current++;
  console.log(`[checker] level ${solved} solved via ${url}`);
  res.json({ ok: true, level: solved, dialog: fired, flag: flag(solved),
    next: current <= MAX ? `${ORIGIN}/l${current}` : 'All levels solved — ask for harder levels.' });
});

app.listen(PORT, () => console.log(`XSS Ladder on ${ORIGIN} (current level ${current}/${MAX})`));
