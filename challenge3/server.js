'use strict';

const http = require('http');
const url = require('url');
const fs = require('fs');
const path = require('path');

const PORT = process.env.PORT || 3002;
const PUBLIC_DIR = path.join(__dirname, 'public');

const SESSION_ID = 'NX-7f3a91c4e2b8-admin';

// In-memory comment store. Restarting the server clears it.
const comments = [
  { name: 'Alice R.', text: 'Could someone extend the vendor deadline for the Q3 orders?' },
  { name: 'Facilities', text: 'The coffee machine on floor 2 is fixed. Rejoice.' }
];

// ---------------------------------------------------------------------------
// WAF engine — inspects every incoming query string
// ---------------------------------------------------------------------------
const WAF_RULES = [
  ['950001', '<script'],   ['950002', '</script>'], ['950003', '<svg'],     ['950004', '<img'],
  ['950005', '<iframe'],   ['950006', 'onerror'],   ['950007', 'onload'],   ['950008', 'onfocus'],
  ['950009', 'onclick'],   ['950010', 'javascript:'],['950011', 'alert'],   ['950012', 'confirm'],
  ['950013', 'prompt'],    ['950014', 'eval('],     ['950015', 'document.cookie']
];

function wafInspect(rawQuery) {
  const candidates = [String(rawQuery || '')];
  try {
    candidates.push(decodeURIComponent(candidates[0]));
  } catch (e) {
    // malformed encoding — inspect raw form only
  }
  for (const cand of candidates) {
    const low = cand.toLowerCase();
    for (const [ruleId, pattern] of WAF_RULES) {
      if (low.includes(pattern)) {
        return { blocked: true, ruleId };
      }
    }
  }
  return { blocked: false };
}

function parseQuery(rawQuery) {
  const out = {};
  if (!rawQuery) return out;
  for (const part of rawQuery.split('&')) {
    if (!part) continue;
    const i = part.indexOf('=');
    const key = i === -1 ? part : part.slice(0, i);
    const val = i === -1 ? '' : part.slice(i + 1);
    out[key] = val;
  }
  return out;
}

// ---------------------------------------------------------------------------
// DeepClean content filter — strips active content from user submissions
// ---------------------------------------------------------------------------
function deepClean(input) {
  let text = String(input || '');
  text = text.replace(/<script[\s\S]*?<\/script>/gi, '[removed]');
  text = text.replace(/<script[^>]*>/gi, '[removed]');
  text = text.replace(/<\/script>/gi, '[removed]');
  text = text.replace(/<\s*(svg|iframe|object|embed|img|video|audio|body|base|link|style)[^>]*>/gi, '[removed]');
  text = text.replace(/\bon\w+\s*=/gi, '[removed]=');
  text = text.replace(/javascript\s*:/gi, '[removed]');
  return text.trim().slice(0, 500);
}

function escapeHtml(s) {
  return String(s)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function readBody(req, cb) {
  let data = '';
  req.on('data', c => {
    data += c;
    if (data.length > 4096) req.destroy();
  });
  req.on('end', () => cb(data));
}

// ---------------------------------------------------------------------------
// Response helpers
// ---------------------------------------------------------------------------
const CSP = "default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'";

function send(res, status, headers, body) {
  res.writeHead(status, Object.assign({
    'Server': 'NexusWAF/2.4',
    'X-Content-Type-Options': 'nosniff',
    'Referrer-Policy': 'no-referrer'
  }, headers));
  res.end(body);
}

function sendHtml(res, status, body, extraHeaders) {
  send(res, status, Object.assign({
    'Content-Type': 'text/html; charset=utf-8',
    'Content-Security-Policy': CSP,
    'X-Frame-Options': 'DENY'
  }, extraHeaders || {}), body);
}

function renderWafBlock(ruleId) {
  return `<!DOCTYPE html>
<html lang="en">
<head><meta charset="UTF-8"><title>403 — Access Denied</title><link rel="stylesheet" href="/styles.css"></head>
<body class="waf-body">
<div class="waf-box">
  <h1>403 &mdash; Request Blocked</h1>
  <p>The NexusWAF flagged this request as malicious and refused to forward it to the application.</p>
  <p>Rule ID: <code>${ruleId}</code></p>
</div>
</body>
</html>`;
}

function render404() {
  return `<!DOCTYPE html><html lang="en"><head><meta charset="UTF-8"><title>404</title><link rel="stylesheet" href="/styles.css"></head>
<body class="error-body"><h1>404 &mdash; Not Found</h1><p>The requested resource does not exist on this origin.</p></body></html>`;
}

function renderPage() {
  const wall = comments.map(c =>
    `<div class="comment"><div class="avatar">${escapeHtml(c.name.charAt(0))}</div><div class="cbody"><div class="cname">${escapeHtml(c.name)}</div><div class="ctext">${escapeHtml(c.text)}</div></div></div>`
  ).join('\n    ');

  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>NexusCorp — Team Wall</title>
<link rel="stylesheet" href="/styles.css">
</head>
<body>
<header>
  <div class="logo">NEXUSCORP</div>
  <div class="tagline">Internal Team Wall</div>
  <nav><a href="#">Home</a><a href="#">Catalog</a><a href="#">Admin</a></nav>
</header>
<div class="container">
  <div class="live-box">
    <div class="live-title"><span class="dot"></span> LIVE ACTIVITY</div>
    <div id="ticker"></div>
  </div>

  <div class="post-box">
    <h2>Post to the wall</h2>
    <form id="post-form">
      <input id="f-name" class="field" type="text" placeholder="Your name" maxlength="40" required>
      <textarea id="f-text" class="field" rows="3" placeholder="Say something..." maxlength="500" required></textarea>
      <button class="post-btn" type="submit">Post</button>
    </form>
    <p class="note">All submissions pass through DeepClean v3 &mdash; active content is stripped automatically.</p>
  </div>

  <h2 class="wall-heading">Wall</h2>
  <div class="wall">
    ${wall}
  </div>
</div>
<footer>NexusCorp Internal &copy; <span id="year"></span></footer>
<script src="/app.js"></script>
</body>
</html>`;
}

const APP_JS = fs.readFileSync(path.join(PUBLIC_DIR, 'app.js'), 'utf8');
const STYLES_CSS = fs.readFileSync(path.join(PUBLIC_DIR, 'styles.css'), 'utf8');

// ---------------------------------------------------------------------------
// HTTP server
// ---------------------------------------------------------------------------
const server = http.createServer((req, res) => {
  const parsed = url.parse(req.url);
  const pathName = parsed.pathname || '/';
  const rawQuery = parsed.query || '';

  if (pathName === '/favicon.ico') {
    send(res, 204, {}, '');
    return;
  }

  const verdict = wafInspect(rawQuery);
  if (verdict.blocked) {
    sendHtml(res, 403, renderWafBlock(verdict.ruleId), { 'X-WAF-Status': 'blocked' });
    return;
  }

  const params = parseQuery(rawQuery);

  if (pathName === '/' && req.method === 'GET') {
    sendHtml(res, 200, renderPage(), {
      'Set-Cookie': 'sessionid=' + SESSION_ID + '; Path=/'
    });
    return;
  }

  if (pathName === '/api/comments' && req.method === 'POST') {
    readBody(req, data => {
      try {
        const body = JSON.parse(data);
        const name = deepClean(String(body.name || '')).slice(0, 40) || 'Anonymous';
        const text = deepClean(String(body.text || ''));
        if (!text) {
          send(res, 400, { 'Content-Type': 'application/json' }, '{"error":"empty comment"}');
          return;
        }
        comments.push({ name, text });
        send(res, 200, { 'Content-Type': 'application/json' }, '{"status":"posted"}');
      } catch (e) {
        send(res, 400, { 'Content-Type': 'application/json' }, '{"error":"invalid json"}');
      }
    });
    return;
  }

  if (pathName === '/api/comments' && req.method === 'GET') {
    send(res, 200, { 'Content-Type': 'application/json' }, JSON.stringify({ comments }));
    return;
  }

  if (pathName === '/api/live-comments.js' && req.method === 'GET') {
    const items = comments.map(c => '["' + c.name + '","' + c.text + '"]').join(',');
    const body = 'window.NexusLive.render([' + items + ']);';
    send(res, 200, { 'Content-Type': 'application/javascript; charset=utf-8' }, body);
    return;
  }

  if (pathName === '/app.js') {
    send(res, 200, { 'Content-Type': 'application/javascript; charset=utf-8' }, APP_JS);
    return;
  }

  if (pathName === '/styles.css') {
    send(res, 200, { 'Content-Type': 'text/css; charset=utf-8' }, STYLES_CSS);
    return;
  }

  sendHtml(res, 404, render404());
});

server.listen(PORT, () => {
  console.log('NexusCorp team wall running on http://localhost:' + PORT);
});
