'use strict';

/* NexusCRM support console — internal ticketing service. */

const express = require('express');
const path = require('path');

const app = express();
const PORT = process.env.PORT || 9000;

app.disable('x-powered-by');
app.use(express.urlencoded({ extended: false, limit: '32kb' }));
app.use(express.static(path.join(__dirname, 'public'), { index: false }));

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------
function escapeHtml(s) {
  return String(s == null ? '' : s)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

// DeepClean v4 — inbound rich-text scrubber for ticket bodies.
function deepClean(input) {
  let s = String(input == null ? '' : input);

  // 1. Strip complete script blocks.
  s = s.replace(/<\s*script\b[^>]*>[\s\S]*?<\s*\/\s*script\s*>/gi, '');

  // 2. Strip remaining dangerous / layout-breaking tags (one pass).
  s = s.replace(
    /<\s*\/?\s*(script|iframe|frame|frameset|object|embed|applet|style|link|meta|base|form|input|button|textarea|select|option|svg|math|template|noscript)\b[^>]*>/gi,
    ''
  );

  // 3. Strip inline event handlers.
  s = s.replace(/\son[a-z]+\s*=\s*("[^"]*"|'[^']*'|[^\s>]+)/gi, '');

  // 4. Strip script-bearing URL schemes.
  s = s.replace(/javascript\s*:/gi, '');
  s = s.replace(/vbscript\s*:/gi, '');

  return s.slice(0, 4000);
}

// ---------------------------------------------------------------------------
// Security headers
// ---------------------------------------------------------------------------
const CSP =
  "default-src 'self'; " +
  "script-src 'self'; " +
  "style-src 'self' 'unsafe-inline'; " +
  "img-src 'self' data:; " +
  "object-src 'none'; " +
  "base-uri 'none'; " +
  "form-action 'self'; " +
  "frame-ancestors 'none'";

app.use((req, res, next) => {
  res.setHeader('Content-Security-Policy', CSP);
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('Referrer-Policy', 'same-origin');
  next();
});

// ---------------------------------------------------------------------------
// In-memory data. Restarting the server resets the queue.
// ---------------------------------------------------------------------------
const tickets = [
  {
    id: 'TCK-1042',
    subject: 'Duplicate charge on order #8841',
    requester: 'Maya Chen',
    email: 'maya.chen@acme.io',
    priority: 'High',
    status: 'Open',
    opened: '2026-11-30 09:14',
    messages: [
      {
        author: 'Maya Chen',
        role: 'customer',
        at: '09:14',
        body:
          '<p>Hi team,</p><p>I was charged <b>twice</b> for order ' +
          '<a href="/orders/8841">#8841</a>. Could you refund the duplicate?</p>' +
          '<p>Thanks!</p>'
      },
      {
        author: 'Dana K.',
        role: 'agent',
        at: '09:31',
        body:
          '<p>Hi Maya — sorry about that. I can see two authorizations on the ' +
          'account. I\'ve escalated it to billing and will confirm once the ' +
          'reversal clears.</p>'
      }
    ]
  },
  {
    id: 'TCK-1043',
    subject: 'SSO login loop after password reset',
    requester: 'Ravi Patel',
    email: 'ravi@northwind.dev',
    priority: 'Normal',
    status: 'Pending',
    opened: '2026-11-30 10:02',
    messages: [
      {
        author: 'Ravi Patel',
        role: 'customer',
        at: '10:02',
        body:
          '<p>After resetting my password I get bounced between the IdP and ' +
          'the app. Clearing cookies did not help.</p>'
      }
    ]
  },
  {
    id: 'TCK-1044',
    subject: 'Export to CSV missing custom fields',
    requester: 'Lena Ortiz',
    email: 'l.ortiz@globex.co',
    priority: 'Low',
    status: 'Open',
    opened: '2026-11-30 11:47',
    messages: [
      {
        author: 'Lena Ortiz',
        role: 'customer',
        at: '11:47',
        body:
          '<p>The CSV export only includes the default columns. Our custom ' +
          'fields <i>region</i> and <i>tier</i> are dropped.</p>'
      }
    ]
  }
];

function findTicket(id) {
  return tickets.find(t => t.id === id);
}

// ---------------------------------------------------------------------------
// Layout
// ---------------------------------------------------------------------------
function layout(title, body) {
  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>${escapeHtml(title)} — NexusCRM</title>
<link rel="stylesheet" href="/styles.css">
</head>
<body>
<header class="topbar">
  <div class="brand">NEXUS<span>CRM</span></div>
  <div class="crumb">Support Console</div>
  <div class="agent"><span class="live"></span> agent: dana.k</div>
</header>
${body}
<footer class="foot">
  NexusCRM 3.4.1 &middot; internal use only
</footer>
</body>
</html>`;
}

// ---------------------------------------------------------------------------
// Views
// ---------------------------------------------------------------------------
function renderIndex() {
  const rows = tickets
    .map(t => {
      const unread = t.messages.filter(m => m.role === 'customer').length;
      return `<tr>
        <td><a class="tid" href="/ticket/${encodeURIComponent(t.id)}">${escapeHtml(t.id)}</a></td>
        <td class="subj">${escapeHtml(t.subject)}</td>
        <td>${escapeHtml(t.requester)}</td>
        <td><span class="prio ${t.priority.toLowerCase()}">${escapeHtml(t.priority)}</span></td>
        <td><span class="status ${t.status.toLowerCase()}">${escapeHtml(t.status)}</span></td>
        <td class="num">${unread}</td>
      </tr>`;
    })
    .join('\n');

  return layout(
    'Support Queue',
    `<main class="wrap">
  <section class="hero">
    <h1>Support Queue</h1>
    <p>Three conversations need attention. Rich-text replies are rendered
       inline for the next agent.</p>
    <div class="badges">
      <span class="badge">Queue: live</span>
      <span class="badge">SSO: ok</span>
      <span class="badge">SLA: 4h</span>
    </div>
  </section>

  <div class="grid">
    <section class="panel">
      <h2>Open tickets</h2>
      <table class="queue">
        <thead>
          <tr><th>ID</th><th>Subject</th><th>Requester</th><th>Priority</th><th>Status</th><th class="num">Msgs</th></tr>
        </thead>
        <tbody>
          ${rows}
        </tbody>
      </table>
    </section>

    <aside class="panel ops">
      <h2>Ops note</h2>
      <ul>
        <li>Replies are visible to the whole support team.</li>
        <li>Keep customer data inside the console.</li>
        <li>Escalate billing issues to the finance queue.</li>
      </ul>
      <h3>Objective</h3>
      <p>Get an agent's console to execute
         <code>alert(document.domain)</code>.</p>
    </aside>
  </div>
</main>`
  );
}

function renderTicket(t) {
  const thread = t.messages
    .map(m => {
      const initial = escapeHtml((m.author || '?').charAt(0).toUpperCase());
      return `<article class="msg ${m.role}">
        <div class="avatar">${initial}</div>
        <div class="bubble">
          <div class="msg-head">
            <span class="who">${escapeHtml(m.author)}</span>
            <span class="role">${escapeHtml(m.role)}</span>
            <span class="at">${escapeHtml(m.at)}</span>
          </div>
          <div class="msg-body">${m.body}</div>
        </div>
      </article>`;
    })
    .join('\n');

  return layout(
    t.subject,
    `<main class="wrap narrow">
  <a class="back" href="/">&larr; Queue</a>

  <section class="panel ticket">
    <div class="ticket-head">
      <div>
        <h1>${escapeHtml(t.subject)}</h1>
        <div class="meta">
          <span class="tid">${escapeHtml(t.id)}</span>
          <span>&middot;</span>
          <span>${escapeHtml(t.requester)} &lt;${escapeHtml(t.email)}&gt;</span>
          <span>&middot;</span>
          <span>opened ${escapeHtml(t.opened)}</span>
        </div>
      </div>
      <div class="tags">
        <span class="prio ${t.priority.toLowerCase()}">${escapeHtml(t.priority)}</span>
        <span class="status ${t.status.toLowerCase()}">${escapeHtml(t.status)}</span>
      </div>
    </div>

    <div class="thread">
      ${thread}
    </div>

    <form class="reply" method="POST" action="/ticket/${encodeURIComponent(t.id)}/reply">
      <label for="body">Reply as agent</label>
      <textarea id="body" name="body" rows="5"
        placeholder="Write a reply&hellip; HTML is allowed."></textarea>
      <div class="hint">Rich text is supported.</div>
      <button type="submit">Send reply</button>
    </form>
  </section>
</main>`
  );
}

// ---------------------------------------------------------------------------
// Routes
// ---------------------------------------------------------------------------
app.get('/', (req, res) => {
  res.type('html').send(renderIndex());
});

app.get('/ticket/:id', (req, res) => {
  const t = findTicket(req.params.id);
  if (!t) {
    res.status(404).type('html').send(layout('Not found', '<main class="wrap"><h1>404 — Ticket not found</h1></main>'));
    return;
  }
  res.type('html').send(renderTicket(t));
});

app.post('/ticket/:id/reply', (req, res) => {
  const t = findTicket(req.params.id);
  if (!t) {
    res.status(404).send('Ticket not found');
    return;
  }
  const raw = String(req.body.body || '').trim();
  if (!raw) {
    res.redirect(303, '/ticket/' + encodeURIComponent(t.id));
    return;
  }
  t.messages.push({
    author: 'Dana K.',
    role: 'agent',
    at: new Date().toISOString().slice(11, 16),
    body: deepClean(raw)
  });
  res.redirect(303, '/ticket/' + encodeURIComponent(t.id));
});

// ---------------------------------------------------------------------------
// Legacy telemetry endpoint for the status widget.
// ---------------------------------------------------------------------------
app.get('/api/telemetry', (req, res) => {
  const cb =
    typeof req.query.callback === 'string' && req.query.callback
      ? req.query.callback
      : 'cb';
  const payload = {
    region: 'us-east-1',
    build: 'crm-3.4.1',
    activeAgents: 7,
    queueDepth: tickets.length,
    ts: new Date().toISOString()
  };
  res
    .type('application/javascript')
    .send('/* legacy telemetry - do not cache */\n' + cb + '(' + JSON.stringify(payload) + ');\n');
});

app.get('/favicon.ico', (req, res) => res.status(204).end());

app.listen(PORT, () => {
  console.log('NexusCRM support console on http://localhost:' + PORT);
});
