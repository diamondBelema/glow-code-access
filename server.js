// One-time access gate for a Canva product link.
// Zero dependencies: Node >= 20 stdlib only.
//
// HOW IT WORKS
//   You generate  https://your-domain/a/<random-token>  per buyer, bound to
//   their email. First open from ... actually first CLAIM burns the token:
//   we record the buyer's IP + user-agent, set an httpOnly cookie, log the
//   claim, and 302-redirect to the current Canva product link.
//   Re-opening works from that same device/browser. Opening from another
//   device is refused. Tokens expire, can be revoked, and the Canva target
//   can be rotated from /admin (kills a leaked Canva link for new buyers).
//
// HONEST LIMIT (read the README): once the browser lands on canva.com the
// buyer can see/copy that URL. This gate stops casual forwarding of YOUR
// selling link and gives accountability; it cannot make a public Canva
// "anyone with the link" URL single-use. Rotating the Canva link is the
// real kill-switch.

import http from 'node:http';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { pathToFileURL } from 'node:url';

const DEFAULT_TARGET = 'https://canva.link/x0gb0iq53d6xssu';
const PRODUCT_NAME = 'JASMINE : BEAUTY AND SKINCARE — The Glow Code';
const SESSION_DAYS = 7;

const ADMIN_PASSWORD = process.env.ADMIN_PASSWORD || '';
const SESSION_SECRET = process.env.SESSION_SECRET || ADMIN_PASSWORD || 'dev-insecure-secret-change-me';
export const DATA_FILE = process.env.DATA_FILE || path.join(process.cwd(), 'data.json');
const TRUST_PROXY = process.env.TRUST_PROXY === '1';

// ---------- small helpers ----------
const sha256 = (s) => crypto.createHash('sha256').update(String(s)).digest('hex');
const hmac = (s) => crypto.createHmac('sha256', SESSION_SECRET).update(String(s)).digest('hex').slice(0, 43);
const esc = (s = '') => String(s).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const nowISO = () => new Date().toISOString();
const uid = () => crypto.randomBytes(6).toString('hex');
const normEmail = (s = '') => String(s).trim().toLowerCase();
const emailOk = (s) => /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(normEmail(s));

function safeEq(a, b) {
  const ha = sha256(a), hb = sha256(b);
  return crypto.timingSafeEqual(Buffer.from(ha), Buffer.from(hb));
}

function clientIp(req) {
  if (TRUST_PROXY) {
    const xff = req.headers['x-forwarded-for'];
    if (xff) return String(xff).split(',')[0].trim();
  }
  return req.socket.remoteAddress || 'unknown';
}
const fingerprint = (req) => sha256(`${clientIp(req)}|${req.headers['user-agent'] || ''}`);
const baseUrl = (req) => {
  const proto = req.headers['x-forwarded-proto'] || (req.socket.encrypted ? 'https' : 'http');
  return `${proto}://${req.headers.host}`;
};

function parseCookies(req) {
  const out = {};
  for (const part of String(req.headers.cookie || '').split(';')) {
    const i = part.indexOf('=');
    if (i > 0) out[part.slice(0, i).trim()] = part.slice(i + 1).trim();
  }
  return out;
}
function sessionCookie(req, res, value, maxAgeSec) {
  const secure = req.headers['x-forwarded-proto'] === 'https' ||
    (req.socket.encrypted === true);
  res.setHeader('Set-Cookie',
    `glow_access=${encodeURIComponent(value)}; HttpOnly; Path=/; Max-Age=${maxAgeSec}; SameSite=Lax${secure ? '; Secure' : ''}`);
}

// ---------- store (JSON file, atomic writes) ----------
function loadStore(targetDefault) {
  try {
    const raw = fs.readFileSync(DATA_FILE, 'utf8');
    const data = JSON.parse(raw);
    if (Array.isArray(data.tokens)) return { targetUrl: data.targetUrl || targetDefault, tokens: data.tokens };
  } catch { /* first run */ }
  return { targetUrl: targetDefault, tokens: [] };
}
let store = loadStore(process.env.TARGET_URL || DEFAULT_TARGET);
function saveStore() {
  const tmp = DATA_FILE + '.tmp';
  fs.mkdirSync(path.dirname(DATA_FILE), { recursive: true });
  fs.writeFileSync(tmp, JSON.stringify(store, null, 2));
  fs.renameSync(tmp, DATA_FILE);
}

// ---------- rate limit (in-memory, per IP, claim attempts) ----------
const attempts = new Map();
function rateLimited(ip) {
  const cutoff = Date.now() - 10 * 60 * 1000;
  const list = (attempts.get(ip) || []).filter((t) => t > cutoff);
  list.push(Date.now());
  attempts.set(ip, list);
  return list.length > 15;
}

// ---------- pages ----------
const layout = (title, body) => `<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex, nofollow"><title>${esc(title)}</title>
<style>
  body{margin:0;font-family:Georgia,'Times New Roman',serif;background:#faf6f0;color:#3d2c29}
  .wrap{max-width:640px;margin:0 auto;padding:48px 20px 64px}
  .kicker{letter-spacing:.35em;font-size:11px;color:#b98a7a;text-transform:uppercase;text-align:center}
  h1{font-weight:400;font-size:34px;text-align:center;margin:10px 0 4px}
  h1 em{color:#c98a94}
  .sub{text-align:center;color:#8a736c;font-style:italic;margin-bottom:32px}
  .card{background:#fff;border:1px solid #eadfd6;border-radius:14px;padding:28px;box-shadow:0 10px 30px rgba(120,80,60,.07)}
  label{display:block;font-size:12px;letter-spacing:.15em;text-transform:uppercase;color:#8a736c;margin:16px 0 6px}
  input,select,textarea{width:100%;box-sizing:border-box;padding:12px;border:1px solid #ddd2c7;border-radius:8px;font-size:16px;font-family:inherit;background:#fff}
  button{width:100%;padding:14px;margin-top:22px;border:0;border-radius:8px;background:#3d2c29;color:#faf6f0;font-size:16px;font-family:inherit;cursor:pointer}
  button:hover{background:#573f3a}
  button.secondary{background:#efe4da;color:#3d2c29}
  .err{background:#fbeae8;border:1px solid #e8b4ac;color:#8c2f26;border-radius:8px;padding:12px 16px;margin-bottom:18px;font-size:15px}
  .ok{background:#eef6ec;border:1px solid #b9d6ae;color:#2f5c26;border-radius:8px;padding:12px 16px;margin-bottom:18px}
  .fine{font-size:13px;color:#9a857d;line-height:1.6}
  .linkbox{word-break:break-all;background:#faf6f0;border:1px dashed #cbb6a6;border-radius:8px;padding:14px;font-family:ui-monospace,monospace;font-size:14px}
  table{width:100%;border-collapse:collapse;font-size:13px}
  th,td{text-align:left;padding:8px 6px;border-bottom:1px solid #f0e6dc;vertical-align:top}
  .pill{display:inline-block;padding:2px 9px;border-radius:99px;font-size:11px;background:#efe4da}
  .pill.on{background:#e7f2e2}.pill.bad{background:#fbeae8;color:#8c2f26}
  form.inline button{width:auto;margin-top:0;padding:6px 12px;font-size:13px}
  code{font-family:ui-monospace,monospace}
</style></head><body><div class="wrap">
<div class="kicker">Jasmine</div>
<h1>The Glow <em>Code</em></h1>
<div class="sub">Your ultimate skincare &amp; beauty guide — private delivery</div>
${body}
</div></body></html>`;

const claimPage = (token, t, error = '') => layout('Open your copy', `
  <div class="card">
    ${error ? `<div class="err">${esc(error)}</div>` : ''}
    <p style="font-size:17px;line-height:1.6">This is a <strong>single-buyer access link</strong> for
    <strong>${esc(PRODUCT_NAME)}</strong>.</p>
    <p class="fine">Confirm the email you bought with to open your copy. This link is registered to
    that email and to this device/browser, and its use is logged. It is non-transferable —
    sharing it will get it revoked. Your link expires
    <strong>${esc(new Date(t.expiresAt).toLocaleString())}</strong>.</p>
    <form method="post" action="/a/${esc(token)}">
      <label for="email">Your email</label>
      <input id="email" name="email" type="email" required autocomplete="email"
             placeholder="you@example.com" value="${esc(t.email)}">
      <label style="text-transform:none;letter-spacing:0;font-size:14px">
        <input type="checkbox" required style="width:auto"> I understand this access is for me only
        and may not be shared, resold or redistributed.
      </label>
      <button type="submit">Open my copy →</button>
    </form>
  </div>`);

const deadPage = (msg) => layout('Link no longer valid', `
  <div class="card"><div class="err">${esc(msg)}</div>
  <p class="fine">If you just bought this, message the seller with your payment name/email and
  order details — they can issue a replacement. Please don't share your link: every claim is
  logged against the buyer's email and device.</p></div>`);

// ---------- auth ----------
function adminOk(req) {
  if (!ADMIN_PASSWORD) return false;
  const h = String(req.headers.authorization || '');
  if (!h.startsWith('Basic ')) return false;
  let decoded = '';
  try { decoded = Buffer.from(h.slice(6), 'base64').toString('utf8'); } catch { return false; }
  const i = decoded.indexOf(':');
  if (i < 0) return false;
  return safeEq(decoded.slice(0, i), 'admin') && safeEq(decoded.slice(i + 1), ADMIN_PASSWORD);
}
function requireAdmin(req, res) {
  if (adminOk(req)) return true;
  res.writeHead(401, { 'WWW-Authenticate': 'Basic realm="Glow Code seller admin", charset="UTF-8"' });
  res.end('Admin login required.');
  return false;
}

// ---------- body parsing ----------
function readBody(req) {
  return new Promise((resolve, reject) => {
    let size = 0; const chunks = [];
    req.on('data', (c) => { size += c.length; if (size > 65536) reject(new Error('body too large')); else chunks.push(c); });
    req.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
    req.on('error', reject);
  });
}
const form = (raw) => Object.fromEntries(new URLSearchParams(raw));

// ---------- token ops ----------
function createToken({ email, name = '', note = '', hours = 72 }) {
  email = normEmail(email);
  if (!emailOk(email)) throw new Error('invalid buyer email');
  hours = Math.min(24 * 60, Math.max(1, Number(hours) || 72));
  const token = crypto.randomBytes(32).toString('base64url');
  const t = {
    id: uid(), hash: sha256(token), email,
    name: String(name).slice(0, 120), note: String(note).slice(0, 300),
    createdAt: nowISO(), expiresAt: new Date(Date.now() + hours * 3600e3).toISOString(),
    revoked: false, claimedAt: null, claimIp: null, claimUa: null, claimFp: null,
    visits: [],
  };
  store.tokens.push(t); saveStore();
  return { token, record: t };
}
const byToken = (token) => store.tokens.find((t) => safeEq(t.hash, sha256(token)));
const publicView = (t) => ({
  id: t.id, email: t.email, name: t.name, note: t.note, createdAt: t.createdAt,
  expiresAt: t.expiresAt, revoked: t.revoked, claimedAt: t.claimedAt,
  claimIp: t.claimIp, claimUa: t.claimUa, visits: t.visits.length,
});
const hasSession = (req, t) => {
  const c = parseCookies(req).glow_access || '';
  const [id, sig] = c.split('.');
  return id === t.id && sig && safeEq(sig, hmac(`${t.id}.${t.hash}`));
};
const sessionAgeOk = (t) => t.claimedAt && (Date.now() - new Date(t.claimedAt).getTime()) < SESSION_DAYS * 86400e3;

// ---------- server ----------
export function createServer() {
  const server = http.createServer(async (req, res) => {
    const url = new URL(req.url, 'http://x');
    const p = url.pathname;
    res.setHeader('Cache-Control', 'no-store');
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('Referrer-Policy', 'no-referrer');
    try {
      // health
      if (p === '/healthz') {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        return res.end(JSON.stringify({ ok: true, tokens: store.tokens.length }));
      }

      // landing
      if (p === '/' && req.method === 'GET') {
        res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
        return res.end(layout('Private access', `<div class="card">
          <p style="font-size:17px;line-height:1.6">This is the private delivery door for
          <strong>${esc(PRODUCT_NAME)}</strong>.</p>
          <p class="fine">You need a personal one-time link from the seller to get in — open the
          exact link you were sent (it starts with <code>/a/…</code>). Links are tied to one
          buyer's email and device, expire automatically, and every use is logged.
          Lost yours? Message the seller with your payment email for a replacement.</p>
        </div>`));
      }

      // ---------- buyer gate ----------
      const m = p.match(/^\/a\/([\w-]+)$/);
      if (m) {
        const token = m[1];
        const t = byToken(token);
        if (!t) { res.writeHead(404, { 'Content-Type': 'text/html' }); return res.end(deadPage('This link is invalid.')); }
        if (t.revoked) { res.writeHead(410, { 'Content-Type': 'text/html' }); return res.end(deadPage('This link has been revoked by the seller.')); }

        if (t.claimedAt) {
          // reopen: same device (fingerprint) or our session cookie
          if (sessionAgeOk(t) && (hasSession(req, t) || fingerprint(req) === t.claimFp)) {
            t.visits.push({ at: nowISO(), ip: clientIp(req), ua: (req.headers['user-agent'] || '').slice(0, 200) });
            t.visits = t.visits.slice(-49); saveStore();
            sessionCookie(req, res, `${t.id}.${hmac(`${t.id}.${t.hash}`)}`, SESSION_DAYS * 86400);
            res.writeHead(302, { Location: store.targetUrl });
            return res.end();
          }
          res.writeHead(403, { 'Content-Type': 'text/html' });
          return res.end(deadPage('This link has already been opened on another device. Access is one buyer, one device — message the seller if you switched phones/computers and they can move it for you.'));
        }

        if (Date.now() > new Date(t.expiresAt).getTime()) {
          res.writeHead(410, { 'Content-Type': 'text/html' });
          return res.end(deadPage('This link has expired. Message the seller for a fresh one.'));
        }

        if (req.method === 'GET') {
          res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
          return res.end(claimPage(token, t));
        }
        if (req.method === 'POST') {
          if (rateLimited(clientIp(req))) {
            res.writeHead(429, { 'Content-Type': 'text/html' });
            return res.end(deadPage('Too many attempts. Wait a few minutes and try again.'));
          }
          const body = form(await readBody(req));
          if (!safeEq(normEmail(body.email || ''), t.email)) {
            res.writeHead(403, { 'Content-Type': 'text/html' });
            return res.end(claimPage(token, t, 'That email doesn\'t match this link. Use the exact email you bought with — the link itself is not burnt by a wrong try.'));
          }
          t.claimedAt = nowISO();
          t.claimIp = clientIp(req);
          t.claimUa = String(req.headers['user-agent'] || '').slice(0, 300);
          t.claimFp = fingerprint(req);
          t.visits.push({ at: t.claimedAt, ip: t.claimIp, ua: t.claimUa });
          saveStore();
          sessionCookie(req, res, `${t.id}.${hmac(`${t.id}.${t.hash}`)}`, SESSION_DAYS * 86400);
          res.writeHead(302, { Location: store.targetUrl });
          return res.end();
        }
      }

      // ---------- admin API (used by cli.js) ----------
      if (p === '/api/tokens' && req.method === 'POST') {
        if (!requireAdmin(req, res)) return;
        const body = JSON.parse(await readBody(req) || '{}');
        const { token, record } = createToken(body);
        const base = baseUrl(req);
        res.writeHead(201, { 'Content-Type': 'application/json' });
        return res.end(JSON.stringify({ url: `${base}/a/${token}`, id: record.id, email: record.email, expiresAt: record.expiresAt }));
      }
      if (p === '/api/tokens' && req.method === 'GET') {
        if (!requireAdmin(req, res)) return;
        res.writeHead(200, { 'Content-Type': 'application/json' });
        return res.end(JSON.stringify(store.tokens.map(publicView)));
      }

      // ---------- admin pages ----------
      if (p === '/admin' && req.method === 'GET') {
        if (!requireAdmin(req, res)) return;
        const fresh = url.searchParams.get('new');
        const freshId = url.searchParams.get('id');
        const rows = [...store.tokens].reverse().map((t) => `
          <tr>
            <td><strong>${esc(t.email)}</strong>${t.name ? `<br><span class="fine">${esc(t.name)}</span>` : ''}${t.note ? `<br><span class="fine">${esc(t.note)}</span>` : ''}</td>
            <td>${esc(new Date(t.createdAt).toLocaleString())}<br><span class="fine">exp ${esc(new Date(t.expiresAt).toLocaleDateString())}</span></td>
            <td>${t.revoked ? '<span class="pill bad">revoked</span>'
              : t.claimedAt ? `<span class="pill on">claimed</span><br><span class="fine">${esc(new Date(t.claimedAt).toLocaleString())}<br>${esc(t.claimIp || '')}<br>${esc((t.claimUa || '').slice(0, 60))}</span>`
              : '<span class="pill">awaiting buyer</span>'}</td>
            <td>${t.revoked ? '' : `<form class="inline" method="post" action="/admin/revoke"><input type="hidden" name="id" value="${esc(t.id)}"><button class="secondary" type="submit">Revoke</button></form>`}</td>
          </tr>`).join('');
        res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
        return res.end(layout('Seller admin', `
          ${fresh ? `<div class="ok"><strong>New buyer link — copy it now</strong> (shown once, for ${esc(freshId ? (store.tokens.find(x => x.id === freshId)?.email || '') : '')}):<br><br>
            <div class="linkbox" id="fresh">${esc(fresh)}</div>
            <button class="secondary" onclick="navigator.clipboard.writeText(document.getElementById('fresh').textContent)">Copy link</button></div>` : ''}
          <div class="card">
            <h2 style="font-weight:400;margin-top:0">Generate a one-time buyer link</h2>
            <form method="post" action="/admin/create">
              <label>Buyer email (required — link is bound to it)</label>
              <input name="email" type="email" required placeholder="buyer@example.com">
              <label>Buyer name (optional)</label>
              <input name="name" type="text" placeholder="e.g. Aisha">
              <label>Expires after</label>
              <select name="hours">
                <option value="24">24 hours</option>
                <option value="72" selected>3 days</option>
                <option value="168">7 days</option>
                <option value="720">30 days</option>
              </select>
              <label>Note / order ref (optional)</label>
              <input name="note" type="text" placeholder="e.g. Gumroad order #1234">
              <button type="submit">Generate link</button>
            </form>
            <p class="fine">Send the buyer only that link. It burns on first claim (email must match),
            then re-opens for 7 days on that same device/browser only. CLI alternative:
            <code>node cli.js gen buyer@example.com</code></p>
            <hr style="border:0;border-top:1px solid #f0e6dc;margin:26px 0">
            <h2 style="font-weight:400">Product link (Canva target)</h2>
            <p class="fine">Buyers are redirected here after claiming. If a Canva link leaks, make a new
            share link in Canva, paste it here — new claims get the new one.</p>
            <form method="post" action="/admin/target">
              <input name="target" type="url" required value="${esc(store.targetUrl)}">
              <button class="secondary" type="submit">Update product link</button>
            </form>
            <p class="fine"><a href="/admin/export.csv">Download audit log (CSV)</a></p>
          </div>
          <div class="card" style="margin-top:18px">
            <h2 style="font-weight:400;margin-top:0">Issued links (${store.tokens.length})</h2>
            ${store.tokens.length ? `<table><tr><th>Buyer</th><th>Issued</th><th>Status</th><th></th></tr>${rows}</table>`
              : '<p class="fine">None yet.</p>'}
          </div>`));
      }

      if (p === '/admin/create' && req.method === 'POST') {
        if (!requireAdmin(req, res)) return;
        const body = form(await readBody(req));
        try {
          const { token, record } = createToken(body);
          const base = baseUrl(req);
          res.writeHead(302, { Location: `/admin?new=${encodeURIComponent(base + '/a/' + token)}&id=${record.id}` });
          return res.end();
        } catch (e) {
          res.writeHead(400, { 'Content-Type': 'text/plain' }); return res.end(e.message);
        }
      }

      if (p === '/admin/revoke' && req.method === 'POST') {
        if (!requireAdmin(req, res)) return;
        const body = form(await readBody(req));
        const t = store.tokens.find((x) => x.id === body.id);
        if (t) { t.revoked = true; saveStore(); }
        res.writeHead(302, { Location: '/admin' }); return res.end();
      }

      if (p === '/admin/target' && req.method === 'POST') {
        if (!requireAdmin(req, res)) return;
        const body = form(await readBody(req));
        try {
          const u = new URL(body.target);
          if (u.protocol !== 'https:') throw new Error('nope');
          store.targetUrl = u.toString(); saveStore();
        } catch { /* keep old */ }
        res.writeHead(302, { Location: '/admin' }); return res.end();
      }

      if (p === '/admin/export.csv' && req.method === 'GET') {
        if (!requireAdmin(req, res)) return;
        const cols = ['id', 'email', 'name', 'note', 'createdAt', 'expiresAt', 'revoked', 'claimedAt', 'claimIp', 'claimUa'];
        const csv = [cols.join(',')].concat(store.tokens.map((t) =>
          cols.map((c) => `"${String(t[c] ?? '').replaceAll('"', '""')}"`).join(','))).join('\n');
        res.writeHead(200, { 'Content-Type': 'text/csv', 'Content-Disposition': 'attachment; filename="glow-code-access-log.csv"' });
        return res.end(csv);
      }

      res.writeHead(404, { 'Content-Type': 'text/html' });
      res.end(layout('Not found', '<div class="card"><p>Nothing here.</p></div>'));
    } catch (e) {
      console.error(e);
      if (!res.headersSent) res.writeHead(500, { 'Content-Type': 'text/plain' });
      res.end('Something went wrong — try again.');
    }
  });
  return server;
}

const isMain = process.argv[1] && import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href;
if (isMain) {
  if (!ADMIN_PASSWORD) console.warn('WARNING: ADMIN_PASSWORD not set — /admin is locked and the API will refuse. Set it in the environment.');
  else if (ADMIN_PASSWORD.length < 12) console.warn('WARNING: ADMIN_PASSWORD is short; use 16+ random characters.');
  const port = Number(process.env.PORT || 3000);
  createServer().listen(port, '0.0.0.0', () =>
    console.log(`Glow Code access gate on :${port}  (target: ${store.targetUrl})`));
}
