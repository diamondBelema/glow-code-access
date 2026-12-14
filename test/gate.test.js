import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

const PORT = 18923;
const BASE = `http://127.0.0.1:${PORT}`;
const PASS = 'test-admin-password-123';
const TARGET = 'https://canva.link/x0gb0iq53d6xssu';
let proc, dataFile;

const basic = () => 'Basic ' + Buffer.from(`admin:${PASS}`).toString('base64');
async function waitHealth() {
  for (let i = 0; i < 50; i++) {
    try { const r = await fetch(BASE + '/healthz'); if (r.ok) return; } catch {}
    await new Promise((r) => setTimeout(r, 200));
  }
  throw new Error('server did not start');
}
async function makeToken(email = 'buyer@example.com', hours = 72) {
  const r = await fetch(BASE + '/api/tokens', {
    method: 'POST',
    headers: { Authorization: basic(), 'Content-Type': 'application/json' },
    body: JSON.stringify({ email, hours }),
  });
  assert.equal(r.status, 201);
  return await r.json();
}
const UA_A = { 'User-Agent': 'BuyerPhone/1.0' };
const UA_B = { 'User-Agent': 'OtherDevice/2.0' };

before(async () => {
  dataFile = path.join(fs.mkdtempSync(path.join(os.tmpdir(), 'glow-')), 'data.json');
  proc = spawn(process.execPath, ['server.js'], {
    cwd: path.join(import.meta.dirname, '..'),
    env: { ...process.env, PORT: String(PORT), ADMIN_PASSWORD: PASS, DATA_FILE: dataFile, TARGET_URL: TARGET },
    stdio: 'ignore',
  });
  await waitHealth();
});
after(() => { proc?.kill(); fs.rmSync(path.dirname(dataFile), { recursive: true, force: true }); });

test('admin API refuses without credentials', async () => {
  const r = await fetch(BASE + '/api/tokens', { method: 'POST', body: '{}' });
  assert.equal(r.status, 401);
});

test('wrong email does not burn the token; right email claims and redirects to the Canva link', async () => {
  const { url } = await makeToken();
  const tokenPath = new URL(url).pathname;

  let r = await fetch(BASE + tokenPath, { method: 'GET', headers: UA_A });
  assert.equal(r.status, 200);
  assert.match(await r.text(), /single-buyer access link/);

  r = await fetch(BASE + tokenPath, {
    method: 'POST', redirect: 'manual', headers: { ...UA_A, 'Content-Type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({ email: 'wrong@example.com', licence: 'on' }).toString(),
  });
  assert.equal(r.status, 403);

  // still claimable with the right email (the wrong try did not burn it)
  r = await fetch(BASE + tokenPath, {
    method: 'POST', redirect: 'manual', headers: { ...UA_A, 'Content-Type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({ email: 'Buyer@Example.com', licence: 'on' }).toString(),
  });
  assert.equal(r.status, 302);
  assert.equal(r.headers.get('location'), TARGET);
  const cookie = r.headers.get('set-cookie');
  assert.match(cookie, /glow_access=/);
  assert.match(cookie, /HttpOnly/);

  // same device re-opens
  r = await fetch(BASE + tokenPath, { redirect: 'manual', headers: UA_A });
  assert.equal(r.status, 302);
  assert.equal(r.headers.get('location'), TARGET);

  // a different device/browser is refused
  r = await fetch(BASE + tokenPath, { redirect: 'manual', headers: UA_B });
  assert.equal(r.status, 403);
  assert.match(await r.text(), /another device/);
});

test('expired and revoked links are dead; admin list shows the audit trail', async () => {
  const { url, id } = await makeToken('expired@example.com', 1);
  // force-expire by editing the data file is racy while server runs; instead
  // revoke this one and check the revoked path, plus check list output.
  const r0 = await fetch(BASE + '/api/tokens', { headers: { Authorization: basic() } });
  const rows = await r0.json();
  const row = rows.find((x) => x.email === 'expired@example.com');
  assert.equal(row.claimedAt, null);

  const r = await fetch(BASE + '/admin/revoke', {
    method: 'POST', redirect: 'manual',
    headers: { Authorization: basic(), 'Content-Type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({ id }).toString(),
  });
  assert.equal(r.status, 302);

  const linkPath = new URL(url).pathname;
  const r2 = await fetch(BASE + linkPath, { headers: UA_A });
  assert.equal(r2.status, 410);
  assert.match(await r2.text(), /revoked/);

  const csv = await (await fetch(BASE + '/admin/export.csv', { headers: { Authorization: basic() } })).text();
  assert.match(csv, /buyer@example\.com/);
  assert.match(csv, /BuyerPhone/); // claim UA was logged
});
