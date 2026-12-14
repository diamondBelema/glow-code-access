#!/usr/bin/env node
// Generate / list / revoke buyer links against the deployed gate.
//
//   GATE_URL=https://your-domain ADMIN_PASSWORD=... \
//     node cli.js gen buyer@example.com --name Aisha --hours 72 --note "order 1234"
//   node cli.js list
//   node cli.js revoke <id>
//
// Flags override env vars: --base URL --password SECRET

const args = process.argv.slice(2);
const cmd = args[0];
const flag = (name, dflt) => {
  const i = args.indexOf(`--${name}`);
  return i >= 0 && args[i + 1] ? args[i + 1] : dflt;
};
const base = (flag('base', process.env.GATE_URL || process.env.BASE_URL || '')).replace(/\/$/, '');
const password = flag('password', process.env.ADMIN_PASSWORD || '');
const positional = args.filter((a, i) => !a.startsWith('--') && !(i > 0 && args[i - 1].startsWith('--'))).slice(1);

async function api(method, pathName, body) {
  if (!base) { console.error('Set GATE_URL (your deployed gate, e.g. https://access.example.com) or pass --base.'); process.exit(2); }
  if (!password) { console.error('Set ADMIN_PASSWORD or pass --password.'); process.exit(2); }
  const res = await fetch(base + pathName, {
    method,
    headers: {
      Authorization: 'Basic ' + Buffer.from(`admin:${password}`).toString('base64'),
      ...(body ? { 'Content-Type': 'application/json' } : {}),
    },
    body: body ? JSON.stringify(body) : undefined,
  });
  const text = await res.text();
  if (!res.ok) { console.error(`Gate returned ${res.status}: ${text}`); process.exit(1); }
  return text ? JSON.parse(text) : null;
}

if (cmd === 'gen') {
  const email = positional[0];
  if (!email) { console.error('Usage: node cli.js gen buyer@example.com [--name N] [--hours 72] [--note "..."]'); process.exit(2); }
  const out = await api('POST', '/api/tokens', {
    email, name: flag('name', ''), hours: Number(flag('hours', '72')), note: flag('note', ''),
  });
  console.log(out.url);
  console.error(`--- for ${out.email}, expires ${out.expiresAt}, id ${out.id}`);
} else if (cmd === 'list') {
  const rows = await api('GET', '/api/tokens');
  for (const r of rows) console.log(`${r.id}  ${r.email}  ${r.revoked ? 'REVOKED' : r.claimedAt ? 'claimed ' + r.claimedAt : 'awaiting'}  exp ${r.expiresAt}`);
} else if (cmd === 'revoke') {
  // revoke goes through the admin page endpoint (form) — reuse basic auth via API list + page post is
  // not available over JSON, so do a form POST with the same credentials.
  const id = positional[0];
  if (!id) { console.error('Usage: node cli.js revoke <id>'); process.exit(2); }
  const res = await fetch(base + '/admin/revoke', {
    method: 'POST', redirect: 'manual',
    headers: {
      Authorization: 'Basic ' + Buffer.from(`admin:${password}`).toString('base64'),
      'Content-Type': 'application/x-www-form-urlencoded',
    },
    body: new URLSearchParams({ id }).toString(),
  });
  if (![302, 303].includes(res.status)) { console.error(`Revoke failed: ${res.status}`); process.exit(1); }
  console.log(`revoked ${id}`);
} else {
  console.log('Usage:\n  node cli.js gen buyer@example.com [--name N] [--hours 72] [--note "..."]\n  node cli.js list\n  node cli.js revoke <id>\nEnv: GATE_URL, ADMIN_PASSWORD');
}
