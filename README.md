# Glow Code — one-time access gate for your Canva product link

Your product right now is this Canva link (checked live: it resolves to the
2-page design **“JASMINE : BEAUTY AND SKINCARE” / The Glow Code**, viewable by
anyone who has it):

```
https://canva.link/x0gb0iq53d6xssu
```

This little app sits in front of that exact link. Per sale you generate a
unique link like `https://your-domain/a/AbC123…`, bound to the buyer's email.
First claim burns it to that buyer's device; forwarding it to anyone else gets
refused. No dependencies — plain Node ≥ 20.

## Read this first: what this can and cannot do

**Canva's “anyone with the link” URL cannot be made truly one-time by anyone.**
The moment a buyer's browser lands on `canva.com/design/…`, they can see and
copy that address, screenshot, or use Canva's own Share button. I verified
Canva also blocks embedding/wrapping (`frame-ancestors` CSP), so nobody can
put a watermarked viewer around this link either.

So layer it like this — this is the honest, working setup:

1. **This gate (built):** stops casual forwarding of *your selling link*,
   requires the buyer's purchase email, binds first use to one device/browser,
   expires, is revocable, and logs email + IP + browser + time for every claim.
   A buyer who posts *your* link gives strangers a dead page.
2. **Rotation (your kill-switch):** if a buyer shares the revealed Canva URL,
   make a fresh share link in Canva and paste it into `/admin` → “Product link”.
   The leaked one is dead for everyone; your gate instantly serves the new one.
3. **Deterrent:** the claim page states access is logged to their email/device
   and non-transferable. People share less when a leak points back at them.
4. **Strongest upgrade later (recommended once you're selling steadily):**
   stop delivering the Canva link at all. Export the design as PDF/images,
   host the files privately, and deliver a *per-buyer watermarked* copy
   (buyer email printed on the pages) through this same gate. Screenshots then
   identify the leaker. And/or switch Canva sharing to **specific people**
   (invite the buyer's Canva-account email as Viewer) — then only their logged-in
   account can open it at all. Both are bigger changes than a redirect gate;
   this app is the correct first layer for “manual DM sales of this exact link”.

## How a sale works

1. Buyer pays you (DM / payment link / whatever you use today).
2. You generate their link — `/admin` page on your deployed gate, or the CLI:
   ```bash
   GATE_URL=https://your-domain ADMIN_PASSWORD=… \
     node cli.js gen buyer@example.com --name Aisha --hours 72 --note "order 1234"
   ```
3. You send **only** that `…/a/…` link. Never send the raw `canva.link` again.
4. Buyer opens it, confirms the email they bought with + the licence tickbox.
   The link burns to their device, the claim is logged, and they're redirected
   to your Canva design. Same phone/laptop can re-open for 7 days; a different
   device is refused with “message the seller” (so legit phone→laptop switchers
   just DM you and you issue/move access — you stay in control).
5. Wrong-email guesses don't burn the link (buyers mistype; attackers guessing
   the email still can't claim without it — and guessing is rate-limited).

## Run it locally (right now, on this machine)

```bash
cd ~/Projects/glow-code-access
ADMIN_PASSWORD='pick-a-long-random-password' npm start
# open http://localhost:3000/admin   (login: user `admin`, that password)
```

There's currently a demo instance configured by a local `.env.local`-style
run — see the notes you were given with this code for the port/password and a
sample test link (bound to `test@example.com` so you can click through it).

## Deploy free (so buyers can reach it)

The gate must be on a public HTTPS URL or buyers can't use your links.

**Option A — Render (fastest, blueprint included)**
1. Push this folder to a new GitHub repo.
2. Render → *New +* → *Blueprint* → pick the repo (it reads `render.yaml`).
3. Set `ADMIN_PASSWORD` in the dashboard to a long random value. Done —
   your links look like `https://glow-code-access.onrender.com/a/…`.
4. ⚠️ Free tier storage is ephemeral: `data.json` (issued links + audit log)
   resets on redeploy. Fine if you generate-and-send promptly; for durability
   use a paid persistent disk, a small VPS (Option B), or ask for the
   Redis-backed store upgrade before volume grows.

**Option B — any cheap VPS / your own machine + tunnel**
```bash
ADMIN_PASSWORD='…' TARGET_URL='https://canva.link/x0gb0iq53d6xssu' TRUST_PROXY=1 \
  DATA_FILE=/data/data.json node server.js
```
A Dockerfile is included (`docker build -t glow-access .`). If you run it on
your home machine, expose it with a tunnel (Cloudflare Tunnel, Tailscale
Funnel, ngrok) — just remember links die when the machine sleeps.

**After deploy:** set `GATE_URL` when using the CLI (see above) so generated
links carry your public domain, then generate your first real link from
`/admin` or the CLI and test it once yourself end-to-end (use a throwaway
buyer email, claim it, confirm you land on the Canva design).

## Rotating a leaked Canva link

1. In Canva, open the design → **Share** → link settings: turn link sharing
   off, create a new link (or generate a new share link), copy it.
2. `/admin` → **Product link (Canva target)** → paste the new link → Update.
3. Everyone claiming from now on gets the new link. The old leaked `canva.link`
   opens nothing. (Already-claimed buyers keep the old target until they next
   re-open — they'll get the new one then. If the leak is urgent, revoke their
   token in `/admin` and issue a replacement.)

## Admin cheat-sheet

| Path | What |
|---|---|
| `/admin` | Generate links, see every claim (email, IP, browser, time), revoke, rotate target |
| `/admin/export.csv` | Audit log download — your fraud evidence |
| `/a/<token>` | The buyer link you actually send |
| `/healthz` | Liveness check |

CLI: `gen` / `list` / `revoke <id>` (see `node cli.js`).

## Files

- `server.js` — the whole gate (zero dependencies; tokens are stored only as
  SHA-256 hashes, cookies are `HttpOnly`, pages are `no-store`/`noindex`).
- `cli.js` — link generator for your terminal.
- `test/gate.test.js` — end-to-end tests (`npm test`): wrong-email doesn't
  burn, right email claims → redirects to the exact Canva link, second device
  refused, revoked links dead, audit log written.
- `render.yaml`, `Dockerfile`, `.env.example` — deployment.
