// Lernkarten: Passwortschutz (Cookie), Sync-API (D1) und statische Seite (public/)
const COOKIE = 'lk_auth';
const MAX_FAILS = 8;
const FAIL_WINDOW_MS = 10 * 60 * 1000;
const enc = new TextEncoder();

async function hmacHex(secret, msg) {
  const key = await crypto.subtle.importKey('raw', enc.encode(secret), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  const sig = await crypto.subtle.sign('HMAC', key, enc.encode(msg));
  return [...new Uint8Array(sig)].map((b) => b.toString(16).padStart(2, '0')).join('');
}

function safeEqual(a, b) {
  if (a.length !== b.length) return false;
  let r = 0;
  for (let i = 0; i < a.length; i++) r |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return r === 0;
}

function getCookie(request, name) {
  const h = request.headers.get('Cookie') || '';
  for (const part of h.split(';')) {
    const i = part.indexOf('=');
    if (i > 0 && part.slice(0, i).trim() === name) return part.slice(i + 1).trim();
  }
  return '';
}

async function sessionToken(env) {
  return hmacHex(env.PASSWORD, 'lernkarten-session-v1');
}

async function isAuthed(request, env) {
  const c = getCookie(request, COOKIE);
  if (!c) return false;
  return safeEqual(c, await sessionToken(env));
}

function json(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' },
  });
}

function html(body, status = 200) {
  return new Response(body, {
    status,
    headers: { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store', 'X-Robots-Tag': 'noindex' },
  });
}

function loginPage(msg) {
  const m = msg ? `<p class="err" role="alert">${msg}</p>` : '';
  return `<!doctype html>
<html lang="de"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover">
<meta name="robots" content="noindex"><title>Lernkarten Login</title>
<style>
:root{--bg:#F1F4F8;--surface:#fff;--ink:#14202E;--mute:#5A6878;--line:#D9E0E8;--accent:#1D5FD1;--accent-ink:#fff;--bad:#C0392B;color-scheme:light}
@media (prefers-color-scheme:dark){:root{--bg:#0F161F;--surface:#17212D;--ink:#E8EEF5;--mute:#9BA9B8;--line:#2A3745;--accent:#6EA2FF;--accent-ink:#0B1626;--bad:#FF8B7B;color-scheme:dark}}
*{box-sizing:border-box}
body{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;background:var(--bg);color:var(--ink);font:16px/1.5 system-ui,-apple-system,'Segoe UI',sans-serif;padding:16px max(16px,env(safe-area-inset-right,0px)) 16px max(16px,env(safe-area-inset-left,0px))}
form{width:100%;max-width:360px;background:var(--surface);border:1px solid var(--line);border-radius:14px;padding:24px;display:flex;flex-direction:column;gap:14px}
h1{margin:0;font-size:1.4rem}
label{font-size:.9rem;color:var(--mute)}
input{font:inherit;color:var(--ink);background:var(--bg);border:1px solid var(--line);border-radius:10px;padding:12px;min-height:44px;width:100%}
button{font:inherit;font-weight:600;background:var(--accent);color:var(--accent-ink);border:0;border-radius:10px;padding:12px;min-height:44px;cursor:pointer}
input:focus-visible,button:focus-visible{outline:2px solid var(--accent);outline-offset:2px}
.err{margin:0;color:var(--bad);font-size:.9rem}
</style></head><body>
<form method="post" action="/login">
<h1>Lernkarten</h1>
<label for="pw">Passwort</label>
<input id="pw" name="password" type="password" autocomplete="current-password" autofocus required>
${m}
<button type="submit">Anmelden</button>
</form></body></html>`;
}

let schemaReady;
function ensureSchema(env) {
  if (!schemaReady) {
    schemaReady = env.DB.batch([
      env.DB.prepare('CREATE TABLE IF NOT EXISTS cards (id TEXT PRIMARY KEY, i INTEGER NOT NULL DEFAULT 0, r INTEGER NOT NULL DEFAULT 0, l INTEGER NOT NULL DEFAULT 0, due INTEGER NOT NULL DEFAULT 0, f INTEGER NOT NULL DEFAULT 0, t INTEGER NOT NULL DEFAULT 0)'),
      env.DB.prepare('CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL)'),
    ]).catch((e) => {
      schemaReady = undefined;
      throw e;
    });
  }
  return schemaReady;
}

async function handleLogin(request, env, url) {
  await ensureSchema(env);
  const ip = request.headers.get('CF-Connecting-IP') || 'local';
  const failKey = 'fail:' + ip;
  const now = Date.now();
  const row = await env.DB.prepare('SELECT value FROM meta WHERE key=?1').bind(failKey).first();
  let f = row ? JSON.parse(row.value) : { n: 0, t: now };
  if (now - f.t > FAIL_WINDOW_MS) f = { n: 0, t: now };
  if (f.n >= MAX_FAILS) return html(loginPage('Zu viele Versuche. Bitte in ein paar Minuten erneut probieren.'), 429);

  const form = await request.formData().catch(() => null);
  const given = form ? String(form.get('password') || '') : '';
  const ok = safeEqual(await hmacHex(given, 'cmp'), await hmacHex(env.PASSWORD, 'cmp'));
  if (!ok) {
    f.n += 1;
    await env.DB.prepare("INSERT INTO meta (key,value) VALUES (?1,?2) ON CONFLICT(key) DO UPDATE SET value=excluded.value")
      .bind(failKey, JSON.stringify(f)).run();
    await new Promise((r) => setTimeout(r, 1200));
    return html(loginPage('Passwort falsch.'), 401);
  }
  await env.DB.prepare('DELETE FROM meta WHERE key=?1').bind(failKey).run();
  const secure = url.protocol === 'https:' ? '; Secure' : '';
  return new Response(null, {
    status: 303,
    headers: {
      Location: '/',
      'Cache-Control': 'no-store',
      'Set-Cookie': `${COOKIE}=${await sessionToken(env)}; Path=/; Max-Age=31536000; HttpOnly; SameSite=Strict${secure}`,
    },
  });
}

const num = (v) => (Number.isFinite(+v) ? Math.trunc(+v) : 0);

async function handleSync(request, env) {
  let body;
  try {
    body = await request.json();
  } catch {
    return json({ error: 'bad json' }, 400);
  }
  await ensureSchema(env);
  const inCards = body && body.cards && typeof body.cards === 'object' ? body.cards : {};
  const m = (body && body.meta) || {};

  const row = await env.DB.prepare("SELECT value FROM meta WHERE key='state'").first();
  const st = row ? JSON.parse(row.value) : { exam: '', examT: 0, resetT: 0, hist: [] };

  const resetT = Math.max(num(st.resetT), num(m.resetT));
  const stmts = [];
  if (resetT > num(st.resetT)) stmts.push(env.DB.prepare('DELETE FROM cards WHERE t<=?1').bind(resetT));

  if (num(m.examT) > num(st.examT)) {
    st.exam = typeof m.exam === 'string' && /^\d{4}-\d{2}-\d{2}$/.test(m.exam) ? m.exam : '';
    st.examT = num(m.examT);
  }

  st.exams = st.exams && typeof st.exams === 'object' ? st.exams : {};
  const inEx = m.exams && typeof m.exams === 'object' ? m.exams : {};
  for (const sid of Object.keys(inEx).slice(0, 50)) {
    if (!/^[A-Za-z0-9_-]{1,30}$/.test(sid)) continue;
    const e = inEx[sid] || {};
    const d = typeof e.d === 'string' && /^\d{4}-\d{2}-\d{2}$/.test(e.d) ? e.d : '';
    const et = num(e.t);
    if (!st.exams[sid] || et > num(st.exams[sid].t)) st.exams[sid] = { d, t: et };
  }

  const hist = [...(st.hist || [])];
  const seen = new Set(hist.map((h) => h.t));
  for (const h of (Array.isArray(m.hist) ? m.hist : []).slice(0, 50)) {
    const t = num(h && h.t), n = num(h && h.n), ok = num(h && h.ok);
    if (t > resetT && !seen.has(t) && n > 0 && ok >= 0 && ok <= n) {
      hist.push({ t, n, ok });
      seen.add(t);
    }
  }
  st.hist = hist.filter((h) => h.t > resetT).sort((a, b) => a.t - b.t).slice(-20);
  st.resetT = resetT;

  for (const id of Object.keys(inCards).slice(0, 1000)) {
    if (!/^[A-Za-z0-9_:/.-]{1,80}$/.test(id)) continue;
    const c = inCards[id] || {};
    const t = num(c.t);
    if (t <= resetT) continue;
    stmts.push(
      env.DB.prepare(
        'INSERT INTO cards (id,i,r,l,due,f,t) VALUES (?1,?2,?3,?4,?5,?6,?7) ON CONFLICT(id) DO UPDATE SET i=excluded.i,r=excluded.r,l=excluded.l,due=excluded.due,f=excluded.f,t=excluded.t WHERE excluded.t>cards.t'
      ).bind(id, num(c.i), num(c.r), num(c.l), num(c.due), num(c.f), t)
    );
  }
  stmts.push(
    env.DB.prepare("INSERT INTO meta (key,value) VALUES ('state',?1) ON CONFLICT(key) DO UPDATE SET value=excluded.value").bind(JSON.stringify(st))
  );
  for (let i = 0; i < stmts.length; i += 50) await env.DB.batch(stmts.slice(i, i + 50));

  const all = await env.DB.prepare('SELECT id,i,r,l,due,f,t FROM cards').all();
  const cards = {};
  for (const r of all.results) cards[r.id] = { i: r.i, r: r.r, l: r.l, due: r.due, f: r.f, t: r.t };
  return json({ cards, exam: st.exam || '', examT: st.examT || 0, exams: st.exams, resetT: st.resetT, hist: st.hist });
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);

    if (!env.PASSWORD) {
      return html('<!doctype html><meta charset="utf-8"><title>Einrichtung</title><p style="font:16px system-ui;padding:24px">Das Secret <b>PASSWORD</b> ist im Cloudflare-Worker noch nicht gesetzt.</p>', 503);
    }

    if (url.pathname === '/login') {
      if (request.method === 'POST') return handleLogin(request, env, url);
      if (await isAuthed(request, env)) return Response.redirect(url.origin + '/', 303);
      return html(loginPage(''));
    }

    if (url.pathname === '/logout') {
      return new Response(null, {
        status: 303,
        headers: { Location: '/login', 'Set-Cookie': `${COOKIE}=; Path=/; Max-Age=0; HttpOnly; SameSite=Strict`, 'Cache-Control': 'no-store' },
      });
    }

    const authed = await isAuthed(request, env);

    if (url.pathname === '/api/sync') {
      if (!authed) return json({ error: 'unauthorized' }, 401);
      if (request.method !== 'POST') return json({ error: 'method' }, 405);
      return handleSync(request, env);
    }

    if (!authed) return Response.redirect(url.origin + '/login', 303);

    const res = await env.ASSETS.fetch(request);
    const h = new Headers(res.headers);
    h.set('Cache-Control', 'private, no-cache');
    h.set('X-Robots-Tag', 'noindex');
    return new Response(res.body, { status: res.status, statusText: res.statusText, headers: h });
  },
};
