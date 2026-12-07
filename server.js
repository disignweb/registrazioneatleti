const express = require('express');
const jwt = require('jsonwebtoken');
const { OAuth2Client } = require('google-auth-library');
const { Pool } = require('pg');
const path = require('path');
const fs = require('fs/promises');

const app = express();
const PORT = Number(process.env.PORT) || 3000;
const GOOGLE_CLIENT_ID = process.env.GOOGLE_CLIENT_ID;
const ALLOWED_EMAIL = (process.env.ALLOWED_EMAIL || 'mydark92@gmail.com').trim().toLowerCase();
const SESSION_SECRET = process.env.SESSION_SECRET;
const APP_ORIGIN = process.env.APP_ORIGIN || process.env.RENDER_EXTERNAL_URL || 'https://registrazione-atleti.onrender.com';
const COOKIE_NAME = 'sportmanager_session';
const SESSION_SECONDS = 7 * 24 * 60 * 60;
const googleClient = new OAuth2Client(GOOGLE_CLIENT_ID);
const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: process.env.NODE_ENV === 'production' ? { rejectUnauthorized: false } : undefined,
  max: 5
});

if (!GOOGLE_CLIENT_ID || !SESSION_SECRET || !process.env.DATABASE_URL) {
  console.error('Configurazione mancante: GOOGLE_CLIENT_ID, SESSION_SECRET e DATABASE_URL sono obbligatori.');
  process.exit(1);
}

app.disable('x-powered-by');
app.set('trust proxy', 1);
app.use(express.json({ limit: '1mb' }));

async function initializeDatabase() {
  await pool.query(`
    CREATE TABLE IF NOT EXISTS app_data (
      email TEXT PRIMARY KEY,
      data JSONB NOT NULL,
      updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    )
  `);
}

function isAllowedOrigin(req) {
  const origin = req.get('origin');
  if (!origin) return false;
  try {
    const expected = new URL(APP_ORIGIN).origin;
    if (new URL(origin).origin === expected) return true;
    return process.env.NODE_ENV !== 'production' && /^https?:\/\/(localhost|127\.0\.0\.1)(:\d+)?$/.test(origin);
  } catch {
    return false;
  }
}

function requireSameOrigin(req, res, next) {
  if (!isAllowedOrigin(req)) return res.status(403).json({ error: 'Origine non autorizzata.' });
  next();
}

function requireAuth(req, res, next) {
  const token = req.cookies?.[COOKIE_NAME] || req.get('cookie')?.split(';')
    .map(part => part.trim()).find(part => part.startsWith(`${COOKIE_NAME}=`))?.slice(COOKIE_NAME.length + 1);
  if (!token) return res.status(401).json({ error: 'Accesso richiesto.' });
  try {
    const session = jwt.verify(decodeURIComponent(token), SESSION_SECRET, { algorithms: ['HS256'] });
    if (session.email !== ALLOWED_EMAIL) throw new Error('Account non autorizzato');
    req.user = { email: session.email };
    next();
  } catch {
    res.clearCookie(COOKIE_NAME, cookieOptions());
    return res.status(401).json({ error: 'Sessione non valida.' });
  }
}

function cookieOptions() {
  return {
    httpOnly: true,
    secure: process.env.NODE_ENV === 'production',
    sameSite: 'lax',
    path: '/',
    maxAge: SESSION_SECONDS * 1000
  };
}

app.get('/login', (_req, res) => {
  res.set('Cache-Control', 'no-store');
  res.type('html').send(`<!doctype html>
<html lang="it"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="theme-color" content="#f8fafc"><title>Accedi — SportManager</title><script src="https://cdn.tailwindcss.com"></script><link rel="preconnect" href="https://fonts.googleapis.com"><link href="https://fonts.googleapis.com/css2?family=DM+Sans:wght@400;500;600;700&display=swap" rel="stylesheet"><style>body{font-family:'DM Sans',sans-serif}</style><script src="https://accounts.google.com/gsi/client" async defer></script></head>
<body class="min-h-screen bg-slate-50 text-slate-800 antialiased"><main class="flex min-h-screen items-center justify-center p-5"><section class="w-full max-w-md rounded-2xl border border-slate-200 bg-white p-8 text-center shadow-sm"><div class="mx-auto mb-5 flex h-12 w-12 items-center justify-center rounded-xl bg-blue-600 text-xl font-bold text-white">S</div><p class="text-sm font-semibold text-blue-600">SPORTMANAGER</p><h1 class="mt-2 text-2xl font-bold text-slate-900">Accedi al gestionale</h1><p class="mt-2 text-sm text-slate-500">Continua con l'account Google autorizzato.</p><div class="mt-7 flex justify-center"><div id="g_id_onload" data-client_id="${escapeAttribute(GOOGLE_CLIENT_ID)}" data-callback="handleGoogleCredential" data-auto_prompt="false"></div><div class="g_id_signin" data-type="standard" data-size="large" data-theme="outline" data-text="signin_with" data-shape="rectangular" data-logo_alignment="left"></div></div><p id="login-error" class="mt-5 min-h-5 text-sm text-red-600" role="alert"></p><p class="mt-4 text-xs text-slate-400">L'accesso è riservato all'account autorizzato.</p></section></main>
<script>
async function handleGoogleCredential(response) {
  const error = document.getElementById('login-error'); error.textContent = '';
  try {
    const result = await fetch('/api/auth/google', { method:'POST', headers:{'Content-Type':'application/json'}, credentials:'same-origin', body:JSON.stringify({ credential:response.credential }) });
    const body = await result.json();
    if (!result.ok) throw new Error(body.error || 'Accesso non riuscito.');
    location.replace('/');
  } catch (err) { error.textContent = err.message || 'Errore di rete. Riprova.'; }
}
</script></body></html>`);
});

app.post('/api/auth/google', requireSameOrigin, async (req, res) => {
  try {
    const credential = req.body?.credential;
    if (typeof credential !== 'string' || credential.length > 10000) return res.status(400).json({ error: 'Credenziale Google non valida.' });
    const ticket = await googleClient.verifyIdToken({ idToken: credential, audience: GOOGLE_CLIENT_ID });
    const payload = ticket.getPayload();
    const email = String(payload?.email || '').trim().toLowerCase();
    if (!payload?.email_verified || email !== ALLOWED_EMAIL) return res.status(403).json({ error: `Questo account Google non è autorizzato. Usa ${ALLOWED_EMAIL}.` });
    const token = jwt.sign({ email }, SESSION_SECRET, { algorithm: 'HS256', expiresIn: SESSION_SECONDS, issuer: 'sportmanager' });
    res.cookie(COOKIE_NAME, token, cookieOptions());
    return res.json({ ok: true, email });
  } catch (error) {
    console.error('Google sign-in verification failed:', error.message);
    return res.status(401).json({ error: 'Verifica Google non riuscita. Riprova.' });
  }
});

app.get('/api/auth/session', requireAuth, (req, res) => {
  res.set('Cache-Control', 'no-store').json({ authenticated: true, email: req.user.email });
});

app.post('/api/auth/logout', requireSameOrigin, (_req, res) => {
  res.clearCookie(COOKIE_NAME, cookieOptions());
  res.json({ ok: true });
});

app.get('/api/data', requireAuth, async (req, res, next) => {
  try {
    const { rows } = await pool.query('SELECT data, updated_at FROM app_data WHERE email = $1', [req.user.email]);
    res.set('Cache-Control', 'no-store').json({ data: rows[0]?.data ?? null, updatedAt: rows[0]?.updated_at ?? null });
  } catch (error) { next(error); }
});

app.put('/api/data', requireSameOrigin, requireAuth, async (req, res, next) => {
  try {
    const data = req.body?.data;
    if (!data || typeof data !== 'object' || Array.isArray(data) ||
        !Array.isArray(data.athletes) || !Array.isArray(data.sessions) || !Array.isArray(data.payments)) {
      return res.status(400).json({ error: 'Formato dati non valido.' });
    }
    const { rows } = await pool.query(
      `INSERT INTO app_data (email, data, updated_at) VALUES ($1, $2::jsonb, NOW())
       ON CONFLICT (email) DO UPDATE SET data = EXCLUDED.data, updated_at = NOW()
       RETURNING updated_at`,
      [req.user.email, JSON.stringify({ athletes: data.athletes, sessions: data.sessions, payments: data.payments })]
    );
    res.set('Cache-Control', 'no-store').json({ ok: true, updatedAt: rows[0].updated_at });
  } catch (error) { next(error); }
});

// La pagina gestionale viene servita solo dopo l'autenticazione. Il piccolo client
// aggiunge la sessione e sincronizza il localStorage esistente con PostgreSQL.
app.get(['/', '/indexv3.html'], requireAuth, async (_req, res, next) => {
  try {
    const filename = path.join(__dirname, 'public', 'indexv3.html');
    let html = await fs.readFile(filename, 'utf8');
    html = html.replace('</head>', '<style>html.auth-checking body{visibility:hidden}</style><script>document.documentElement.classList.add("auth-checking")</script></head>');
    html = html.replace('</body>', '<script src="/login.js" defer></script></body>');
    res.set('Cache-Control', 'no-store').type('html').send(html);
  } catch (error) { next(error); }
});

app.use(express.static(path.join(__dirname, 'public'), { index: false, maxAge: '1h' }));
app.get('*path', (_req, res) => res.redirect('/login'));
app.use((error, _req, res, _next) => {
  console.error(error);
  res.status(500).json({ error: 'Errore interno del server.' });
});

function escapeAttribute(value) {
  return String(value).replace(/[&<>"']/g, char => ({ '&':'&amp;', '<':'&lt;', '>':'&gt;', '"':'&quot;', "'":'&#39;' }[char]));
}

initializeDatabase().then(() => {
  app.listen(PORT, () => console.log(`SportManager backend in ascolto sulla porta ${PORT}`));
}).catch(error => {
  console.error('Impossibile inizializzare PostgreSQL:', error);
  process.exit(1);
});
