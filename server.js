import express from 'express';
import session from 'express-session';
import bcrypt from 'bcrypt';
import sqlite3 from 'sqlite3';
import { open } from 'sqlite';
import rateLimit from 'express-rate-limit';
import path from 'path';
import { fileURLToPath } from 'url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const app = express();
const PORT = process.env.PORT || 3000;
const SESSION_SECRET = process.env.SESSION_SECRET || 'please-change-session-secret';
const ADMIN_USER = process.env.ADMIN_USER || 'admin';
const ADMIN_PASS = process.env.ADMIN_PASS || 'change-me-now';

// --- DB setup ---
let db;
async function initDb() {
  db = await open({
    filename: path.join(__dirname, 'loyalty.db'),
    driver: sqlite3.Database
  });
  await db.exec(`
    PRAGMA journal_mode = WAL;
    CREATE TABLE IF NOT EXISTS users (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      name TEXT NOT NULL,
      email TEXT UNIQUE NOT NULL,
      phone TEXT NOT NULL,
      instagram_follow INTEGER NOT NULL DEFAULT 0,
      created_at TEXT NOT NULL DEFAULT (datetime('now'))
    );
    CREATE TABLE IF NOT EXISTS spins (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      email TEXT NOT NULL,
      prize TEXT NOT NULL,
      created_at TEXT NOT NULL DEFAULT (datetime('now'))
    );
    CREATE TABLE IF NOT EXISTS admin_users (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      username TEXT UNIQUE NOT NULL,
      password_hash TEXT NOT NULL,
      created_at TEXT NOT NULL DEFAULT (datetime('now'))
    );
  `);

  // ensure admin user
  const row = await db.get('SELECT * FROM admin_users WHERE username = ?', ADMIN_USER);
  if (!row) {
    const hash = await bcrypt.hash(ADMIN_PASS, 12);
    await db.run('INSERT INTO admin_users (username, password_hash) VALUES (?,?)', ADMIN_USER, hash);
    console.log('> Admin user created:', ADMIN_USER, '(use ADMIN_PASS env to set password)');
  } else {
    console.log('> Admin user exists:', ADMIN_USER);
  }
}

// --- Middleware ---
app.set('trust proxy', 1);
app.use(express.json());
app.use(session({
  name: 'chikha.sid',
  secret: SESSION_SECRET,
  resave: false,
  saveUninitialized: false,
  cookie: {
    httpOnly: true,
    secure: false, // set to true if behind HTTPS
    sameSite: 'lax',
    maxAge: 1000 * 60 * 60 * 4 // 4 hours
  }
}));

// Rate limiters
const loginLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 10,
  standardHeaders: true,
  legacyHeaders: false,
});
const spinLimiter = rateLimit({
  windowMs: 60 * 1000,
  max: 30,
  standardHeaders: true,
  legacyHeaders: false,
});

// --- Static ---
app.use(express.static(path.join(__dirname, 'public')));

// --- Helpers ---
function weightedPrize() {
  // Define prizes and probabilities (%)
  const items = [
    { label: 'NOTHING', weight: 70 },
    { label: '10% OFF', weight: 20 },
    { label: '5 DINARS OFF', weight: 5 },
    { label: '20% OFF', weight: 5 },
    { label: 'FREE TUNA PIZZA', weight: 0 } // visible but never won
  ];
  const total = items.reduce((a,b)=>a+b.weight, 0); // 100
  const r = Math.random() * total;
  let acc = 0;
  for (let i=0;i<items.length;i++) {
    acc += items[i].weight;
    if (r < acc) return { prize: items[i].label, index: i };
  }
  return { prize: 'NOTHING', index: 0 };
}

function requireAdmin(req, res, next) {
  if (req.session && req.session.admin) return next();
  return res.status(401).json({ error: 'Unauthorized' });
}

// --- Routes ---

// Admin auth
app.post('/admin/login', loginLimiter, async (req, res) => {
  const { username, password } = req.body || {};
  if (!username || !password) return res.status(400).json({ error: 'Missing credentials' });
  const row = await db.get('SELECT * FROM admin_users WHERE username = ?', username);
  if (!row) return res.status(401).json({ error: 'Invalid credentials' });
  const ok = await bcrypt.compare(password, row.password_hash);
  if (!ok) return res.status(401).json({ error: 'Invalid credentials' });
  req.session.admin = { id: row.id, username: row.username };
  res.json({ ok: true });
});

app.post('/admin/logout', (req, res) => {
  req.session.destroy(()=>{
    res.json({ ok: true });
  });
});

app.get('/admin/me', (req, res) => {
  if (req.session && req.session.admin) return res.json({ authenticated: true, user: req.session.admin.username });
  res.status(401).json({ authenticated: false });
});

// Spin endpoint (server-enforced once per day)
app.post('/api/spin', spinLimiter, async (req, res) => {
  const { name, email, phone, followConfirmed } = req.body || {};
  if (!name || !email || !phone || !followConfirmed) {
    return res.status(400).json({ error: 'All fields required and follow must be confirmed.' });
  }

  // upsert user
  try {
    await db.run(`INSERT INTO users (name, email, phone, instagram_follow)
                  VALUES (?,?,?,?)
                  ON CONFLICT(email) DO UPDATE SET name=excluded.name, phone=excluded.phone, instagram_follow=excluded.instagram_follow`,
                name.trim(), email.trim().toLowerCase(), phone.trim(), followConfirmed ? 1 : 0);
  } catch (e) {
    console.error(e);
  }

  // Check once-per-day by email
  const today = (new Date()).toISOString().slice(0,10); // YYYY-MM-DD
  const existing = await db.get(`SELECT * FROM spins WHERE email = ? AND date(created_at) = date(?)`, email.trim().toLowerCase(), today);
  if (existing) {
    return res.status(429).json({ error: 'You can only spin once per day. Come back tomorrow.' });
  }

  const { prize, index } = weightedPrize();

  await db.run(`INSERT INTO spins (email, prize) VALUES (?,?)`, email.trim().toLowerCase(), prize);
  res.json({ prize, index });
});

// Admin data routes
app.get('/api/spins', requireAdmin, async (req, res) => {
  const rows = await db.all(`SELECT s.id, s.email, u.name, u.phone, s.prize, s.created_at
                             FROM spins s LEFT JOIN users u ON u.email = s.email
                             ORDER BY s.created_at DESC LIMIT 500`);
  res.json(rows);
});

app.get('/api/stats', requireAdmin, async (req, res) => {
  const totals = await db.get(`SELECT COUNT(*) as totalSpins FROM spins`);
  const participants = await db.get(`SELECT COUNT(*) as totalParticipants FROM users`);
  const today = (new Date()).toISOString().slice(0,10);
  const todaySpins = await db.get(`SELECT COUNT(*) as todaySpins FROM spins WHERE date(created_at)=date(?)`, today);

  const prizeCounts = await db.all(`SELECT prize, COUNT(*) as count FROM spins GROUP BY prize`);
  const dist = {};
  prizeCounts.forEach(r=> { dist[r.prize] = r.count; });

  res.json({
    totalSpins: totals.totalSpins,
    totalParticipants: participants.totalParticipants,
    todaySpins: todaySpins.todaySpins,
    prizeDistribution: dist
  });
});

app.get('/api/export.csv', requireAdmin, async (req, res) => {
  const rows = await db.all(`SELECT s.id, s.created_at as date, u.name, s.email, u.phone, s.prize
                             FROM spins s LEFT JOIN users u ON u.email = s.email
                             ORDER BY s.created_at DESC`);
  const header = 'id,date,name,email,phone,prize\n';
  const body = rows.map(r => 
    [r.id, r.date, `"${(r.name||'').replace('"','""')}"`, r.email, r.phone, `"${(r.prize||'').replace('"','""')}"`].join(',')
  ).join('\n');
  res.setHeader('Content-Type', 'text/csv');
  res.setHeader('Content-Disposition', 'attachment; filename="spins_export.csv"');
  res.send(header + body);
});

// Fallback: send index.html
app.get('*', (req, res) => {
  res.sendFile(path.join(__dirname, 'public', 'index.html'));
});

initDb().then(() => {
  app.listen(PORT, () => {
    console.log(`> Server running on http://localhost:${PORT}`);
  });
});