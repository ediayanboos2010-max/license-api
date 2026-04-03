const express = require('express');
const Database = require('better-sqlite3');
const crypto = require('crypto');

const app = express();
app.use(express.json());

const db = new Database('licenses.db');
const ADMIN_SECRET = process.env.ADMIN_SECRET || 'schimba-asta-cu-ceva-secret';
const API_SECRET   = process.env.API_SECRET   || 'ofutpematacolor';

// Init DB
db.exec(`
  CREATE TABLE IF NOT EXISTS licenses (
    key        TEXT PRIMARY KEY,
    owner      TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    active_ip  TEXT,
    last_ping  INTEGER,
    revoked    INTEGER DEFAULT 0
  )
`);

// ── helpers ──────────────────────────────────────────────────────────────────

function generateKey() {
  const seg = () => crypto.randomBytes(2).toString('hex').toUpperCase();
  return `RAC-${seg()}-${seg()}-${seg()}-${seg()}`;
}

function getClientIp(req) {
  return (req.headers['x-forwarded-for'] || req.ip || '').split(',')[0].trim();
}

// ── /check  (folosit de license.lua) ─────────────────────────────────────────
app.post('/check', (req, res) => {
  const { key, secret } = req.body;

  if (secret !== API_SECRET) {
    return res.status(403).json({ valid: false, reason: 'bad_secret' });
  }

  if (!key) {
    return res.status(400).json({ valid: false, reason: 'no_key' });
  }

  const lic = db.prepare('SELECT * FROM licenses WHERE key = ?').get(key);

  if (!lic) {
    return res.json({ valid: false, reason: 'not_found' });
  }

  if (lic.revoked) {
    return res.json({ valid: false, reason: 'revoked' });
  }

  const now = Date.now();

  // lifetime = expires_at > year 9999
  if (lic.expires_at < now && lic.expires_at < 9999999999000) {
    return res.json({ valid: false, reason: 'expired' });
  }

  const clientIp = getClientIp(req);

  // Daca nu are IP inregistrat, il inregistram acum
  if (!lic.active_ip) {
    db.prepare('UPDATE licenses SET active_ip = ?, last_ping = ? WHERE key = ?')
      .run(clientIp, now, key);
    return res.json({ valid: true, expires_at: lic.expires_at });
  }

  // Daca IP-ul e diferit, verificam daca vechiul server mai e activ (ping in ultimele 10 min)
  if (lic.active_ip !== clientIp) {
    const tenMin = 10 * 60 * 1000;
    if (lic.last_ping && (now - lic.last_ping) < tenMin) {
      // Vechiul server inca e activ -> refuzam
      return res.json({ valid: false, reason: 'already_in_use' });
    }
    // Vechiul server e offline de >10 min -> transferam licenta
    db.prepare('UPDATE licenses SET active_ip = ?, last_ping = ? WHERE key = ?')
      .run(clientIp, now, key);
    return res.json({ valid: true, expires_at: lic.expires_at });
  }

  // Acelasi IP -> update ping
  db.prepare('UPDATE licenses SET last_ping = ? WHERE key = ?').run(now, key);
  return res.json({ valid: true, expires_at: lic.expires_at });
});

// ── /generate  (admin) ────────────────────────────────────────────────────────
app.post('/generate', (req, res) => {
  const { admin_secret, owner, duration } = req.body;

  if (admin_secret !== ADMIN_SECRET) {
    return res.status(403).json({ error: 'Unauthorized' });
  }

  // duration: "7d" | "30d" | "90d" | "180d" | "365d" | "lifetime"
  const durations = {
    '7d':      7   * 24 * 60 * 60 * 1000,
    '30d':     30  * 24 * 60 * 60 * 1000,
    '90d':     90  * 24 * 60 * 60 * 1000,
    '180d':    180 * 24 * 60 * 60 * 1000,
    '365d':    365 * 24 * 60 * 60 * 1000,
    'lifetime': null,
  };

  if (!durations.hasOwnProperty(duration)) {
    return res.status(400).json({ error: 'Invalid duration. Use: 7d, 30d, 90d, 180d, 365d, lifetime' });
  }

  const key        = generateKey();
  const now        = Date.now();
  const expires_at = duration === 'lifetime' ? 99999999999999 : now + durations[duration];

  db.prepare('INSERT INTO licenses (key, owner, created_at, expires_at) VALUES (?, ?, ?, ?)')
    .run(key, owner || 'unknown', now, expires_at);

  return res.json({
    key,
    owner: owner || 'unknown',
    duration,
    expires_at,
    expires_human: duration === 'lifetime' ? 'Lifetime' : new Date(expires_at).toLocaleDateString('ro-RO'),
  });
});

// ── /revoke  (admin) ──────────────────────────────────────────────────────────
app.post('/revoke', (req, res) => {
  const { admin_secret, key } = req.body;

  if (admin_secret !== ADMIN_SECRET) {
    return res.status(403).json({ error: 'Unauthorized' });
  }

  const lic = db.prepare('SELECT * FROM licenses WHERE key = ?').get(key);
  if (!lic) return res.status(404).json({ error: 'License not found' });

  db.prepare('UPDATE licenses SET revoked = 1 WHERE key = ?').run(key);
  return res.json({ success: true, message: `License ${key} revoked.` });
});

// ── /reset-ip  (admin) - reseteaza IP-ul daca clientul schimba serverul ──────
app.post('/reset-ip', (req, res) => {
  const { admin_secret, key } = req.body;

  if (admin_secret !== ADMIN_SECRET) {
    return res.status(403).json({ error: 'Unauthorized' });
  }

  const lic = db.prepare('SELECT * FROM licenses WHERE key = ?').get(key);
  if (!lic) return res.status(404).json({ error: 'License not found' });

  db.prepare('UPDATE licenses SET active_ip = NULL, last_ping = NULL WHERE key = ?').run(key);
  return res.json({ success: true, message: `IP reset for ${key}.` });
});

// ── /list  (admin) ────────────────────────────────────────────────────────────
app.post('/list', (req, res) => {
  const { admin_secret } = req.body;

  if (admin_secret !== ADMIN_SECRET) {
    return res.status(403).json({ error: 'Unauthorized' });
  }

  const licenses = db.prepare('SELECT * FROM licenses ORDER BY created_at DESC').all();
  const now = Date.now();

  const result = licenses.map(l => ({
    key:           l.key,
    owner:         l.owner,
    active_ip:     l.active_ip || 'none',
    revoked:       l.revoked === 1,
    expires_human: l.expires_at > 9999999999000 ? 'Lifetime' : new Date(l.expires_at).toLocaleDateString('ro-RO'),
    expired:       l.expires_at < now && l.expires_at < 9999999999000,
    last_ping:     l.last_ping ? new Date(l.last_ping).toLocaleString('ro-RO') : 'never',
  }));

  return res.json(result);
});

// ── start ─────────────────────────────────────────────────────────────────────
const PORT = process.env.PORT || 3001;
app.listen(PORT, () => {
  console.log(`[RAC License API] Running on port ${PORT}`);
});
