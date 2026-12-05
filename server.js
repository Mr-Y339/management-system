const express = require('express');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const app = express();
app.use(express.json({ limit: '1mb' }));

const PORT = process.env.PORT || 3000;
const DB_DIR = path.join(__dirname, 'data');
const DB_FILE = path.join(DB_DIR, 'db.json');

const COLLECTIONS = [
  'branches', 'bookings', 'customers', 'services', 'users',
  'accounts', 'expense_types', 'expenses', 'estimates', 'invoices',
  'tasks', 'employees', 'payroll'
];

// ---------- Database (JSON file) ----------
let db = {};

function hashPassword(pw) {
  const salt = crypto.randomBytes(16).toString('hex');
  const hash = crypto.scryptSync(pw, salt, 32).toString('hex');
  return `${salt}:${hash}`;
}
function verifyPassword(pw, stored) {
  if (!stored) return false;
  const [salt, hash] = stored.split(':');
  const test = crypto.scryptSync(pw, salt, 32).toString('hex');
  return crypto.timingSafeEqual(Buffer.from(hash, 'hex'), Buffer.from(test, 'hex'));
}

function save() {
  const tmp = DB_FILE + '.tmp';
  fs.writeFileSync(tmp, JSON.stringify(db, null, 2));
  fs.renameSync(tmp, DB_FILE);
}

function load() {
  fs.mkdirSync(DB_DIR, { recursive: true });
  if (fs.existsSync(DB_FILE)) db = JSON.parse(fs.readFileSync(DB_FILE, 'utf8'));
  for (const c of COLLECTIONS) if (!Array.isArray(db[c])) db[c] = [];
  db.settings = Object.assign({
    company: 'My Company',
    phone: '',
    email: '',
    address: '',
    currency: '$',
    taxRate: 0,
    invoicePrefix: 'INV-',
    estimatePrefix: 'EST-'
  }, db.settings || {});
  if (!db._secret) db._secret = crypto.randomBytes(32).toString('hex');
  if (!db.users.length) {
    db.users.push({
      id: crypto.randomUUID(),
      name: 'Administrator',
      username: 'admin',
      passwordHash: hashPassword('admin123'),
      role: 'admin',
      status: 'active',
      createdAt: new Date().toISOString()
    });
    console.log('Default user created -> username: admin  password: admin123');
  }
  save();
}

// ---------- Auth (stateless signed token) ----------
function sign(payload) {
  const body = Buffer.from(JSON.stringify(payload)).toString('base64url');
  const sig = crypto.createHmac('sha256', db._secret).update(body).digest('base64url');
  return `${body}.${sig}`;
}
function verify(token) {
  if (!token) return null;
  const [body, sig] = token.split('.');
  if (!body || !sig) return null;
  const expected = crypto.createHmac('sha256', db._secret).update(body).digest('base64url');
  if (sig.length !== expected.length || !crypto.timingSafeEqual(Buffer.from(sig), Buffer.from(expected))) return null;
  const payload = JSON.parse(Buffer.from(body, 'base64url').toString());
  if (payload.exp < Date.now()) return null;
  return payload;
}
function publicUser(u) {
  const { passwordHash, ...rest } = u;
  return rest;
}

app.post('/api/login', (req, res) => {
  const { username, password } = req.body || {};
  const u = db.users.find(x => x.username === username);
  if (!u || u.status === 'inactive' || !verifyPassword(String(password || ''), u.passwordHash)) {
    return res.status(401).json({ error: 'Invalid username or password' });
  }
  const token = sign({ id: u.id, role: u.role, exp: Date.now() + 1000 * 60 * 60 * 12 });
  res.json({ token, user: publicUser(u) });
});

function auth(req, res, next) {
  const h = req.headers.authorization || '';
  const payload = verify(h.startsWith('Bearer ') ? h.slice(7) : '');
  if (!payload) return res.status(401).json({ error: 'Unauthorized' });
  const user = db.users.find(u => u.id === payload.id);
  if (!user) return res.status(401).json({ error: 'Unauthorized' });
  req.user = user;
  next();
}
app.use('/api', auth);

app.get('/api/me', (req, res) => res.json(publicUser(req.user)));

// ---------- Settings ----------
app.get('/api/settings', (req, res) => res.json(db.settings));
app.put('/api/settings', (req, res) => {
  if (req.user.role !== 'admin') return res.status(403).json({ error: 'Admins only' });
  const allowed = ['company', 'phone', 'email', 'address', 'currency', 'taxRate', 'invoicePrefix', 'estimatePrefix'];
  for (const k of allowed) if (k in req.body) db.settings[k] = req.body[k];
  db.settings.taxRate = Number(db.settings.taxRate) || 0;
  save();
  res.json(db.settings);
});

// ---------- Generic CRUD ----------
function checkCollection(req, res, next) {
  if (!COLLECTIONS.includes(req.params.c)) return res.status(404).json({ error: 'Unknown collection' });
  if (req.params.c === 'users' && req.user.role !== 'admin' && req.method !== 'GET') {
    return res.status(403).json({ error: 'Admins only' });
  }
  next();
}

function prepare(c, body, existing) {
  const data = { ...body };
  delete data.id; delete data.createdAt; delete data.passwordHash;
  if (c === 'users') {
    const pw = data.password;
    delete data.password;
    if (pw) data.passwordHash = hashPassword(String(pw));
    else if (existing) data.passwordHash = existing.passwordHash;
    else throw new Error('Password is required');
    if (!data.username) throw new Error('Username is required');
    const dup = db.users.find(u => u.username === data.username && (!existing || u.id !== existing.id));
    if (dup) throw new Error('Username already exists');
  }
  return data;
}
const out = (c, row) => (c === 'users' ? publicUser(row) : row);

app.get('/api/:c', checkCollection, (req, res) => {
  res.json(db[req.params.c].map(r => out(req.params.c, r)));
});

app.post('/api/:c', checkCollection, (req, res) => {
  try {
    const c = req.params.c;
    const row = { id: crypto.randomUUID(), ...prepare(c, req.body), createdAt: new Date().toISOString() };
    db[c].push(row);
    save();
    res.status(201).json(out(c, row));
  } catch (e) { res.status(400).json({ error: e.message }); }
});

app.put('/api/:c/:id', checkCollection, (req, res) => {
  try {
    const c = req.params.c;
    const i = db[c].findIndex(r => r.id === req.params.id);
    if (i < 0) return res.status(404).json({ error: 'Not found' });
    const old = db[c][i];
    db[c][i] = { ...old, ...prepare(c, req.body, old), id: old.id, updatedAt: new Date().toISOString() };
    save();
    res.json(out(c, db[c][i]));
  } catch (e) { res.status(400).json({ error: e.message }); }
});

app.delete('/api/:c/:id', checkCollection, (req, res) => {
  const c = req.params.c;
  const row = db[c].find(r => r.id === req.params.id);
  if (!row) return res.status(404).json({ error: 'Not found' });
  if (c === 'users' && row.id === req.user.id) return res.status(400).json({ error: 'You cannot delete yourself' });
  db[c] = db[c].filter(r => r.id !== req.params.id);
  save();
  res.json({ ok: true });
});

app.use('/api', (req, res) => res.status(404).json({ error: 'Not found' }));

// ---------- Static frontend ----------
app.use(express.static(path.join(__dirname, 'public')));

load();
app.listen(PORT, () => console.log(`Server running -> http://localhost:${PORT}`));
