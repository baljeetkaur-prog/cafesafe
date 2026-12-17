
require('dotenv').config();

const express = require('express');
const crypto = require('crypto');
const mongoose = require('mongoose');
const path = require('path');

const app = express();

app.set('trust proxy', 1);
app.use(express.json({ limit: '100kb' }));

// MongoDB connection
mongoose.connect(process.env.MONGODB_URI)
  .then(async () => {
    console.log('MongoDB connected');

    const db = mongoose.connection.db;
    const existing = await db.collection('cafesafe').findOne({ _id: 'main' });

    if (!existing) {
      const p = process.env.ADMIN_PIN || '124578';

      await db.collection('cafesafe').insertOne({
        _id: 'main',
        users: [{
          id: 'u1',
          name: 'Owner',
          initials: 'OW',
          role: 'admin',
          pin: hash(p)
        }],
        sessions: {},
        temps: [],
        waste: [],
        stock: [],
        recipes: [],
        sops: [],
        checks: []
      });

      console.log('Created initial admin account.');
    }
  })
  .catch(err => {
    console.error('MongoDB connection error:', err);
    process.exit(1);
  });

const hash = (p, s = crypto.randomBytes(8).toString('hex')) =>
  s + ':' + crypto.scryptSync(p, s, 32).toString('hex');

const chk = (p, h) => {
  try {
    const a = Buffer.from(hash(p, h.split(':')[0]));
    const b = Buffer.from(h);
    return a.length === b.length && crypto.timingSafeEqual(a, b);
  } catch (e) {
    return false;
  }
};

const COLS = ['temps', 'waste', 'stock', 'recipes', 'sops', 'checks'];

let D = null;
let saving = Promise.resolve();

const getData = async () => {
  if (!D) {
    const doc = await mongoose.connection.db
      .collection('cafesafe')
      .findOne({ _id: 'main' });

    if (!doc) throw new Error('CafeSafe database not initialized');

    D = doc;
  }

  return D;
};

const save = async () => {
  const snapshot = JSON.parse(JSON.stringify(D));
  delete snapshot._id;

  saving = saving.then(() =>
    mongoose.connection.db.collection('cafesafe')
      .updateOne(
        { _id: 'main' },
        { $set: snapshot },
        { upsert: true }
      )
  );

  return saving;
};

const auth = async (q, r, n) => {
  try {
    const data = await getData();
    const m = (q.headers.cookie || '').match(/cs=([a-f0-9]+)/);
    const s = m && data.sessions[m[1]];

    q.tok = m && m[1];

    if (!s || s.exp < Date.now()) {
      return r.status(401).json({ error: 'Login required' });
    }

    q.u = data.users.find(u => u.id == s.uid);

    q.u ? n() : r.status(401).json({ error: 'Login required' });
  } catch (e) {
    r.status(500).json({ error: 'Database error' });
  }
};

const admin = (q, r, n) =>
  q.u.role == 'admin'
    ? n()
    : r.status(403).json({ error: 'Admins only' });

const tries = {};

app.get('/api/users', async (q, r) => {
  try {
    const data = await getData();
    r.json(data.users.map(u => ({ id: u.id, name: u.name })));
  } catch (e) {
    r.status(500).json({ error: 'Database error' });
  }
});

app.post('/api/login', async (q, r) => {
  try {
    const data = await getData();
    const t = tries[q.ip] || { n: 0, t: Date.now() };

    if (Date.now() - t.t > 6e5) {
      t.n = 0;
      t.t = Date.now();
    }

    if (t.n >= 5) {
      return r.status(429).json({
        error: 'Too many attempts. Wait 10 minutes.'
      });
    }

    const u = data.users.find(x => x.id == (q.body || {}).id);

    if (!u || !chk(String(q.body.pin || ''), u.pin)) {
      t.n++;
      tries[q.ip] = t;
      return r.status(401).json({ error: 'Wrong PIN' });
    }

    delete tries[q.ip];

    for (const k in data.sessions) {
      if (data.sessions[k].exp < Date.now()) {
        delete data.sessions[k];
      }
    }

    const tok = crypto.randomBytes(24).toString('hex');

    data.sessions[tok] = {
      uid: u.id,
      exp: Date.now() + 12096e5
    };

    await save();

    r.setHeader(
      'Set-Cookie',
      'cs=' + tok +
      '; HttpOnly; SameSite=Strict; Path=/; Max-Age=1209600' +
      (q.secure ? '; Secure' : '')
    );

    r.json({ ok: 1 });
  } catch (e) {
    r.status(500).json({ error: 'Database error' });
  }
});

app.post('/api/logout', auth, async (q, r) => {
  try {
    const data = await getData();
    delete data.sessions[q.tok];
    await save();
    r.json({ ok: 1 });
  } catch (e) {
    r.status(500).json({ error: 'Database error' });
  }
});

app.get('/api/data', auth, async (q, r) => {
  try {
    const data = await getData();
    const o = {
      me: pub(q.u),
      users: data.users.map(pub)
    };

    COLS.forEach(c => o[c] = data[c]);

    r.json(o);
  } catch (e) {
    r.status(500).json({ error: 'Database error' });
  }
});

const pub = u => ({
  id: u.id,
  name: u.name,
  initials: u.initials,
  role: u.role
});

app.post('/api/users', auth, admin, async (q, r) => {
  try {
    const data = await getData();
    const b = q.body || {};
    const pin = b.pin == null ? '' : String(b.pin);

    if (pin && !/^\d{4,6}$/.test(pin)) {
      return r.status(400).json({ error: 'PIN must be 4 to 6 digits' });
    }

    let u = b.id && data.users.find(x => x.id == b.id);

    if (!u) {
      if (!b.name || !pin) {
        return r.status(400).json({ error: 'Name and PIN are needed' });
      }

      u = {
        id: 'u' + crypto.randomBytes(4).toString('hex'),
        role: 'staff'
      };

      data.users.push(u);
    }

    if (b.name) u.name = String(b.name).slice(0, 40);
    if (b.initials) u.initials = String(b.initials).slice(0, 3).toUpperCase();
    if (b.role) u.role = b.role == 'admin' ? 'admin' : 'staff';
    if (pin) u.pin = hash(pin);

    u.initials = u.initials || u.name.slice(0, 2).toUpperCase();

    if (!data.users.some(x => x.role == 'admin')) {
      u.role = 'admin';
    }

    await save();
    r.json({ ok: 1 });
  } catch (e) {
    r.status(500).json({ error: 'Database error' });
  }
});

app.delete('/api/users/:id', auth, admin, async (q, r) => {
  try {
    const data = await getData();

    if (q.params.id == q.u.id) {
      return r.status(400).json({ error: 'You cannot remove yourself' });
    }

    data.users = data.users.filter(u => u.id != q.params.id);

    for (const k in data.sessions) {
      if (data.sessions[k].uid == q.params.id) {
        delete data.sessions[k];
      }
    }

    await save();
    r.json({ ok: 1 });
  } catch (e) {
    r.status(500).json({ error: 'Database error' });
  }
});

app.post('/api/:c', auth, async (q, r) => {
  try {
    const data = await getData();
    const c = q.params.c;
    const o = q.body;

    if (!COLS.includes(c)) return r.sendStatus(404);
    if (c == 'sops' && q.u.role != 'admin') {
      return r.status(403).json({ error: 'Admins only' });
    }

    if (!o || !/^[\w-]{1,60}$/.test(o.id || '')) {
      return r.status(400).json({ error: 'Bad id' });
    }

    const i = data[c].findIndex(x => x.id == o.id);

    if (i >= 0 && (c == 'temps' || c == 'waste')) {
      return r.status(403).json({ error: 'Logged entries cannot be edited' });
    }

    o.u = q.u.id;
    o.by = q.u.initials;

    if (i >= 0) data[c][i] = o;
    else data[c].push(o);

    await save();
    r.json({ ok: 1 });
  } catch (e) {
    r.status(500).json({ error: 'Database error' });
  }
});

app.delete('/api/:c/:id', auth, async (q, r) => {
  try {
    const data = await getData();
    const c = q.params.c;

    if (!COLS.includes(c)) return r.sendStatus(404);
    if (c != 'checks' && q.u.role != 'admin') {
      return r.status(403).json({ error: 'Admins only' });
    }

    data[c] = data[c].filter(x => x.id != q.params.id);

    await save();
    r.json({ ok: 1 });
  } catch (e) {
    r.status(500).json({ error: 'Database error' });
  }
});

app.use(express.static(path.join(__dirname, 'public')));

mongoose.connection.once('open', () => {
  app.listen(process.env.PORT || 3000, '0.0.0.0', () => {
    console.log('CafeSafe running on port ' + (process.env.PORT || 3000));
  });
});
