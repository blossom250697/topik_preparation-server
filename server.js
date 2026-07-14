const express = require('express');
const cors = require('cors');
require('dotenv').config();

const app = express();
const PORT = process.env.PORT || 3000;

app.use(cors({ origin: '*' }));
app.use(express.json());

// ── Health check — always works ──
app.get('/health', (req, res) => {
  res.json({ ok: true, time: new Date().toISOString(), db: !!global.pool });
});

// ── DB setup (optional — server starts without it) ──
let pool = null;

async function initDB() {
  if (!process.env.DATABASE_URL) {
    console.warn('⚠️  DATABASE_URL not set — running without DB');
    return;
  }
  const { Pool } = require('pg');
  pool = new Pool({
    connectionString: process.env.DATABASE_URL,
    ssl: { rejectUnauthorized: false }
  });
  global.pool = pool;
  await pool.query(`
    CREATE TABLE IF NOT EXISTS users (
      id SERIAL PRIMARY KEY,
      email TEXT UNIQUE NOT NULL,
      password_hash TEXT NOT NULL,
      role TEXT DEFAULT 'student',
      created_at TIMESTAMPTZ DEFAULT NOW()
    );
    CREATE TABLE IF NOT EXISTS progress (
      id SERIAL PRIMARY KEY,
      user_id INTEGER REFERENCES users(id),
      done INTEGER[] DEFAULT '{}',
      completed_lessons INTEGER[] DEFAULT '{}',
      current_lesson INTEGER DEFAULT 1,
      mistakes JSONB DEFAULT '{}',
      day_log JSONB DEFAULT '{}',
      exam_info JSONB DEFAULT NULL,
      srs JSONB DEFAULT '{}',
      lesson_progress JSONB DEFAULT '{}',
      qta_progress JSONB DEFAULT '{}',
      mistake_log JSONB DEFAULT '[]',
      notes JSONB DEFAULT '{}',
      streak INTEGER DEFAULT 0,
      last_seen TIMESTAMPTZ DEFAULT NOW(),
      UNIQUE(user_id)
    );
    CREATE TABLE IF NOT EXISTS lessons (
      id SERIAL PRIMARY KEY,
      order_num INTEGER NOT NULL,
      block TEXT NOT NULL,
      title TEXT NOT NULL,
      section TEXT DEFAULT '듣기',
      topic TEXT DEFAULT '',
      strategy TEXT DEFAULT '',
      grammar JSONB DEFAULT '[]',
      vocab JSONB DEFAULT '[]',
      active_task JSONB DEFAULT '{}',
      created_at TIMESTAMPTZ DEFAULT NOW(),
      updated_at TIMESTAMPTZ DEFAULT NOW(),
      UNIQUE(order_num)
    );
    CREATE TABLE IF NOT EXISTS exam_results (
      id SERIAL PRIMARY KEY,
      user_id INTEGER REFERENCES users(id),
      section TEXT,
      score INTEGER,
      total INTEGER,
      pct INTEGER,
      answers JSONB,
      created_at TIMESTAMPTZ DEFAULT NOW()
    );
  `);
  // Add srs column if not exists (migration for existing DBs)
  await pool.query('ALTER TABLE progress ADD COLUMN IF NOT EXISTS srs JSONB DEFAULT \'{}\'').catch(()=>{});
  await pool.query('ALTER TABLE progress ADD COLUMN IF NOT EXISTS completed_lessons INTEGER[] DEFAULT \'{}\'').catch(()=>{});
  await pool.query('ALTER TABLE progress ADD COLUMN IF NOT EXISTS current_lesson INTEGER DEFAULT 1').catch(()=>{});
  await pool.query('ALTER TABLE progress ADD COLUMN IF NOT EXISTS mistake_log JSONB DEFAULT \'[]\'').catch(()=>{});
  await pool.query('ALTER TABLE progress ADD COLUMN IF NOT EXISTS notes JSONB DEFAULT \'{}\'').catch(()=>{});
  await pool.query('ALTER TABLE progress ADD COLUMN IF NOT EXISTS streak INTEGER DEFAULT 0').catch(()=>{});
  await pool.query('ALTER TABLE progress ADD COLUMN IF NOT EXISTS lesson_progress JSONB DEFAULT \'{}\'').catch(()=>{});
  await pool.query('ALTER TABLE progress ADD COLUMN IF NOT EXISTS qta_progress JSONB DEFAULT \'{}\'').catch(()=>{});
  console.log('✅ DB ready');

  // Create teacher account
  const bcrypt = require('bcryptjs');
  const teacherEmail = process.env.TEACHER_EMAIL || 'vkropot@gmail.com';
  const existing = await pool.query('SELECT id FROM users WHERE email=$1', [teacherEmail]);
  if (existing.rows.length === 0) {
    const hash = await bcrypt.hash(process.env.TEACHER_PASSWORD || 'teacher123', 10);
    await pool.query('INSERT INTO users(email,password_hash,role) VALUES($1,$2,$3)',
      [teacherEmail, hash, 'teacher']);
    console.log('✅ Teacher created:', teacherEmail);
  }
}

// ── Auth middleware ──
const jwt = require('jsonwebtoken');
const JWT_SECRET = process.env.JWT_SECRET || 'topik-dev-secret';

function auth(req, res, next) {
  const token = req.headers.authorization?.replace('Bearer ', '');
  if (!token) return res.status(401).json({ error: 'No token' });
  try {
    req.user = jwt.verify(token, JWT_SECRET);
    next();
  } catch(e) {
    res.status(401).json({ error: 'Invalid token' });
  }
}

function requireDB(req, res, next) {
  if (!pool) return res.status(503).json({ error: 'Database not connected' });
  next();
}

// ── Routes ──

app.post('/api/register', requireDB, async (req, res) => {
  const { email, password } = req.body;
  if (!email || !password) return res.status(400).json({ error: 'Email and password required' });
  try {
    const bcrypt = require('bcryptjs');
    const hash = await bcrypt.hash(password, 10);
    const result = await pool.query(
      'INSERT INTO users(email,password_hash) VALUES($1,$2) RETURNING id,email,role',
      [email.toLowerCase(), hash]
    );
    const user = result.rows[0];
    await pool.query('INSERT INTO progress(user_id) VALUES($1)', [user.id]);
    const token = jwt.sign({ id: user.id, email: user.email, role: user.role }, JWT_SECRET, { expiresIn: '30d' });
    res.json({ token, user: { id: user.id, email: user.email, role: user.role } });
  } catch(e) {
    if (e.code === '23505') return res.status(409).json({ error: 'Email already exists' });
    res.status(500).json({ error: e.message });
  }
});

app.post('/api/login', requireDB, async (req, res) => {
  const { email, password } = req.body;
  if (!email || !password) return res.status(400).json({ error: 'Email and password required' });
  try {
    const bcrypt = require('bcryptjs');
    const result = await pool.query('SELECT * FROM users WHERE email=$1', [email.toLowerCase()]);
    const user = result.rows[0];
    if (!user) return res.status(401).json({ error: 'User not found' });
    const ok = await bcrypt.compare(password, user.password_hash);
    if (!ok) return res.status(401).json({ error: 'Wrong password' });
    const token = jwt.sign({ id: user.id, email: user.email, role: user.role }, JWT_SECRET, { expiresIn: '30d' });
    res.json({ token, user: { id: user.id, email: user.email, role: user.role } });
  } catch(e) {
    res.status(500).json({ error: e.message });
  }
});

app.get('/api/me', auth, requireDB, async (req, res) => {
  try {
    const result = await pool.query(
      'SELECT p.*, u.email, u.role FROM progress p JOIN users u ON u.id=p.user_id WHERE p.user_id=$1',
      [req.user.id]
    );
    if (!result.rows[0]) {
      await pool.query('INSERT INTO progress(user_id) VALUES($1) ON CONFLICT DO NOTHING', [req.user.id]);
      return res.json({ done: [], mistakes: {}, day_log: {}, exam_info: null, lesson_progress: {}, qta_progress: {}, email: req.user.email, role: req.user.role });
    }
    const p = result.rows[0];
    res.json({ done: p.done||[], mistakes: p.mistakes||{}, day_log: p.day_log||{}, exam_info: p.exam_info, srs: p.srs||{}, mistake_log: p.mistake_log||[], notes: p.notes||{}, streak: p.streak||0, lesson_progress: p.lesson_progress||{}, qta_progress: p.qta_progress||{}, last_seen: p.last_seen, email: p.email, role: p.role });
  } catch(e) {
    res.status(500).json({ error: e.message });
  }
});

app.post('/api/save', auth, requireDB, async (req, res) => {
  const { done, mistakes, day_log, exam_info, srs, mistake_log, notes, completed_lessons, current_lesson, lesson_progress, qta_progress } = req.body;
  try {
    await pool.query(`
      INSERT INTO progress(user_id,done,mistakes,day_log,exam_info,srs,mistake_log,notes,completed_lessons,current_lesson,lesson_progress,qta_progress,last_seen)
      VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,NOW())
      ON CONFLICT(user_id) DO UPDATE SET
        done=$2,mistakes=$3,day_log=$4,exam_info=$5,srs=$6,mistake_log=$7,notes=$8,completed_lessons=$9,current_lesson=$10,lesson_progress=$11,qta_progress=$12,last_seen=NOW()
    `, [req.user.id,done||[],mistakes||{},day_log||{},exam_info||null,srs||{},mistake_log||[],notes||{},completed_lessons||[],current_lesson||1,lesson_progress||{},qta_progress||{}]);
    res.json({ ok: true });
  } catch(e) {
    res.status(500).json({ error: e.message });
  }
});

app.post('/api/exam-result', auth, requireDB, async (req, res) => {
  const { section, score, total, pct, answers } = req.body;
  try {
    await pool.query(
      'INSERT INTO exam_results(user_id,section,score,total,pct,answers) VALUES($1,$2,$3,$4,$5,$6)',
      [req.user.id, section, score, total, pct, answers||{}]
    );
    res.json({ ok: true });
  } catch(e) {
    res.status(500).json({ error: e.message });
  }
});

app.get('/api/students', auth, requireDB, async (req, res) => {
  if (req.user.role !== 'teacher') return res.status(403).json({ error: 'Teacher only' });
  try {
    const result = await pool.query(`
      SELECT u.id, u.email, u.role, u.created_at,
             p.done, p.mistakes, p.day_log, p.srs, p.mistake_log, p.notes, p.last_seen,
             p.completed_lessons, p.current_lesson, p.lesson_progress, p.qta_progress
      FROM users u
      LEFT JOIN progress p ON p.user_id=u.id
      WHERE u.role='student'
      ORDER BY u.created_at
    `);
    res.json(result.rows);
  } catch(e) {
    res.status(500).json({ error: e.message });
  }
});

app.get('/api/exam-results', auth, requireDB, async (req, res) => {
  if (req.user.role !== 'teacher') return res.status(403).json({ error: 'Teacher only' });
  try {
    const result = await pool.query(`
      SELECT er.*, u.email FROM exam_results er
      JOIN users u ON u.id=er.user_id
      ORDER BY er.created_at DESC LIMIT 50
    `);
    res.json(result.rows);
  } catch(e) {
    res.status(500).json({ error: e.message });
  }
});

// Start server first, then connect DB

// POST /api/admin/save — teacher imports student data
app.post('/api/admin/save', auth, requireDB, async (req, res) => {
  if (req.user.role !== 'teacher') return res.status(403).json({ error: 'Teacher only' });
  const { user_id, done, mistakes, day_log, exam_info } = req.body;
  try {
    await pool.query(`
      INSERT INTO progress(user_id,done,mistakes,day_log,exam_info,last_seen)
      VALUES($1,$2,$3,$4,$5,NOW())
      ON CONFLICT(user_id) DO UPDATE SET
        done=$2, mistakes=$3, day_log=$4, exam_info=$5, last_seen=NOW()
    `, [user_id, done||[], mistakes||{}, day_log||{}, exam_info||null]);
    res.json({ ok: true });
  } catch(e) {
    res.status(500).json({ error: e.message });
  }
});

app.listen(PORT, () => {
  console.log(`🚀 Server running on port ${PORT}`);
  initDB().catch(e => console.error('DB init error:', e.message));
});
