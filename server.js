const express = require('express');
const { Pool } = require('pg');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const cors = require('cors');
require('dotenv').config();

const app = express();
const PORT = process.env.PORT || 3000;
const JWT_SECRET = process.env.JWT_SECRET || 'topik-secret-2026';

// Database
const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: process.env.NODE_ENV === 'production' ? { rejectUnauthorized: false } : false
});

app.use(cors({ origin: '*' }));
app.use(express.json());

// ── Init DB tables ──
async function initDB() {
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
      mistakes JSONB DEFAULT '{}',
      day_log JSONB DEFAULT '{}',
      exam_info JSONB DEFAULT NULL,
      last_seen TIMESTAMPTZ DEFAULT NOW(),
      UNIQUE(user_id)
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
  console.log('✅ DB ready');

  // Create teacher account if not exists
  const teacher = await pool.query('SELECT id FROM users WHERE email=$1', [process.env.TEACHER_EMAIL || 'vkropot@gmail.com']);
  if (teacher.rows.length === 0) {
    const hash = await bcrypt.hash(process.env.TEACHER_PASSWORD || 'teacher123', 10);
    await pool.query('INSERT INTO users(email,password_hash,role) VALUES($1,$2,$3)', 
      [process.env.TEACHER_EMAIL || 'vkropot@gmail.com', hash, 'teacher']);
    console.log('✅ Teacher account created');
  }
}

// ── Auth middleware ──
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

// ── Routes ──

// POST /api/register — create student account
app.post('/api/register', async (req, res) => {
  const { email, password } = req.body;
  if (!email || !password) return res.status(400).json({ error: 'Email and password required' });
  try {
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

// POST /api/login
app.post('/api/login', async (req, res) => {
  const { email, password } = req.body;
  try {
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

// GET /api/me — get current user progress
app.get('/api/me', auth, async (req, res) => {
  try {
    const result = await pool.query(
      'SELECT p.*, u.email, u.role FROM progress p JOIN users u ON u.id=p.user_id WHERE p.user_id=$1',
      [req.user.id]
    );
    if (!result.rows[0]) {
      // Create progress row if missing
      await pool.query('INSERT INTO progress(user_id) VALUES($1)', [req.user.id]);
      return res.json({ done: [], mistakes: {}, day_log: {}, exam_info: null, email: req.user.email, role: req.user.role });
    }
    const p = result.rows[0];
    res.json({ done: p.done||[], mistakes: p.mistakes||{}, day_log: p.day_log||{}, exam_info: p.exam_info, last_seen: p.last_seen, email: p.email, role: p.role });
  } catch(e) {
    res.status(500).json({ error: e.message });
  }
});

// POST /api/save — save progress
app.post('/api/save', auth, async (req, res) => {
  const { done, mistakes, day_log, exam_info } = req.body;
  try {
    await pool.query(`
      INSERT INTO progress(user_id,done,mistakes,day_log,exam_info,last_seen)
      VALUES($1,$2,$3,$4,$5,NOW())
      ON CONFLICT(user_id) DO UPDATE SET
        done=$2, mistakes=$3, day_log=$4, exam_info=$5, last_seen=NOW()
    `, [req.user.id, done||[], mistakes||{}, day_log||{}, exam_info||null]);
    res.json({ ok: true });
  } catch(e) {
    res.status(500).json({ error: e.message });
  }
});

// POST /api/exam-result — save exam result
app.post('/api/exam-result', auth, async (req, res) => {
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

// GET /api/students — teacher only: get all students
app.get('/api/students', auth, async (req, res) => {
  if (req.user.role !== 'teacher') return res.status(403).json({ error: 'Teacher only' });
  try {
    const result = await pool.query(`
      SELECT u.id, u.email, u.role, u.created_at,
             p.done, p.mistakes, p.day_log, p.last_seen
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

// GET /api/exam-results — teacher only
app.get('/api/exam-results', auth, async (req, res) => {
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

// Health check
app.get('/health', (req, res) => res.json({ ok: true, time: new Date().toISOString() }));

// Start
initDB().then(() => {
  app.listen(PORT, () => console.log(`🚀 Server running on port ${PORT}`));
});
