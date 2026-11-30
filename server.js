require('dotenv').config();
const express = require('express');
const mysql = require('mysql2/promise');
const bcrypt = require('bcrypt');
const jwt = require('jsonwebtoken');
const path = require('path');
const { S3Client, PutObjectCommand, GetObjectCommand } = require('@aws-sdk/client-s3');
const { getSignedUrl } = require('@aws-sdk/s3-request-presigner');

const app = express();
app.use(express.json());
app.use(express.static(path.join(__dirname, 'public')));

const pool = mysql.createPool({
  host: process.env.DB_HOST, user: process.env.DB_USER,
  password: process.env.DB_PASSWORD, database: process.env.DB_NAME,
  connectionLimit: 10
});
const s3 = new S3Client({ region: process.env.AWS_REGION });

// ---------- helpers ----------
const h = fn => (req, res) => fn(req, res).catch(e => {
  console.error(e); res.status(500).json({ error: e.message });
});
const auth = (req, res, next) => {
  const t = (req.headers.authorization || '').replace('Bearer ', '');
  try { req.user = jwt.verify(t, process.env.JWT_SECRET); next(); }
  catch { res.status(401).json({ error: 'Not logged in' }); }
};
const role = (...roles) => (req, res, next) =>
  roles.includes(req.user.role) ? next() : res.status(403).json({ error: 'Forbidden' });

// ---------- login ----------
app.post('/api/login', h(async (req, res) => {
  const { email, password } = req.body;
  const [rows] = await pool.query('SELECT * FROM users WHERE email=?', [email]);
  const u = rows[0];
  if (!u || !(await bcrypt.compare(password, u.password_hash)))
    return res.status(401).json({ error: 'Wrong email or password' });
  const token = jwt.sign({ id: u.id, role: u.role, name: u.name },
    process.env.JWT_SECRET, { expiresIn: '8h' });
  res.json({ token, role: u.role, name: u.name });
}));

// ---------- admin ----------
app.post('/api/admin/users', auth, role('admin'), h(async (req, res) => {
  const { name, email, password, role: r, roll_no, class_id, department } = req.body;
  const hash = await bcrypt.hash(password, 10);
  const [u] = await pool.query(
    'INSERT INTO users (name,email,password_hash,role) VALUES (?,?,?,?)', [name, email, hash, r]);
  if (r === 'student')
    await pool.query('INSERT INTO students (user_id,roll_no,class_id) VALUES (?,?,?)', [u.insertId, roll_no, class_id]);
  if (r === 'faculty')
    await pool.query('INSERT INTO faculty (user_id,department) VALUES (?,?)', [u.insertId, department]);
  res.json({ id: u.insertId });
}));
app.post('/api/admin/classes', auth, role('admin'), h(async (req, res) => {
  const { name, year, section } = req.body;
  const [r] = await pool.query('INSERT INTO classes (name,year,section) VALUES (?,?,?)', [name, year, section]);
  res.json({ id: r.insertId });
}));
app.post('/api/admin/subjects', auth, role('admin'), h(async (req, res) => {
  const { name, code } = req.body;
  const [r] = await pool.query('INSERT INTO subjects (name,code) VALUES (?,?)', [name, code]);
  res.json({ id: r.insertId });
}));
app.post('/api/admin/assign', auth, role('admin'), h(async (req, res) => {
  const { faculty_id, subject_id, class_id } = req.body;
  await pool.query('INSERT INTO faculty_subjects (faculty_id,subject_id,class_id) VALUES (?,?,?)',
    [faculty_id, subject_id, class_id]);
  res.json({ ok: true });
}));

// ---------- lists ----------
app.get('/api/classes', auth, h(async (req, res) =>
  res.json((await pool.query('SELECT * FROM classes'))[0])));
app.get('/api/subjects', auth, h(async (req, res) =>
  res.json((await pool.query('SELECT * FROM subjects'))[0])));

// ---------- faculty ----------
app.get('/api/faculty/students', auth, role('faculty', 'admin'), h(async (req, res) => {
  const [rows] = await pool.query(
    `SELECT st.id, st.roll_no, u.name FROM students st
     JOIN users u ON u.id=st.user_id WHERE st.class_id=? ORDER BY st.roll_no`, [req.query.class_id]);
  res.json(rows);
}));
app.post('/api/faculty/attendance', auth, role('faculty', 'admin'), h(async (req, res) => {
  const { subject_id, date, period, records } = req.body; // records: [{student_id,status}]
  for (const r of records) {
    await pool.query(
      `INSERT INTO attendance (student_id,subject_id,date,period,status,marked_by)
       VALUES (?,?,?,?,?,?)
       ON DUPLICATE KEY UPDATE status=VALUES(status), marked_by=VALUES(marked_by)`,
      [r.student_id, subject_id, date, period, r.status, req.user.id]);
  }
  res.json({ saved: records.length });
}));
app.get('/api/faculty/history', auth, role('faculty', 'admin'), h(async (req, res) => {
  const [rows] = await pool.query(
    `SELECT a.date, a.period, st.roll_no, u.name, a.status
     FROM attendance a JOIN students st ON st.id=a.student_id
     JOIN users u ON u.id=st.user_id
     WHERE a.subject_id=? ORDER BY a.date DESC, a.period, st.roll_no LIMIT 500`, [req.query.subject_id]);
  res.json(rows);
}));

// ---------- student ----------
app.get('/api/student/summary', auth, role('student'), h(async (req, res) => {
  const [rows] = await pool.query(
    `SELECT s.name AS subject, SUM(a.status='present') AS present, COUNT(*) AS total
     FROM attendance a JOIN subjects s ON s.id=a.subject_id
     JOIN students st ON st.id=a.student_id
     WHERE st.user_id=? GROUP BY s.id`, [req.user.id]);
  res.json(rows.map(r => {
    const pct = r.total ? Math.round((r.present / r.total) * 100) : 0;
    return { ...r, present: Number(r.present), percentage: pct, warning: pct < 75 };
  }));
}));

// ---------- reports (S3) ----------
app.post('/api/reports/subject', auth, role('faculty', 'admin'), h(async (req, res) => {
  const { subject_id } = req.body;
  const [rows] = await pool.query(
    `SELECT st.roll_no, u.name, SUM(a.status='present') AS present, COUNT(*) AS total
     FROM attendance a JOIN students st ON st.id=a.student_id
     JOIN users u ON u.id=st.user_id
     WHERE a.subject_id=? GROUP BY st.id ORDER BY st.roll_no`, [subject_id]);
  let csv = 'Roll No,Name,Present,Total,Percentage\n';
  rows.forEach(r => {
    const pct = r.total ? ((r.present / r.total) * 100).toFixed(1) : '0.0';
    csv += `${r.roll_no},"${r.name}",${r.present},${r.total},${pct}\n`;
  });
  const Key = `reports/subject-${subject_id}-${Date.now()}.csv`;
  await s3.send(new PutObjectCommand({ Bucket: process.env.S3_BUCKET, Key, Body: csv, ContentType: 'text/csv' }));
  const url = await getSignedUrl(s3, new GetObjectCommand({ Bucket: process.env.S3_BUCKET, Key }), { expiresIn: 300 });
  res.json({ url });
}));

app.listen(process.env.PORT || 3000, () => console.log('Server running'));
