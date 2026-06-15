const express = require('express');
const multer = require('multer');
const session = require('express-session');
const bcrypt = require('bcryptjs');
const { v4: uuidv4 } = require('uuid');
const path = require('path');
const fs = require('fs');
const Database = require('better-sqlite3');

const app = express();
const PORT = process.env.PORT || 3000;

// Setup folder uploads
const uploadDir = path.join(__dirname, 'uploads');
if (!fs.existsSync(uploadDir)) fs.mkdirSync(uploadDir);

// Database
const db = new Database('filedrop.db');
db.exec(`
  CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT UNIQUE NOT NULL,
    email TEXT UNIQUE NOT NULL,
    password TEXT NOT NULL,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP
  );
  CREATE TABLE IF NOT EXISTS files (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    uuid TEXT UNIQUE NOT NULL,
    filename TEXT NOT NULL,
    original_name TEXT NOT NULL,
    size INTEGER NOT NULL,
    mimetype TEXT,
    user_id INTEGER,
    downloads INTEGER DEFAULT 0,
    uploaded_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY(user_id) REFERENCES users(id)
  );
`);

// Multer config
const storage = multer.diskStorage({
  destination: (req, file, cb) => cb(null, uploadDir),
  filename: (req, file, cb) => {
    const ext = path.extname(file.originalname);
    cb(null, uuidv4() + ext);
  }
});
const upload = multer({
  storage,
  limits: { fileSize: 500 * 1024 * 1024 } // max 500MB
});

// Middleware
app.use(express.json());
app.use(express.urlencoded({ extended: true }));
app.use(express.static(path.join(__dirname, 'public')));
app.use(session({
  secret: process.env.SESSION_SECRET || 'filedrop-secret-key',
  resave: false,
  saveUninitialized: false,
  cookie: { maxAge: 7 * 24 * 60 * 60 * 1000 }
}));

// ─── AUTH ROUTES ───────────────────────────────────────

// Register
app.post('/api/register', (req, res) => {
  const { username, email, password } = req.body;
  if (!username || !email || !password)
    return res.json({ ok: false, msg: 'Semua field harus diisi!' });
  try {
    const hash = bcrypt.hashSync(password, 10);
    const stmt = db.prepare('INSERT INTO users (username, email, password) VALUES (?, ?, ?)');
    const result = stmt.run(username, email, hash);
    req.session.userId = result.lastInsertRowid;
    req.session.username = username;
    res.json({ ok: true, msg: 'Registrasi berhasil!', username });
  } catch (e) {
    res.json({ ok: false, msg: 'Username atau email sudah dipakai!' });
  }
});

// Login
app.post('/api/login', (req, res) => {
  const { email, password } = req.body;
  if (!email || !password)
    return res.json({ ok: false, msg: 'Email dan password harus diisi!' });
  const user = db.prepare('SELECT * FROM users WHERE email = ?').get(email);
  if (!user || !bcrypt.compareSync(password, user.password))
    return res.json({ ok: false, msg: 'Email atau password salah!' });
  req.session.userId = user.id;
  req.session.username = user.username;
  res.json({ ok: true, msg: 'Login berhasil!', username: user.username });
});

// Logout
app.post('/api/logout', (req, res) => {
  req.session.destroy();
  res.json({ ok: true });
});

// Cek session
app.get('/api/me', (req, res) => {
  if (req.session.userId)
    res.json({ ok: true, username: req.session.username });
  else
    res.json({ ok: false });
});

// ─── FILE ROUTES ───────────────────────────────────────

// Upload file
app.post('/api/upload', upload.single('file'), (req, res) => {
  if (!req.file) return res.json({ ok: false, msg: 'File tidak ditemukan!' });
  const fileUuid = uuidv4();
  const stmt = db.prepare(`
    INSERT INTO files (uuid, filename, original_name, size, mimetype, user_id)
    VALUES (?, ?, ?, ?, ?, ?)
  `);
  stmt.run(
    fileUuid,
    req.file.filename,
    req.file.originalname,
    req.file.size,
    req.file.mimetype,
    req.session.userId || null
  );
  res.json({
    ok: true,
    msg: 'Upload berhasil!',
    link: `/f/${fileUuid}`,
    uuid: fileUuid
  });
});

// Halaman download file
app.get('/f/:uuid', (req, res) => {
  const file = db.prepare('SELECT * FROM files WHERE uuid = ?').get(req.params.uuid);
  if (!file) return res.status(404).send('File tidak ditemukan!');
  res.sendFile(path.join(__dirname, 'public', 'download.html'));
});

// Info file (JSON)
app.get('/api/file/:uuid', (req, res) => {
  const file = db.prepare('SELECT * FROM files WHERE uuid = ?').get(req.params.uuid);
  if (!file) return res.json({ ok: false, msg: 'File tidak ditemukan!' });
  res.json({
    ok: true,
    name: file.original_name,
    size: file.size,
    downloads: file.downloads,
    uploaded_at: file.uploaded_at
  });
});

// Download file (increment counter)
app.get('/api/download/:uuid', (req, res) => {
  const file = db.prepare('SELECT * FROM files WHERE uuid = ?').get(req.params.uuid);
  if (!file) return res.status(404).send('File tidak ditemukan!');
  db.prepare('UPDATE files SET downloads = downloads + 1 WHERE uuid = ?').run(req.params.uuid);
  const filePath = path.join(uploadDir, file.filename);
  res.download(filePath, file.original_name);
});

// File milik user yang login
app.get('/api/my-files', (req, res) => {
  if (!req.session.userId) return res.json({ ok: false, msg: 'Login dulu!' });
  const files = db.prepare('SELECT * FROM files WHERE user_id = ? ORDER BY uploaded_at DESC').all(req.session.userId);
  res.json({ ok: true, files });
});

// Hapus file
app.delete('/api/file/:uuid', (req, res) => {
  if (!req.session.userId) return res.json({ ok: false, msg: 'Login dulu!' });
  const file = db.prepare('SELECT * FROM files WHERE uuid = ? AND user_id = ?').get(req.params.uuid, req.session.userId);
  if (!file) return res.json({ ok: false, msg: 'File tidak ditemukan!' });
  const filePath = path.join(uploadDir, file.filename);
  if (fs.existsSync(filePath)) fs.unlinkSync(filePath);
  db.prepare('DELETE FROM files WHERE uuid = ?').run(req.params.uuid);
  res.json({ ok: true, msg: 'File dihapus!' });
});

app.listen(PORT, () => console.log(`FileDrop running on port ${PORT}`));
