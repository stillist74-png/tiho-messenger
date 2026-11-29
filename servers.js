const express = require("express");
const session = require("express-session");
const SQLiteStore = require("connect-sqlite3")(session);
const bcrypt = require("bcryptjs");
const Database = require("better-sqlite3");
const http = require("http");
const { Server } = require("socket.io");
const path = require("path");
const fs = require("fs");
const crypto = require("crypto");

const app = express();
const server = http.createServer(app);
const io = new Server(server);

const PORT = process.env.PORT || 3000;
const SESSION_SECRET = process.env.SESSION_SECRET || "change-this-secret-before-deploy";
const DATABASE_FILE = process.env.DATABASE_FILE || path.join(__dirname, "data.sqlite");
const UPLOAD_DIR = process.env.UPLOAD_DIR || path.join(__dirname, "uploads");
const MAX_FILE_SIZE = 15 * 1024 * 1024;

fs.mkdirSync(path.dirname(DATABASE_FILE), { recursive: true });
fs.mkdirSync(UPLOAD_DIR, { recursive: true });

const db = new Database(DATABASE_FILE);
db.pragma("journal_mode = WAL");
db.pragma("foreign_keys = ON");

db.exec(`
  CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    identifier TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    name TEXT NOT NULL,
    avatar TEXT DEFAULT '',
    bio TEXT DEFAULT '',
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
  );

  CREATE TABLE IF NOT EXISTS chats (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    title TEXT NOT NULL,
    type TEXT NOT NULL CHECK(type IN ('private', 'group', 'channel')),
    owner_id INTEGER NOT NULL REFERENCES users(id),
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
  );

  CREATE TABLE IF NOT EXISTS members (
    chat_id INTEGER NOT NULL REFERENCES chats(id) ON DELETE CASCADE,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    role TEXT NOT NULL DEFAULT 'member',
    PRIMARY KEY(chat_id, user_id)
  );

  CREATE TABLE IF NOT EXISTS messages (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    chat_id INTEGER NOT NULL REFERENCES chats(id) ON DELETE CASCADE,
    user_id INTEGER NOT NULL REFERENCES users(id),
    body TEXT NOT NULL DEFAULT '',
    file_name TEXT DEFAULT '',
    file_path TEXT DEFAULT '',
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
  );
`);

const statements = {
  findUserByIdentifier: db.prepare("SELECT * FROM users WHERE identifier = ?"),
  findUserById: db.prepare("SELECT id, identifier, name, avatar, bio, created_at FROM users WHERE id = ?"),
  createUser: db.prepare("INSERT INTO users (identifier, password_hash, name) VALUES (?, ?, ?)"),
  updateProfile: db.prepare("UPDATE users SET name = ?, bio = ?, avatar = ? WHERE id = ?"),
  listChats: db.prepare(`
    SELECT c.id, c.title, c.type, c.owner_id,
      (SELECT body FROM messages WHERE chat_id = c.id ORDER BY id DESC LIMIT 1) AS last_message,
      (SELECT created_at FROM messages WHERE chat_id = c.id ORDER BY id DESC LIMIT 1) AS last_message_at
    FROM chats c
    JOIN members m ON m.chat_id = c.id
    WHERE m.user_id = ?
    ORDER BY COALESCE(last_message_at, c.created_at) DESC
  `),
  findChat: db.prepare("SELECT * FROM chats WHERE id = ?"),
  isMember: db.prepare("SELECT role FROM members WHERE chat_id = ? AND user_id = ?"),
  listMessages: db.prepare(`
    SELECT m.id, m.chat_id, m.body, m.file_name, m.created_at,
      u.id AS user_id, u.name AS user_name, u.avatar AS user_avatar
    FROM messages m JOIN users u ON u.id = m.user_id
    WHERE m.chat_id = ? ORDER BY m.id DESC LIMIT 100
  `),
  addMessage: db.prepare("INSERT INTO messages (chat_id, user_id, body, file_name, file_path) VALUES (?, ?, ?, ?, ?)"),
};

function requireAuth(req, res, next) {
  if (!req.session.userId) return res.status(401).json({ error: "Сначала войдите в аккаунт." });
  next();
}

function cleanText(value, maxLength) {
  return String(value || "").trim().slice(0, maxLength);
}

app.set("trust proxy", 1);
app.use(express.json({ limit: "1mb" }));
app.use(express.urlencoded({ extended: true, limit: "1mb" }));

app.use(session({
  store: new SQLiteStore({ db: "sessions.sqlite", dir: path.dirname(DATABASE_FILE) }),
  secret: SESSION_SECRET,
  resave: false,
  saveUninitialized: false,
  cookie: {
    httpOnly: true,
    sameSite: "lax",
    secure: process.env.NODE_ENV === "production",
    maxAge: 30 * 24 * 60 * 60 * 1000
  }
}));

app.use("/uploads", express.static(UPLOAD_DIR));

app.get("/api/me", (req, res) => {
  if (!req.session.userId) return res.json({ user: null });
  res.json({ user: statements.findUserById.get(req.session.userId) || null });
});

app.post("/api/register", async (req, res) => {
  const identifier = cleanText(req.body.identifier, 120).toLowerCase();
  const password = String(req.body.password || "");
  const name = cleanText(req.body.name, 40);

  if (!identifier || password.length < 8 || !name) {
    return res.status(400).json({ error: "Укажите почту или телефон, имя и пароль не короче 8 символов." });
  }

  if (statements.findUserByIdentifier.get(identifier)) {
    return res.status(409).json({ error: "Аккаунт с такими данными уже существует." });
  }

  try {
    const hash = await bcrypt.hash(password, 12);
    const result = statements.createUser.run(identifier, hash, name);
    req.session.userId = Number(result.lastInsertRowid);
    res.json({ user: statements.findUserById.get(req.session.userId) });
  } catch (error) {
    console.error(error);
    res.status(500).json({ error: "Не удалось создать аккаунт." });
  }
});

app.post("/api/login", async (req, res) => {
  const identifier = cleanText(req.body.identifier, 120).toLowerCase();
  const password = String(req.body.password || "");
  const user = statements.findUserByIdentifier.get(identifier);

  if (!user || !(await bcrypt.compare(password, user.password_hash))) {
    return res.status(401).json({ error: "Неверные данные для входа." });
  }

  req.session.userId = user.id;
  res.json({ user: statements.findUserById.get(user.id) });
});

app.post("/api/logout", (req, res) => {
  req.session.destroy(() => res.json({ ok: true }));
});

app.get("/api/users", requireAuth, (req, res) => {
  const q = `%${cleanText(req.query.q, 50)}%`;
  const users = db.prepare(`
    SELECT id, identifier,
