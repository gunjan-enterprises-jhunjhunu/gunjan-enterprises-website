"use strict";

const express = require("express");
const helmet = require("helmet");
const rateLimit = require("express-rate-limit");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");
const Database = require("better-sqlite3");
const path = require("path");
const fs = require("fs");

const app = express();
const PORT = Number(process.env.PORT || 3000);
const DATA_DIR = process.env.DATA_DIR || path.join(__dirname, "data");
fs.mkdirSync(DATA_DIR, { recursive: true });
const db = new Database(path.join(DATA_DIR, "gunjan.sqlite"));
db.pragma("journal_mode = WAL");
db.pragma("foreign_keys = ON");

const SECRET = process.env.JWT_SECRET;
if (!SECRET || SECRET.length < 32) {
  console.error("Set JWT_SECRET to a random secret of at least 32 characters.");
  process.exit(1);
}

db.exec(`
CREATE TABLE IF NOT EXISTS users (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  name TEXT NOT NULL,
  mobile TEXT NOT NULL UNIQUE,
  password_hash TEXT NOT NULL,
  role TEXT NOT NULL CHECK(role IN ('admin','contractor')),
  active INTEGER NOT NULL DEFAULT 1,
  created_at TEXT NOT NULL DEFAULT (datetime('now'))
);
CREATE TABLE IF NOT EXISTS purchases (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  contractor_id INTEGER NOT NULL REFERENCES users(id),
  site_name TEXT NOT NULL,
  adhesive_type TEXT NOT NULL,
  bags REAL NOT NULL CHECK(bags > 0),
  purchase_date TEXT NOT NULL,
  notes TEXT DEFAULT '',
  created_by INTEGER NOT NULL REFERENCES users(id),
  created_at TEXT NOT NULL DEFAULT (datetime('now'))
);
CREATE TABLE IF NOT EXISTS adjustments (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  contractor_id INTEGER NOT NULL REFERENCES users(id),
  amount REAL NOT NULL,
  kind TEXT NOT NULL CHECK(kind IN ('gift_added','gift_redeemed','correction')),
  description TEXT NOT NULL,
  entry_date TEXT NOT NULL,
  created_by INTEGER NOT NULL REFERENCES users(id),
  created_at TEXT NOT NULL DEFAULT (datetime('now'))
);
CREATE INDEX IF NOT EXISTS idx_purchases_contractor_date ON purchases(contractor_id,purchase_date);
CREATE INDEX IF NOT EXISTS idx_purchases_site ON purchases(site_name);
CREATE INDEX IF NOT EXISTS idx_adjustments_contractor_date ON adjustments(contractor_id,entry_date);
`);

function validMobile(v) { return /^[6-9]\d{9}$/.test(String(v || "")); }
function today() { return new Date().toISOString().slice(0, 10); }
function safeUser(row) {
  return row && { id: row.id, name: row.name, mobile: row.mobile, role: row.role, active: !!row.active };
}
function createToken(user) {
  return jwt.sign({ id: user.id, role: user.role }, SECRET, { expiresIn: "7d" });
}
function auth(req, res, next) {
  const token = req.cookiesToken || (req.headers.authorization || "").replace(/^Bearer\s+/i, "");
  if (!token) return res.status(401).json({ error: "कृपया पहले लॉगिन करें।" });
  try {
    const payload = jwt.verify(token, SECRET);
    const user = db.prepare("SELECT id,name,mobile,role,active FROM users WHERE id=?").get(payload.id);
    if (!user || !user.active) return res.status(401).json({ error: "अकाउंट उपलब्ध नहीं है।" });
    req.user = user;
    next();
  } catch {
    return res.status(401).json({ error: "लॉगिन समाप्त हो गया है। दोबारा लॉगिन करें।" });
  }
}
function adminOnly(req, res, next) {
  if (req.user.role !== "admin") return res.status(403).json({ error: "केवल Admin यह काम कर सकता है।" });
  next();
}
function cleanText(value, max = 120) {
  return String(value ?? "").trim().slice(0, max);
}
function num(value) {
  const n = Number(value);
  return Number.isFinite(n) ? n : NaN;
}
function balanceFor(id) {
  const earned = db.prepare("SELECT COALESCE(SUM(bags),0) AS bags FROM purchases WHERE contractor_id=?").get(id).bags * 50;
  const adjusted = db.prepare("SELECT COALESCE(SUM(amount),0) AS amount FROM adjustments WHERE contractor_id=?").get(id).amount;
  return { earned: Math.round(earned * 100) / 100, adjustments: adjusted, balance: Math.round((earned + adjusted) * 100) / 100 };
}

// Cookie parsing is intentionally tiny and dependency-free.
app.use((req, _res, next) => {
  const raw = req.headers.cookie || "";
  const item = raw.split(";").map(x => x.trim()).find(x => x.startsWith("ge_session="));
  req.cookiesToken = item ? decodeURIComponent(item.slice("ge_session=".length)) : "";
  next();
});
app.use(helmet({
  contentSecurityPolicy: {
    directives: {
      defaultSrc: ["'self'"],
      scriptSrc: ["'self'"],
      styleSrc: ["'self'", "'unsafe-inline'"],
      imgSrc: ["'self'", "data:"],
      connectSrc: ["'self'"],
      objectSrc: ["'none'"],
      upgradeInsecureRequests: null
    }
  }
}));
app.use(express.json({ limit: "1mb" }));
app.use("/api/login", rateLimit({ windowMs: 15 * 60 * 1000, limit: 15, standardHeaders: "draft-7", legacyHeaders: false }));
app.use(express.static(path.join(__dirname, "public")));

app.post("/api/login", async (req, res) => {
  const mobile = cleanText(req.body.mobile, 10);
  const password = String(req.body.password || "");
  const user = db.prepare("SELECT * FROM users WHERE mobile=?").get(mobile);
  if (!user || !user.active || !(await bcrypt.compare(password, user.password_hash))) {
    return res.status(401).json({ error: "मोबाइल नंबर या पासवर्ड गलत है।" });
  }
  const token = createToken(user);
  res.setHeader("Set-Cookie", `ge_session=${encodeURIComponent(token)}; HttpOnly; SameSite=Strict; Path=/; Max-Age=604800${process.env.NODE_ENV === "production" ? "; Secure" : ""}`);
  res.json({ user: safeUser(user) });
});
app.post("/api/logout", (_req, res) => {
  res.setHeader("Set-Cookie", "ge_session=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0");
  res.json({ ok: true });
});
app.get("/api/me", auth, (req, res) => res.json({ user: safeUser(req.user) }));

app.get("/api/dashboard", auth, (req, res) => {
  const id = req.user.role === "admin" ? null : req.user.id;
  const where = id ? "WHERE contractor_id=?" : "";
  const args = id ? [id] : [];
  const totals = db.prepare(`SELECT COALESCE(SUM(bags),0) bags, COUNT(*) entries FROM purchases ${where}`).get(...args);
  const contractorCount = req.user.role === "admin" ? db.prepare("SELECT COUNT(*) n FROM users WHERE role='contractor'").get().n : 1;
  const rows = req.user.role === "admin"
    ? db.prepare("SELECT id,name,mobile,active FROM users WHERE role='contractor' ORDER BY name").all()
    : [db.prepare("SELECT id,name,mobile,active FROM users WHERE id=?").get(req.user.id)];
  const people = rows.map(p => ({ ...p, ...balanceFor(p.id) }));
  const myBalance = req.user.role === "contractor" ? balanceFor(req.user.id) : null;
  res.json({ totals, contractorCount, people, myBalance, rewardPerBag: 50 });
});

app.get("/api/contractors", auth, adminOnly, (_req, res) => {
  const rows = db.prepare("SELECT id,name,mobile,active,created_at FROM users WHERE role='contractor' ORDER BY name").all();
  res.json(rows.map(p => ({ ...p, ...balanceFor(p.id) })));
});
app.post("/api/contractors", auth, adminOnly, async (req, res) => {
  const name = cleanText(req.body.name, 100);
  const mobile = cleanText(req.body.mobile, 10);
  const password = String(req.body.password || "");
  if (!name || !validMobile(mobile) || password.length < 6) return res.status(400).json({ error: "नाम, सही 10 अंकों का मोबाइल और कम से कम 6 अक्षर का पासवर्ड भरें।" });
  try {
    const hash = await bcrypt.hash(password, 12);
    const info = db.prepare("INSERT INTO users(name,mobile,password_hash,role) VALUES(?,?,?,'contractor')").run(name, mobile, hash);
    res.json({ ok: true, id: info.lastInsertRowid });
  } catch (e) {
    res.status(409).json({ error: "यह मोबाइल नंबर पहले से मौजूद है।" });
  }
});
app.patch("/api/contractors/:id", auth, adminOnly, async (req, res) => {
  const id = Number(req.params.id);
  const user = db.prepare("SELECT * FROM users WHERE id=? AND role='contractor'").get(id);
  if (!user) return res.status(404).json({ error: "Contractor नहीं मिला।" });
  if (req.body.active !== undefined) db.prepare("UPDATE users SET active=? WHERE id=?").run(req.body.active ? 1 : 0, id);
  if (req.body.password) {
    if (String(req.body.password).length < 6) return res.status(400).json({ error: "पासवर्ड कम से कम 6 अक्षर का होना चाहिए।" });
    const hash = await bcrypt.hash(String(req.body.password), 12);
    db.prepare("UPDATE users SET password_hash=? WHERE id=?").run(hash, id);
  }
  res.json({ ok: true });
});

app.get("/api/purchases", auth, (req, res) => {
  const contractorId = req.user.role === "admin" ? Number(req.query.contractorId || 0) : req.user.id;
  let sql = `SELECT p.*,u.name contractor_name FROM purchases p JOIN users u ON u.id=p.contractor_id`;
  const conditions = [], args = [];
  if (contractorId) { conditions.push("p.contractor_id=?"); args.push(contractorId); }
  if (req.query.from) { conditions.push("p.purchase_date>=?"); args.push(cleanText(req.query.from,10)); }
  if (req.query.to) { conditions.push("p.purchase_date<=?"); args.push(cleanText(req.query.to,10)); }
  if (conditions.length) sql += " WHERE " + conditions.join(" AND ");
  sql += " ORDER BY p.purchase_date DESC,p.id DESC LIMIT 1000";
  res.json(db.prepare(sql).all(...args));
});
app.post("/api/purchases", auth, adminOnly, (req, res) => {
  const contractorId = Number(req.body.contractorId);
  const contractor = db.prepare("SELECT id FROM users WHERE id=? AND role='contractor' AND active=1").get(contractorId);
  const site = cleanText(req.body.siteName, 120);
  const adhesive = cleanText(req.body.adhesiveType, 120);
  const bags = num(req.body.bags);
  const date = cleanText(req.body.purchaseDate || today(), 10);
  if (!contractor || !site || !adhesive || !Number.isFinite(bags) || bags <= 0 || !/^\d{4}-\d{2}-\d{2}$/.test(date)) {
    return res.status(400).json({ error: "सभी जानकारी सही भरें। बैग की संख्या शून्य से अधिक होनी चाहिए।" });
  }
  const info = db.prepare("INSERT INTO purchases(contractor_id,site_name,adhesive_type,bags,purchase_date,notes,created_by) VALUES(?,?,?,?,?,?,?)")
    .run(contractorId, site, adhesive, bags, date, cleanText(req.body.notes,300), req.user.id);
  res.json({ ok: true, id: info.lastInsertRowid, earned: bags * 50 });
});
app.delete("/api/purchases/:id", auth, adminOnly, (req, res) => {
  const info = db.prepare("DELETE FROM purchases WHERE id=?").run(Number(req.params.id));
  if (!info.changes) return res.status(404).json({ error: "रिकॉर्ड नहीं मिला।" });
  res.json({ ok: true });
});

app.post("/api/adjustments", auth, adminOnly, (req, res) => {
  const contractorId = Number(req.body.contractorId);
  const amount = num(req.body.amount);
  const kind = cleanText(req.body.kind, 20);
  const description = cleanText(req.body.description, 200);
  const date = cleanText(req.body.entryDate || today(), 10);
  if (!db.prepare("SELECT id FROM users WHERE id=? AND role='contractor'").get(contractorId) ||
      !Number.isFinite(amount) || amount <= 0 || !["gift_added","gift_redeemed","correction"].includes(kind) ||
      !description || !/^\d{4}-\d{2}-\d{2}$/.test(date)) {
    return res.status(400).json({ error: "गिफ्ट की जानकारी सही भरें।" });
  }
  const signed = kind === "gift_redeemed" ? -amount : amount;
  if (kind === "gift_redeemed" && balanceFor(contractorId).balance < amount) return res.status(400).json({ error: "Gift Balance से अधिक कटौती नहीं कर सकते।" });
  db.prepare("INSERT INTO adjustments(contractor_id,amount,kind,description,entry_date,created_by) VALUES(?,?,?,?,?,?)")
    .run(contractorId, signed, kind, description, date, req.user.id);
  res.json({ ok: true });
});
app.get("/api/adjustments", auth, (req, res) => {
  const id = req.user.role === "admin" ? Number(req.query.contractorId || 0) : req.user.id;
  let sql = "SELECT a.*,u.name contractor_name FROM adjustments a JOIN users u ON u.id=a.contractor_id";
  const args = [];
  if (id) { sql += " WHERE a.contractor_id=?"; args.push(id); }
  sql += " ORDER BY a.entry_date DESC,a.id DESC LIMIT 1000";
  res.json(db.prepare(sql).all(...args));
});

app.get("/api/reports", auth, adminOnly, (req, res) => {
  const period = cleanText(req.query.period || "month", 10);
  const from = cleanText(req.query.from, 10);
  const to = cleanText(req.query.to, 10);
  let bucket = "substr(purchase_date,1,10)";
  if (period === "month") bucket = "substr(purchase_date,1,7)";
  if (period === "year") bucket = "substr(purchase_date,1,4)";
  const where = [];
  const args = [];
  if (from) { where.push("purchase_date>=?"); args.push(from); }
  if (to) { where.push("purchase_date<=?"); args.push(to); }
  const clause = where.length ? "WHERE " + where.join(" AND ") : "";
  const byPeriod = db.prepare(`SELECT ${bucket} label, SUM(bags) bags, SUM(bags)*50 reward FROM purchases ${clause} GROUP BY label ORDER BY label DESC`).all(...args);
  const bySite = db.prepare(`SELECT site_name label, SUM(bags) bags, SUM(bags)*50 reward FROM purchases ${clause} GROUP BY site_name ORDER BY bags DESC`).all(...args);
  const byContractor = db.prepare(`SELECT u.name label, SUM(p.bags) bags, SUM(p.bags)*50 reward FROM purchases p JOIN users u ON u.id=p.contractor_id ${where.length ? "WHERE " + where.join(" AND ") : ""} GROUP BY p.contractor_id ORDER BY bags DESC`).all(...args);
  res.json({ byPeriod, bySite, byContractor });
});

app.get("/api/backup", auth, adminOnly, (_req, res) => {
  const backup = {
    exportedAt: new Date().toISOString(),
    users: db.prepare("SELECT id,name,mobile,role,active,created_at FROM users").all(),
    purchases: db.prepare("SELECT * FROM purchases").all(),
    adjustments: db.prepare("SELECT * FROM adjustments").all()
  };
  res.setHeader("Content-Disposition", `attachment; filename="gunjan-backup-${today()}.json"`);
  res.json(backup);
});

app.get("*", (_req, res) => res.sendFile(path.join(__dirname, "public", "index.html")));

const adminMobile = process.env.ADMIN_MOBILE;
const adminPassword = process.env.ADMIN_PASSWORD;
if (adminMobile && adminPassword) {
  if (!validMobile(adminMobile) || adminPassword.length < 8) {
    console.error("ADMIN_MOBILE must be a valid 10-digit Indian mobile; ADMIN_PASSWORD must be at least 8 characters.");
    process.exit(1);
  }
  const existing = db.prepare("SELECT id FROM users WHERE mobile=?").get(adminMobile);
  if (!existing) {
    const hash = bcrypt.hashSync(adminPassword, 12);
    db.prepare("INSERT INTO users(name,mobile,password_hash,role) VALUES('Gunjan Enterprises Admin',?,?,'admin')").run(adminMobile, hash);
    console.log("Initial admin account created.");
  }
} else {
  console.warn("ADMIN_MOBILE / ADMIN_PASSWORD not set. Configure them before first use.");
}

app.listen(PORT, () => console.log(`Gunjan Enterprises website running on port ${PORT}`));
