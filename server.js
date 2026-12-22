const express = require("express");
const crypto = require("crypto");
const path = require("path");

const app = express();
const PORT = process.env.PORT || 3000;
const SESSION_COOKIE = "lims_session";

app.use(express.urlencoded({ extended: false }));
app.use(express.json());
app.use(express.static(path.join(__dirname, "public")));

// Password hashing using Node's built-in scrypt (no extra packages).
function hashPassword(password) {
  const salt = crypto.randomBytes(16).toString("hex");
  const hash = crypto.scryptSync(password, salt, 64).toString("hex");
  return `${salt}:${hash}`;
}

function verifyPassword(password, stored) {
  const [salt, hash] = stored.split(":");
  const candidate = crypto.scryptSync(password, salt, 64);
  const expected = Buffer.from(hash, "hex");
  return expected.length === candidate.length && crypto.timingSafeEqual(candidate, expected);
}

// Development-only user store. User ID: user, password: admin.
// Replace with a real database or directory lookup before any real use.
const users = new Map([
  ["user", hashPassword("admin")],
]);

// In-memory sessions: token -> username. Cleared when the server restarts.
const sessions = new Map();

function parseCookies(header) {
  const cookies = {};
  (header || "").split(";").forEach((part) => {
    const idx = part.indexOf("=");
    if (idx > 0) {
      cookies[part.slice(0, idx).trim()] = decodeURIComponent(part.slice(idx + 1).trim());
    }
  });
  return cookies;
}

function currentUser(req) {
  const token = parseCookies(req.headers.cookie)[SESSION_COOKIE];
  return token && sessions.has(token) ? sessions.get(token) : null;
}

function requireAuth(req, res, next) {
  const username = currentUser(req);
  if (!username) {
    return res.redirect("/login.html");
  }
  req.username = username;
  next();
}

function requireAuthApi(req, res, next) {
  const username = currentUser(req);
  if (!username) {
    return res.status(401).json({ error: "Not logged in" });
  }
  req.username = username;
  next();
}

app.get("/", (req, res) => {
  res.redirect("/login.html");
});

app.post("/login", (req, res) => {
  const username = String(req.body.username || "").trim();
  const password = String(req.body.password || "");

  const stored = users.get(username);
  if (!stored || !verifyPassword(password, stored)) {
    return res.redirect("/login.html?error=1");
  }

  const token = crypto.randomBytes(32).toString("hex");
  sessions.set(token, username);
  res.setHeader(
    "Set-Cookie",
    `${SESSION_COOKIE}=${token}; HttpOnly; SameSite=Strict; Path=/`
  );
  res.redirect("/app");
});

app.post("/logout", (req, res) => {
  const token = parseCookies(req.headers.cookie)[SESSION_COOKIE];
  if (token) sessions.delete(token);
  res.setHeader("Set-Cookie", `${SESSION_COOKIE}=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0`);
  res.redirect("/login.html");
});

// Main application page: only served to logged-in users.
app.get("/app", requireAuth, (req, res) => {
  res.sendFile(path.join(__dirname, "private", "app.html"));
});

// Sample dashboard data. Replace with real queries once the LIMS database is connected.
app.get("/api/dashboard", requireAuthApi, (req, res) => {
  res.json({
    user: req.username,
    tasks: [
      { id: "TSK-1001", title: "Review sample receipt SR-2045", due: "2026-12-23", status: "Open" },
      { id: "TSK-1002", title: "Approve method validation report", due: "2026-12-24", status: "In Progress" },
      { id: "TSK-1003", title: "Verify stability pull schedule", due: "2026-12-29", status: "Open" },
    ],
    runs: [
      { id: "RUN-3310", product: "Product A", type: "HPLC Assay", status: "Running", started: "2026-12-22" },
      { id: "RUN-3311", product: "Product B", type: "Dissolution", status: "Queued", started: "-" },
      { id: "RUN-3312", product: "Product A", type: "Impurities", status: "Completed", started: "2026-12-21" },
    ],
  });
});

app.listen(PORT, () => {
  console.log(`Server running at http://localhost:${PORT}`);
});
