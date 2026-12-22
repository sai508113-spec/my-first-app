const express = require("express");
const crypto = require("crypto");
const path = require("path");

const app = express();
const PORT = process.env.PORT || 3000;

app.use(express.urlencoded({ extended: false }));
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

// Placeholder user store for development only.
// Replace with a real database or directory lookup before any real use.
const users = new Map([
  ["admin", hashPassword("admin123")],
]);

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

  res.send("<h1>Welcome to LIMS</h1>");
});

app.listen(PORT, () => {
  console.log(`Server running at http://localhost:${PORT}`);
});
