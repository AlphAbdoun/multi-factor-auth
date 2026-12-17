const crypto = require("node:crypto");
const path = require("node:path");
const express = require("express");
const cookieParser = require("cookie-parser");
const { hashPassword, verifyPassword } = require("./src/passwords");
const { generateSecret, verifyTotp, otpauthUrl } = require("./src/totp");
const { UserStore, AuditLog } = require("./src/store");
const { createSigner } = require("./src/session");

const MAX_FAILURES = 5;
const LOCK_MS = 15 * 60 * 1000;
const PENDING_MS = 5 * 60 * 1000;
const SESSION_MS = 8 * 60 * 60 * 1000;
const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

function createApp({ dataDir = path.join(__dirname, "data"), secret, now = () => Date.now() } = {}) {
  const users = new UserStore(path.join(dataDir, "users.json"));
  const audit = new AuditLog(path.join(dataDir, "audit.log"));
  const signer = createSigner(secret || process.env.SESSION_SECRET || crypto.randomBytes(32).toString("hex"));
  const cookieOptions = { httpOnly: true, sameSite: "strict", secure: process.env.NODE_ENV === "production" };

  const app = express();
  app.use(express.json());
  app.use(cookieParser());
  app.use(express.static(path.join(__dirname, "public")));

  const readCookie = (req, name) => {
    const payload = signer.verify(req.cookies[name]);
    return payload && (!payload.exp || payload.exp > now()) ? payload : null;
  };

  const setPending = (res, email, stage) =>
    res.cookie("pending", signer.sign({ email, stage, exp: now() + PENDING_MS }), cookieOptions);

  const startSession = (res, email) => {
    res.clearCookie("pending");
    res.cookie("session", signer.sign({ email, exp: now() + SESSION_MS }), cookieOptions);
  };

  const registerFailure = (email, user, req, reason) => {
    user.failed = (user.failed || 0) + 1;
    if (user.failed >= MAX_FAILURES) {
      user.lockedUntil = now() + LOCK_MS;
      user.failed = 0;
      audit.write("account_locked", email, req);
    }
    users.set(email, user);
    audit.write("login_failed", email, req, { reason });
  };

  const enrollment = (email, user) => ({ secret: user.totpSecret, otpauth: otpauthUrl(user.totpSecret, email) });

  app.post("/api/register", (req, res) => {
    const email = String(req.body?.email || "").trim().toLowerCase();
    const password = String(req.body?.password || "");
    if (!EMAIL_RE.test(email)) return res.status(400).json({ error: "Enter a valid email address." });
    if (password.length < 8) return res.status(400).json({ error: "Use at least 8 characters for the password." });
    if (users.get(email)) return res.status(409).json({ error: "An account already exists for this email." });

    const user = { passwordHash: hashPassword(password), totpSecret: generateSecret(), totpConfirmed: false, failed: 0, lockedUntil: 0 };
    users.set(email, user);
    audit.write("registered", email, req);
    setPending(res, email, "enroll");
    res.json({ step: "enroll", ...enrollment(email, user) });
  });

  app.post("/api/login", (req, res) => {
    const email = String(req.body?.email || "").trim().toLowerCase();
    const password = String(req.body?.password || "");
    const user = users.get(email);
    if (!user) {
      audit.write("login_failed", email, req, { reason: "unknown_account" });
      return res.status(401).json({ error: "Wrong email or password." });
    }
    if (user.lockedUntil > now()) {
      audit.write("login_blocked", email, req);
      return res.status(423).json({ error: "Too many attempts. Try again in a few minutes." });
    }
    if (!verifyPassword(password, user.passwordHash)) {
      registerFailure(email, user, req, "password");
      return res.status(401).json({ error: "Wrong email or password." });
    }
    audit.write("password_ok", email, req);
    if (!user.totpConfirmed) {
      setPending(res, email, "enroll");
      return res.json({ step: "enroll", ...enrollment(email, user) });
    }
    setPending(res, email, "totp");
    res.json({ step: "totp" });
  });

  app.post("/api/verify", (req, res) => {
    const pending = readCookie(req, "pending");
    if (!pending) return res.status(401).json({ error: "Your sign-in expired. Start again." });
    const user = users.get(pending.email);
    if (!user || user.lockedUntil > now()) return res.status(423).json({ error: "Too many attempts. Try again in a few minutes." });

    if (!verifyTotp(user.totpSecret, String(req.body?.code || "").trim(), now())) {
      registerFailure(pending.email, user, req, "totp");
      return res.status(401).json({ error: "That code is not valid. Check your authenticator app." });
    }
    if (pending.stage === "enroll") {
      user.totpConfirmed = true;
      audit.write("totp_enrolled", pending.email, req);
    }
    user.failed = 0;
    users.set(pending.email, user);
    audit.write("login_succeeded", pending.email, req);
    startSession(res, pending.email);
    res.json({ step: "done", email: pending.email });
  });

  app.get("/api/session", (req, res) => {
    const session = readCookie(req, "session");
    if (!session) return res.status(401).json({ error: "Not signed in." });
    res.json({ email: session.email, events: audit.recent(session.email) });
  });

  app.post("/api/logout", (req, res) => {
    const session = readCookie(req, "session");
    if (session) audit.write("logout", session.email, req);
    res.clearCookie("session");
    res.clearCookie("pending");
    res.json({ ok: true });
  });

  return app;
}

if (require.main === module) {
  const port = Number(process.env.PORT) || 3000;
  createApp().listen(port, () => console.log(`Listening on http://localhost:${port}`));
}

module.exports = { createApp };
