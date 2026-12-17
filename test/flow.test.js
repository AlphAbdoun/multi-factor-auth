const test = require("node:test");
const assert = require("node:assert");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { createApp } = require("../server");
const { totp } = require("../src/totp");

async function startServer() {
  const dataDir = fs.mkdtempSync(path.join(os.tmpdir(), "mfa-"));
  const app = createApp({ dataDir, secret: "test-secret" });
  const server = await new Promise((resolve) => {
    const s = app.listen(0, () => resolve(s));
  });
  const base = `http://127.0.0.1:${server.address().port}`;
  let cookies = {};

  const call = async (method, url, body) => {
    const res = await fetch(base + url, {
      method,
      headers: {
        "content-type": "application/json",
        cookie: Object.entries(cookies).map(([k, v]) => `${k}=${v}`).join("; "),
      },
      body: body ? JSON.stringify(body) : undefined,
    });
    for (const header of res.headers.getSetCookie()) {
      const [pair] = header.split(";");
      const [name, value] = pair.split("=");
      if (value) cookies[name] = value;
      else delete cookies[name];
    }
    return { status: res.status, body: await res.json() };
  };

  return { call, dataDir, close: () => server.close(), resetCookies: () => (cookies = {}) };
}

test("register, enroll, sign in with password and code, sign out", async () => {
  const srv = await startServer();
  try {
    const reg = await srv.call("POST", "/api/register", { email: "demo@example.com", password: "a-long-password" });
    assert.strictEqual(reg.status, 200);
    assert.strictEqual(reg.body.step, "enroll");
    const secret = reg.body.secret;

    const enrolled = await srv.call("POST", "/api/verify", { code: totp(secret) });
    assert.strictEqual(enrolled.body.step, "done");

    srv.resetCookies();
    assert.strictEqual((await srv.call("GET", "/api/session")).status, 401);

    const login = await srv.call("POST", "/api/login", { email: "demo@example.com", password: "a-long-password" });
    assert.strictEqual(login.body.step, "totp");
    assert.strictEqual((await srv.call("GET", "/api/session")).status, 401);

    const verified = await srv.call("POST", "/api/verify", { code: totp(secret) });
    assert.strictEqual(verified.status, 200);

    const session = await srv.call("GET", "/api/session");
    assert.strictEqual(session.body.email, "demo@example.com");
    assert.ok(session.body.events.some((e) => e.event === "login_succeeded"));

    await srv.call("POST", "/api/logout");
    assert.strictEqual((await srv.call("GET", "/api/session")).status, 401);

    const stored = fs.readFileSync(path.join(srv.dataDir, "users.json"), "utf8");
    assert.ok(!stored.includes("a-long-password"));
  } finally {
    srv.close();
  }
});

test("five wrong passwords lock the account", async () => {
  const srv = await startServer();
  try {
    await srv.call("POST", "/api/register", { email: "lock@example.com", password: "a-long-password" });
    srv.resetCookies();
    for (let i = 0; i < 5; i++) {
      const res = await srv.call("POST", "/api/login", { email: "lock@example.com", password: "wrong-password" });
      assert.strictEqual(res.status, 401);
    }
    const blocked = await srv.call("POST", "/api/login", { email: "lock@example.com", password: "a-long-password" });
    assert.strictEqual(blocked.status, 423);
  } finally {
    srv.close();
  }
});

test("a wrong code does not open a session", async () => {
  const srv = await startServer();
  try {
    await srv.call("POST", "/api/register", { email: "code@example.com", password: "a-long-password" });
    const res = await srv.call("POST", "/api/verify", { code: "000000" });
    assert.strictEqual(res.status, 401);
    assert.strictEqual((await srv.call("GET", "/api/session")).status, 401);
  } finally {
    srv.close();
  }
});
