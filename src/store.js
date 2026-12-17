const fs = require("node:fs");
const path = require("node:path");

class UserStore {
  constructor(file) {
    this.file = file;
    fs.mkdirSync(path.dirname(file), { recursive: true });
    this.users = fs.existsSync(file) ? JSON.parse(fs.readFileSync(file, "utf8")) : {};
  }

  get(email) {
    return this.users[email.toLowerCase()];
  }

  set(email, record) {
    this.users[email.toLowerCase()] = record;
    const tmp = `${this.file}.tmp`;
    fs.writeFileSync(tmp, JSON.stringify(this.users, null, 2));
    fs.renameSync(tmp, this.file);
  }
}

class AuditLog {
  constructor(file) {
    this.file = file;
    fs.mkdirSync(path.dirname(file), { recursive: true });
  }

  write(event, email, req, extra = {}) {
    const entry = {
      at: new Date().toISOString(),
      event,
      email,
      ip: req?.ip,
      userAgent: req?.get?.("user-agent"),
      ...extra,
    };
    fs.appendFileSync(this.file, JSON.stringify(entry) + "\n");
  }

  recent(email, limit = 10) {
    if (!fs.existsSync(this.file)) return [];
    return fs
      .readFileSync(this.file, "utf8")
      .trim()
      .split("\n")
      .filter(Boolean)
      .map((line) => JSON.parse(line))
      .filter((entry) => entry.email === email)
      .slice(-limit)
      .reverse();
  }
}

module.exports = { UserStore, AuditLog };
