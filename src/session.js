const crypto = require("node:crypto");

function createSigner(secret) {
  const mac = (body) => crypto.createHmac("sha256", secret).update(body).digest("base64url");

  const sign = (payload) => {
    const body = Buffer.from(JSON.stringify(payload)).toString("base64url");
    return `${body}.${mac(body)}`;
  };

  const verify = (token) => {
    if (typeof token !== "string") return null;
    const [body, given] = token.split(".");
    if (!body || !given) return null;
    const expected = mac(body);
    if (given.length !== expected.length) return null;
    if (!crypto.timingSafeEqual(Buffer.from(given), Buffer.from(expected))) return null;
    const payload = JSON.parse(Buffer.from(body, "base64url").toString());
    if (payload.exp && payload.exp < Date.now()) return null;
    return payload;
  };

  return { sign, verify };
}

module.exports = { createSigner };
