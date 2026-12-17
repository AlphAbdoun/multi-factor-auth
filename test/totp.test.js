const test = require("node:test");
const assert = require("node:assert");
const { base32Encode, base32Decode, hotp, totp, verifyTotp, generateSecret } = require("../src/totp");
const { hashPassword, verifyPassword } = require("../src/passwords");
const { createSigner } = require("../src/session");

const RFC_KEY = Buffer.from("12345678901234567890");

test("base32 round trip", () => {
  const buf = Buffer.from("hello world, factor two");
  assert.deepStrictEqual(base32Decode(base32Encode(buf)), buf);
  assert.strictEqual(base32Encode(Buffer.from("foobar")), "MZXW6YTBOI");
});

test("HOTP matches RFC 4226 vectors", () => {
  const expected = ["755224", "287082", "359152", "969429", "338314", "254676", "287922", "162583", "399871", "520489"];
  expected.forEach((code, counter) => assert.strictEqual(hotp(RFC_KEY, counter), code));
});

test("TOTP matches RFC 6238 SHA-1 vectors", () => {
  const secret = base32Encode(RFC_KEY);
  assert.strictEqual(totp(secret, 59 * 1000, 8), "94287082");
  assert.strictEqual(totp(secret, 1111111109 * 1000, 8), "07081804");
  assert.strictEqual(totp(secret, 1234567890 * 1000, 8), "89005924");
});

test("verifyTotp accepts one step of drift and rejects older codes", () => {
  const secret = generateSecret();
  const t = 1_700_000_000_000;
  assert.ok(verifyTotp(secret, totp(secret, t), t));
  assert.ok(verifyTotp(secret, totp(secret, t - 30_000), t));
  assert.ok(!verifyTotp(secret, totp(secret, t - 90_000), t));
  assert.ok(!verifyTotp(secret, "12ab56", t));
});

test("passwords are salted and verified", () => {
  const a = hashPassword("correct horse");
  const b = hashPassword("correct horse");
  assert.notStrictEqual(a, b);
  assert.ok(verifyPassword("correct horse", a));
  assert.ok(!verifyPassword("wrong horse", a));
});

test("signed tokens reject tampering and expiry", () => {
  const signer = createSigner("test-secret");
  const token = signer.sign({ email: "a@b.co", exp: Date.now() + 1000 });
  assert.strictEqual(signer.verify(token).email, "a@b.co");
  assert.strictEqual(signer.verify(token.slice(0, -2) + "xx"), null);
  assert.strictEqual(signer.verify(signer.sign({ email: "a@b.co", exp: Date.now() - 1 })), null);
});
