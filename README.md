# Multi-factor auth

A small Express app that signs users in with two factors: a password and a time-based one-time code (TOTP) from any authenticator app (Google Authenticator, Aegis, 1Password and others).

## What it does

- **Registration** stores the password as a salted scrypt hash and creates a TOTP secret for the account.
- **Enrollment** shows the secret and an `otpauth://` link; the account is only usable once a first code is confirmed.
- **Sign-in** checks the password, then asks for the current 6-digit code. One 30 s step of clock drift is accepted.
- **Lockout** after 5 failed attempts (password or code) for 15 minutes.
- **Sessions** are HMAC-signed, `httpOnly`, `sameSite=strict` cookies that expire after 8 hours.
- **Audit log** of every registration, success, failure, lockout and sign-out in `data/audit.log` (JSON lines), with the latest events shown after sign-in.

TOTP (RFC 6238) is implemented with Node's `crypto` module and tested against the RFC vectors.

## Run

```bash
npm install
npm start
```

Open http://localhost:3000. Set `SESSION_SECRET` to keep sessions valid across restarts, and `NODE_ENV=production` behind HTTPS so cookies are marked `secure`.

## Test

```bash
npm test
```

## Layout

```
server.js          routes and the sign-in flow
src/totp.js        base32, HOTP and TOTP
src/passwords.js   scrypt hashing
src/session.js     signed cookie tokens
src/store.js       JSON user store and audit log
public/            sign-in page
test/              unit tests and an end-to-end flow
```

User data lives in `data/`, which is not tracked.
