# AuthShield - Task 1

A learning implementation of the Growfinix Backend Task 1: secure authentication and role based access with Express and MongoDB.

## What is included

- Registration, email OTP verification, and resend verification code
- Login with bcrypt password hashing
- Short lived JWT access token and rotating refresh token in an HTTP-only cookie
- Forgot/reset password with expiring OTP; resets revoke refresh sessions
- Roles: `user`, `editor`, `admin`; admin-only user listing and role updates
- Zod validation, Helmet headers, credentialed CORS, JSON size limit, and auth rate limiting

## Run locally

Requirements: Node.js 20+, MongoDB running locally or a MongoDB connection string, and an SMTP server. For local OTP testing, run smtp4dev and use the provided localhost SMTP settings; messages are captured in its local inbox.

1. Copy `.env.example` to `.env` and set the MongoDB URI, two different JWT secrets (32+ characters), and OTP pepper. The example config uses smtp4dev on `127.0.0.1:25` without authentication for local testing. Keep `.env` private.
2. Install packages: `npm install`
3. Start the API: `npm run dev`
4. Check `GET http://localhost:4000/health`.
5. Import `postman/AuthShield.postman_collection.json` into Postman and follow the requests in order.

To seed the first administrator, set `BOOTSTRAP_ADMIN_EMAIL` and `BOOTSTRAP_ADMIN_PASSWORD` in `.env` (12+ characters), then run `npm run seed:admin`. Remove those values after setup. The API never lets a user choose their own role during registration.

## API overview

All routes are under `http://localhost:4000`.

| Method | Route | Purpose | Access |
|---|---|---|---|
| GET | `/health` | Liveness check | Public |
| POST | `/api/auth/register` | Create account and send email OTP | Public |
| POST | `/api/auth/verify-email` | Verify email using OTP | Public |
| POST | `/api/auth/resend-verification` | Resend verification code | Public |
| POST | `/api/auth/login` | Return access JWT and set refresh cookie | Public |
| POST | `/api/auth/refresh` | Rotate refresh cookie and return new access JWT | Cookie |
| POST | `/api/auth/logout` | Revoke current refresh session | Cookie |
| POST | `/api/auth/forgot-password` | Send password reset OTP | Public |
| POST | `/api/auth/reset-password` | Set new password and revoke refresh session | Public + OTP |
| GET | `/api/users/me` | Current user | Access JWT |
| GET | `/api/users` | List users (max 100) | Admin |
| PATCH | `/api/users/:id/role` | Change a user's role | Admin |
| GET | `/api/users/editor-content` | Example editor-only resource | Editor or Admin |

Send protected access requests with `Authorization: Bearer <accessToken>`. Postman/browser clients must preserve cookies for refresh and logout. In production, use HTTPS, set a strict CORS origin, use a real mail provider, and review rate limits and logging for your deployment.

## How the main pieces work

- `src/models/User.js` is the MongoDB schema. Passwords and refresh tokens are stored as hashes; OTP values are HMAC hashes.
- `src/routes/auth.js` implements authentication workflows. Registration assigns the default `user` role; a role is never accepted from that request.
- `src/utils/security.js` centralizes hashing and JWT creation. Access tokens are short lived; the refresh token is rotated each time `/refresh` is used.
- `src/middleware/auth.js` checks access JWTs and role permissions before private routes run.
- `src/middleware/validate.js` rejects malformed input before route logic.
- `src/app.js` wires security headers, CORS, cookies, rate limiting, routes, and errors; `src/server.js` connects MongoDB and starts the server.

## Request examples

Register:
```json
{ "name": "Aarav", "email": "aarav@example.com", "password": "StrongPass123" }
```

Verify email:
```json
{ "email": "aarav@example.com", "otp": "123456" }
```

Reset password:
```json
{ "email": "aarav@example.com", "otp": "123456", "newPassword": "AnotherStrong123" }
```

## Learning checklist

1. Trace `POST /register`: validation -> hash password -> store user and OTP hash -> email OTP.
2. Trace `POST /login`: compare password -> sign both tokens -> save refresh hash -> set cookie.
3. Trace `POST /refresh`: verify refresh token -> compare saved hash -> rotate cookie -> send new access token.
4. Trace `GET /api/users`: `requireAuth` verifies identity, then `allowRoles('admin')` checks authorization.

This is an internship learning project, not a security audit. Before production, add automated tests, email delivery retries, per-account OTP attempt limits, audit logs, and review multi-device session behavior.
