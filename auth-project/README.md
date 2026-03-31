# Web Authentication System — Password Security Project

A full-stack authentication system demonstrating real-world password security practices.

## Features

| Feature | Implementation |
|---|---|
| Password hashing | bcrypt (12 rounds) |
| Entropy analysis | Real-time bits calculation |
| Brute-force guard | SQLite audit log + 5-attempt lockout |
| Session security | HttpOnly cookie, SameSite=Lax, regeneration on login |
| Security headers | Helmet.js (CSP, HSTS, X-Frame-Options, ...) |
| Rate limiting | express-rate-limit (10 req / 15 min on auth routes) |
| Timing-safe login | bcrypt runs even for unknown emails |
| Password generator | Cryptographically random, guaranteed diversity |
| Common pw detection | Blocked list of top 30 breached passwords |

## Project Structure

```
auth-project/
├── server.js              # Express app, middleware, routes
├── db.js                  # SQLite setup (users + login_attempts tables)
├── routes/
│   ├── auth.js            # POST /auth/register, /auth/login, /auth/logout
│   └── api.js             # GET /api/me, /api/session
├── public/
│   ├── css/style.css      # Dark theme design system
│   ├── js/password-strength.js  # Shared strength meter logic
│   ├── index.html         # Landing page
│   ├── register.html      # Signup with live password meter
│   ├── login.html         # Login form
│   └── dashboard.html     # Protected page + security breakdown
└── auth.db                # SQLite database (auto-created on first run)
```

## Quick Start

```bash
# 1. Install dependencies
npm install

# 2. Run (development with auto-reload)
npm run dev

# 3. Or run in production
npm start
```

Open → http://localhost:3000

## Security Concepts Explained

### bcrypt Hashing
```
plain password  →  bcrypt(password, salt, rounds=12)  →  stored hash
```
- Auto-generates a unique salt per password
- Work factor 12 = ~250ms per hash — fast enough for UX, too slow to brute-force
- bcrypt.compare() is safe against timing attacks

### Entropy Calculation
```
bits = length × log₂(charset_size)
```
- Lowercase only (26): 8 chars = ~37 bits (weak)
- Mixed case + digits + symbols (94): 12 chars = ~78 bits (strong)

### Session Fixation Prevention
```js
req.session.regenerate(() => {
  req.session.userId = user.id;  // new session ID after login
});
```

### Timing-Safe Login
```js
// Always run bcrypt — even if user not found
const dummyHash = '$2a$12$invalidhashfortimingnormalization...';
const match = user
  ? await bcrypt.compare(password, user.password_hash)
  : await bcrypt.compare(password, dummyHash).then(() => false);
```

## Environment Variables

Copy `.env.example` to `.env` for production:

```
SESSION_SECRET=your-long-random-secret-here
PORT=3000
NODE_ENV=production
```

In production also set `cookie.secure = true` (requires HTTPS).
