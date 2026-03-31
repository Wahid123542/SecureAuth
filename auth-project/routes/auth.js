const express = require('express');
const bcrypt  = require('bcryptjs');
const { v4: uuidv4 } = require('uuid');
const db = require('../db');

const router = express.Router();

const BCRYPT_ROUNDS = 12; // Work factor — higher = slower hash = harder to brute-force

// ── Shared password validator ─────────────────────────────────────────────────
const COMMON_PASSWORDS = new Set([
  'password','123456','qwerty','abc123','letmein','monkey','master',
  'dragon','111111','baseball','iloveyou','trustno1','sunshine','princess',
  'welcome','shadow','superman','michael','football','password1','pass123',
  '12345678','123456789','1234567890','qwerty123','admin','login','hello',
]);

function validatePassword(pw) {
  const errors = [];
  if (!pw || pw.length < 8)         errors.push('Password must be at least 8 characters.');
  if (!/[A-Z]/.test(pw))            errors.push('Password must include an uppercase letter.');
  if (!/[a-z]/.test(pw))            errors.push('Password must include a lowercase letter.');
  if (!/[0-9]/.test(pw))            errors.push('Password must include a number.');
  if (COMMON_PASSWORDS.has(pw.toLowerCase())) errors.push('Password is too common.');
  return errors;
}

function validateEmail(email) {
  return /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email);
}

// ── POST /auth/register ───────────────────────────────────────────────────────
router.post('/register', async (req, res) => {
  try {
    const { email, password } = req.body;

    if (!email || !password)
      return res.status(400).json({ error: 'Email and password are required.' });

    if (!validateEmail(email))
      return res.status(400).json({ error: 'Invalid email address.' });

    const pwErrors = validatePassword(password);
    if (pwErrors.length)
      return res.status(400).json({ error: pwErrors[0], errors: pwErrors });

    // Check if email already exists
    const existing = await dbGet('SELECT id FROM users WHERE email = ?', [email]);
    if (existing)
      return res.status(409).json({ error: 'An account with this email already exists.' });

    // Hash password with bcrypt (auto-generates salt)
    const passwordHash = await bcrypt.hash(password, BCRYPT_ROUNDS);

    const id = uuidv4();
    await dbRun(
      'INSERT INTO users (id, email, password_hash) VALUES (?, ?, ?)',
      [id, email.toLowerCase(), passwordHash]
    );

    // Auto-login after register
    req.session.userId  = id;
    req.session.email   = email.toLowerCase();

    return res.json({
      success: true,
      message: 'Account created successfully.',
      redirect: '/dashboard',
    });
  } catch (err) {
    console.error('Register error:', err);
    return res.status(500).json({ error: 'Server error. Please try again.' });
  }
});

// ── POST /auth/login ──────────────────────────────────────────────────────────
router.post('/login', async (req, res) => {
  const ip = req.ip || req.connection.remoteAddress;
  try {
    const { email, password } = req.body;

    if (!email || !password)
      return res.status(400).json({ error: 'Email and password are required.' });

    // Check recent failed attempts for this email (brute-force guard)
    const recentFails = await dbGet(
      `SELECT COUNT(*) as cnt FROM login_attempts
       WHERE email = ? AND success = 0 AND attempted_at > (unixepoch() - 900)`,
      [email]
    );
    if (recentFails && recentFails.cnt >= 5) {
      return res.status(429).json({
        error: 'Too many failed attempts. Please wait 15 minutes before trying again.',
      });
    }

    const user = await dbGet('SELECT * FROM users WHERE email = ?', [email.toLowerCase()]);

    // Always run bcrypt compare to prevent timing attacks (even if user not found)
    const dummyHash = '$2a$12$invalidhashfortimingnormalization00000000000000000000000';
    const match = user
      ? await bcrypt.compare(password, user.password_hash)
      : await bcrypt.compare(password, dummyHash).then(() => false);

    // Log attempt
    await dbRun(
      'INSERT INTO login_attempts (email, ip, success) VALUES (?, ?, ?)',
      [email.toLowerCase(), ip, match ? 1 : 0]
    );

    if (!match) {
      return res.status(401).json({ error: 'Invalid email or password.' });
    }

    // Update last login
    await dbRun(
      'UPDATE users SET last_login = unixepoch(), login_count = login_count + 1 WHERE id = ?',
      [user.id]
    );

    // Regenerate session to prevent fixation
    req.session.regenerate((err) => {
      if (err) throw err;
      req.session.userId = user.id;
      req.session.email  = user.email;
      res.json({ success: true, redirect: '/dashboard' });
    });
  } catch (err) {
    console.error('Login error:', err);
    return res.status(500).json({ error: 'Server error. Please try again.' });
  }
});

// ── POST /auth/logout ─────────────────────────────────────────────────────────
router.post('/logout', (req, res) => {
  req.session.destroy(() => {
    res.clearCookie('connect.sid');
    res.json({ success: true, redirect: '/' });
  });
});

// ── Helpers ───────────────────────────────────────────────────────────────────
function dbGet(sql, params) {
  return new Promise((resolve, reject) => {
    db.get(sql, params, (err, row) => err ? reject(err) : resolve(row));
  });
}

function dbRun(sql, params) {
  return new Promise((resolve, reject) => {
    db.run(sql, params, function (err) { err ? reject(err) : resolve(this); });
  });
}

module.exports = router;
