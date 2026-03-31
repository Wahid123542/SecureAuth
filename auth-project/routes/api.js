const express = require('express');
const db = require('../db');

const router = express.Router();

function requireAuth(req, res, next) {
  if (!req.session.userId) return res.status(401).json({ error: 'Not authenticated.' });
  next();
}

// GET /api/me — return current user info
router.get('/me', requireAuth, (req, res) => {
  db.get(
    'SELECT id, email, created_at, last_login, login_count FROM users WHERE id = ?',
    [req.session.userId],
    (err, user) => {
      if (err || !user) return res.status(404).json({ error: 'User not found.' });
      res.json({ user });
    }
  );
});

// GET /api/session — check if logged in
router.get('/session', (req, res) => {
  res.json({
    authenticated: !!req.session.userId,
    email: req.session.email || null,
  });
});

module.exports = router;
