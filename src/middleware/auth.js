const jwt = require('jsonwebtoken');
const config = require('../config');
const User = require('../models/User');
const asyncHandler = require('./asyncHandler');

const requireAuth = asyncHandler(async (req, res, next) => {
  const header = req.get('authorization') || '';
  const token = header.startsWith('Bearer ') ? header.slice(7) : null;
  if (!token) return res.status(401).json({ error: 'Access token required' });
  try {
    const payload = jwt.verify(token, config.accessSecret);
    if (payload.type !== 'access') return res.status(401).json({ error: 'Invalid token type' });
    const user = await User.findById(payload.sub).select('name email role emailVerifiedAt');
    if (!user || !user.emailVerifiedAt) return res.status(401).json({ error: 'Account unavailable' });
    req.user = user;
    next();
  } catch {
    return res.status(401).json({ error: 'Invalid or expired access token' });
  }
});

const allowRoles = (...roles) => (req, res, next) => {
  if (!req.user || !roles.includes(req.user.role)) return res.status(403).json({ error: 'Insufficient permissions' });
  next();
};

module.exports = { requireAuth, allowRoles };
