const crypto = require('node:crypto');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const config = require('../config');

const randomOtp = () => crypto.randomInt(0, 1_000_000).toString().padStart(6, '0');
const hashOtp = (otp) => crypto.createHmac('sha256', config.otpPepper).update(otp).digest('hex');
const makeRefreshHash = (token) => crypto.createHash('sha256').update(token).digest('hex');
const safeEqual = (a, b) => {
  const left = Buffer.from(a || ''); const right = Buffer.from(b || '');
  return left.length === right.length && crypto.timingSafeEqual(left, right);
};
const signAccess = (user) => jwt.sign({ sub: user.id, role: user.role, type: 'access' }, config.accessSecret, { expiresIn: `${config.accessMinutes}m` });
const signRefresh = (user) => jwt.sign({ sub: user.id, type: 'refresh', jti: crypto.randomUUID() }, config.refreshSecret, { expiresIn: `${config.refreshDays}d` });
const hashPassword = (password) => bcrypt.hash(password, 12);
const comparePassword = (password, hash) => bcrypt.compare(password, hash);

module.exports = { randomOtp, hashOtp, makeRefreshHash, safeEqual, signAccess, signRefresh, hashPassword, comparePassword };
