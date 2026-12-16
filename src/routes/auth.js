const express = require('express');
const { z } = require('zod');
const jwt = require('jsonwebtoken');
const config = require('../config');
const User = require('../models/User');
const asyncHandler = require('../middleware/asyncHandler');
const validate = require('../middleware/validate');
const { randomOtp, hashOtp, makeRefreshHash, safeEqual, signAccess, signRefresh, hashPassword, comparePassword } = require('../utils/security');
const { sendOtp } = require('../utils/mailer');

const router = express.Router();
const email = z.string().trim().email().max(254).transform((v) => v.toLowerCase());
const otp = z.string().regex(/^\d{6}$/, 'OTP must contain exactly 6 digits');
const password = z.string().min(10).max(72).regex(/[a-z]/, 'Add a lowercase letter').regex(/[A-Z]/, 'Add an uppercase letter').regex(/[0-9]/, 'Add a number');
const bodySchema = (shape) => validate(z.object({ body: z.object(shape), params: z.object({}) }));
const expiry = () => new Date(Date.now() + config.otpMinutes * 60_000);
const refreshCookie = { httpOnly: true, secure: config.isProduction, sameSite: 'strict', path: '/api/auth', maxAge: config.refreshDays * 86_400_000 };
const publicUser = (user) => ({ id: user.id, name: user.name, email: user.email, role: user.role });

router.post('/register', bodySchema({ name: z.string().trim().min(2).max(80), email, password }), asyncHandler(async (req, res) => {
  const { name, email: address, password: plain } = req.validated.body;
  if (await User.exists({ email: address })) return res.status(409).json({ error: 'An account with this email already exists' });
  const code = randomOtp();
  const user = await User.create({ name, email: address, passwordHash: await hashPassword(plain), emailOtpHash: hashOtp(code), emailOtpExpiresAt: expiry() });
  try { await sendOtp(address, code, 'verify'); }
  catch (error) { await User.deleteOne({ _id: user.id }); throw error; }
  res.status(201).json({ message: 'Account created. Check your email for the verification code.' });
}));

router.post('/verify-email', bodySchema({ email, otp }), asyncHandler(async (req, res) => {
  const { email: address, otp: code } = req.validated.body;
  const user = await User.findOne({ email: address }).select('+emailOtpHash');
  if (!user || !user.emailOtpHash || !user.emailOtpExpiresAt || user.emailOtpExpiresAt < new Date() || !safeEqual(user.emailOtpHash, hashOtp(code))) return res.status(400).json({ error: 'Invalid or expired verification code' });
  user.emailVerifiedAt = new Date(); user.emailOtpHash = undefined; user.emailOtpExpiresAt = undefined;
  await user.save();
  res.json({ message: 'Email verified. You can now log in.' });
}));

router.post('/resend-verification', bodySchema({ email }), asyncHandler(async (req, res) => {
  const { email: address } = req.validated.body;
  const user = await User.findOne({ email: address }).select('+emailOtpHash');
  if (user && !user.emailVerifiedAt) {
    const code = randomOtp(); user.emailOtpHash = hashOtp(code); user.emailOtpExpiresAt = expiry(); await user.save(); await sendOtp(address, code, 'verify');
  }
  res.json({ message: 'If the account needs verification, a code has been sent.' });
}));

router.post('/login', bodySchema({ email, password: z.string().min(1).max(72) }), asyncHandler(async (req, res) => {
  const { email: address, password: plain } = req.validated.body;
  const user = await User.findOne({ email: address }).select('+passwordHash');
  const valid = user ? await comparePassword(plain, user.passwordHash) : false;
  if (!valid) return res.status(401).json({ error: 'Invalid email or password' });
  if (!user.emailVerifiedAt) return res.status(403).json({ error: 'Verify your email before logging in' });
  const refresh = signRefresh(user);
  user.refreshTokenHash = makeRefreshHash(refresh); user.refreshTokenExpiresAt = new Date(Date.now() + config.refreshDays * 86_400_000); await user.save();
  res.cookie('refreshToken', refresh, refreshCookie).json({ user: publicUser(user), accessToken: signAccess(user), tokenType: 'Bearer', expiresIn: `${config.accessMinutes}m` });
}));

router.post('/refresh', asyncHandler(async (req, res) => {
  const token = req.cookies.refreshToken;
  if (!token) return res.status(401).json({ error: 'Refresh token required' });
  let payload;
  try { payload = jwt.verify(token, config.refreshSecret); } catch { res.clearCookie('refreshToken', refreshCookie); return res.status(401).json({ error: 'Invalid or expired refresh token' }); }
  if (payload.type !== 'refresh') return res.status(401).json({ error: 'Invalid token type' });
  const user = await User.findById(payload.sub).select('+refreshTokenHash');
  if (!user || !user.refreshTokenHash || !safeEqual(user.refreshTokenHash, makeRefreshHash(token)) || user.refreshTokenExpiresAt < new Date()) {
    if (user) { user.refreshTokenHash = undefined; user.refreshTokenExpiresAt = undefined; await user.save(); }
    res.clearCookie('refreshToken', refreshCookie); return res.status(401).json({ error: 'Refresh token already used or revoked. Log in again.' });
  }
  const rotated = signRefresh(user);
  user.refreshTokenHash = makeRefreshHash(rotated); user.refreshTokenExpiresAt = new Date(Date.now() + config.refreshDays * 86_400_000); await user.save();
  res.cookie('refreshToken', rotated, refreshCookie).json({ accessToken: signAccess(user), tokenType: 'Bearer', expiresIn: `${config.accessMinutes}m` });
}));

router.post('/logout', asyncHandler(async (req, res) => {
  const token = req.cookies.refreshToken;
  if (token) {
    try {
      const payload = jwt.verify(token, config.refreshSecret);
      const user = await User.findById(payload.sub).select('+refreshTokenHash');
      if (user && safeEqual(user.refreshTokenHash, makeRefreshHash(token))) { user.refreshTokenHash = undefined; user.refreshTokenExpiresAt = undefined; await user.save(); }
    } catch { /* Expired or invalid tokens are still cleared from the browser. */ }
  }
  res.clearCookie('refreshToken', refreshCookie).json({ message: 'Logged out' });
}));

router.post('/forgot-password', bodySchema({ email }), asyncHandler(async (req, res) => {
  const { email: address } = req.validated.body;
  const user = await User.findOne({ email: address });
  if (user && user.emailVerifiedAt) {
    const code = randomOtp(); user.resetOtpHash = hashOtp(code); user.resetOtpExpiresAt = expiry(); await user.save(); await sendOtp(address, code, 'reset');
  }
  res.json({ message: 'If a verified account exists, a password reset code has been sent.' });
}));

router.post('/reset-password', bodySchema({ email, otp, newPassword: password }), asyncHandler(async (req, res) => {
  const { email: address, otp: code, newPassword } = req.validated.body;
  const user = await User.findOne({ email: address }).select('+resetOtpHash +refreshTokenHash');
  if (!user || !user.resetOtpHash || !user.resetOtpExpiresAt || user.resetOtpExpiresAt < new Date() || !safeEqual(user.resetOtpHash, hashOtp(code))) return res.status(400).json({ error: 'Invalid or expired reset code' });
  user.passwordHash = await hashPassword(newPassword); user.resetOtpHash = undefined; user.resetOtpExpiresAt = undefined;
  user.refreshTokenHash = undefined; user.refreshTokenExpiresAt = undefined;
  await user.save(); res.clearCookie('refreshToken', refreshCookie).json({ message: 'Password updated. Please log in again.' });
}));

module.exports = router;
