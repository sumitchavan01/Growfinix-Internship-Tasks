const mongoose = require('mongoose');

const userSchema = new mongoose.Schema({
  name: { type: String, required: true, trim: true, maxlength: 80 },
  email: { type: String, required: true, unique: true, lowercase: true, trim: true, index: true },
  passwordHash: { type: String, required: true, select: false },
  role: { type: String, enum: ['user', 'editor', 'admin'], default: 'user' },
  emailVerifiedAt: { type: Date, default: null },
  emailOtpHash: { type: String, select: false },
  emailOtpExpiresAt: Date,
  resetOtpHash: { type: String, select: false },
  resetOtpExpiresAt: Date,
  refreshTokenHash: { type: String, select: false },
  refreshTokenExpiresAt: Date
}, { timestamps: true });

module.exports = mongoose.model('User', userSchema);
