require('dotenv').config();
const mongoose = require('mongoose');
const config = require('../config');
const User = require('../models/User');
const { hashPassword } = require('../utils/security');

async function main() {
  const email = process.env.BOOTSTRAP_ADMIN_EMAIL?.trim().toLowerCase();
  const password = process.env.BOOTSTRAP_ADMIN_PASSWORD;
  if (!email || !password) throw new Error('Set BOOTSTRAP_ADMIN_EMAIL and BOOTSTRAP_ADMIN_PASSWORD in .env first.');
  if (password.length < 12) throw new Error('Bootstrap admin password must be at least 12 characters.');
  await mongoose.connect(config.mongoUri);
  const existing = await User.findOne({ email });
  if (existing) throw new Error('That email already has an account. Promote it through the admin API instead.');
  await User.create({ name: 'AuthShield Admin', email, passwordHash: await hashPassword(password), role: 'admin', emailVerifiedAt: new Date() });
  console.log(`Admin account created for ${email}`);
}
main().catch((error) => { console.error(error.message); process.exitCode = 1; }).finally(() => mongoose.disconnect());
