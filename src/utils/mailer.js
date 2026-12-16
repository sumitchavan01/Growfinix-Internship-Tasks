const nodemailer = require('nodemailer');

function getTransport() {
  const { SMTP_HOST, SMTP_PORT, SMTP_SECURE, SMTP_USER, SMTP_PASS } = process.env;
  if (!SMTP_HOST) throw new Error('Email delivery is not configured. Set SMTP_HOST in .env.');
  if (Boolean(SMTP_USER) !== Boolean(SMTP_PASS)) throw new Error('Set both SMTP_USER and SMTP_PASS, or leave both blank for local SMTP testing.');
  const transportOptions = { host: SMTP_HOST, port: Number(SMTP_PORT || 587), secure: SMTP_SECURE === 'true' };
  if (SMTP_USER && SMTP_PASS) transportOptions.auth = { user: SMTP_USER, pass: SMTP_PASS };
  return nodemailer.createTransport(transportOptions);
}

async function sendOtp(email, otp, purpose) {
  const subject = purpose === 'verify' ? 'Verify your AuthShield email' : 'Reset your AuthShield password';
  const action = purpose === 'verify' ? 'verify your email address' : 'reset your password';
  const minutes = Number(process.env.OTP_MINUTES || 10);
  await getTransport().sendMail({
    from: process.env.MAIL_FROM || process.env.SMTP_USER || 'AuthShield <no-reply@localhost>', to: email, subject,
    text: `Your code to ${action} is ${otp}. It expires in ${minutes} minutes. If you did not request this, ignore this email.`,
    html: `<div style="font-family:Arial,sans-serif;max-width:480px;margin:auto"><h2>AuthShield</h2><p>Use this code to ${action}:</p><p style="font-size:28px;font-weight:bold;letter-spacing:6px">${otp}</p><p>This code expires in ${minutes} minutes. If you did not request it, ignore this email.</p></div>`
  });
}

module.exports = { sendOtp };
