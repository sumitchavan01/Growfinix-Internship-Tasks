require('dotenv').config();
const mongoose = require('mongoose');
const config = require('./config');
const app = require('./app');

async function start() {
  await mongoose.connect(config.mongoUri);
  const server = app.listen(config.port, () => console.log(`AuthShield API listening on port ${config.port}`));
  const shutdown = async () => { server.close(); await mongoose.disconnect(); process.exit(0); };
  process.on('SIGINT', shutdown); process.on('SIGTERM', shutdown);
}
start().catch((error) => { console.error('Startup failed:', error.message); process.exit(1); });
