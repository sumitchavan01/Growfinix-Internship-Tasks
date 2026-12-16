const express = require('express');
const { z } = require('zod');
const User = require('../models/User');
const { requireAuth, allowRoles } = require('../middleware/auth');
const asyncHandler = require('../middleware/asyncHandler');
const validate = require('../middleware/validate');

const router = express.Router();
router.get('/me', requireAuth, (req, res) => res.json({ user: { id: req.user.id, name: req.user.name, email: req.user.email, role: req.user.role } }));
router.get('/', requireAuth, allowRoles('admin'), asyncHandler(async (_req, res) => {
  const users = await User.find().select('name email role emailVerifiedAt createdAt').sort({ createdAt: -1 }).limit(100);
  res.json({ users });
}));
router.patch('/:id/role', requireAuth, allowRoles('admin'), validate(z.object({ body: z.object({ role: z.enum(['user', 'editor', 'admin']) }), params: z.object({ id: z.string().regex(/^[a-f\d]{24}$/i) }) })), asyncHandler(async (req, res) => {
  const user = await User.findByIdAndUpdate(req.validated.params.id, { role: req.validated.body.role }, { new: true, runValidators: true }).select('name email role');
  if (!user) return res.status(404).json({ error: 'User not found' });
  res.json({ user });
}));
router.get('/editor-content', requireAuth, allowRoles('editor', 'admin'), (_req, res) => res.json({ message: 'Only editors and admins can access this resource.' }));
module.exports = router;
