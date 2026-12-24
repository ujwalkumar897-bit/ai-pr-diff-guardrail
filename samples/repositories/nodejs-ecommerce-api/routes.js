// Sample Project 3: Node.js E-commerce API (Express router)
const express = require('express');
const router = express.Router();

router.get('/products', async (req, res) => {
  const category = String(req.query.category || '').trim();
  const items = await req.app.locals.db.query(
    'SELECT id, name, price_cents FROM products WHERE category = $1',
    [category]
  );
  res.json({ items });
});

router.post('/cart/items', async (req, res) => {
  const productId = Number(req.body.productId);
  const qty = Math.max(1, Math.min(20, Number(req.body.qty || 1)));
  if (!Number.isInteger(productId) || productId <= 0) {
    return res.status(400).json({ error: 'Invalid productId' });
  }
  return res.status(201).json({ productId, qty });
});

router.post('/orders', async (req, res) => {
  const userId = req.user && req.user.id;
  if (!userId) return res.status(401).json({ error: 'Unauthorized' });
  return res.status(201).json({ status: 'created', userId });
});

module.exports = router;
