require('dotenv').config();
const express = require('express');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const { pool, init, createTenantSchema, withTenant } = require('./db');
const { auth, requireRole, tenantFromSlug, tenantFromUser } = require('./middleware');

const app = express();
app.use(express.json());
const wrap = fn => (req, res) => fn(req, res).catch(e => { console.error(e); res.status(500).json({ error: e.message }); });
const sign = u => jwt.sign({ id: u.id, role: u.role, tenantId: u.tenant_id }, process.env.JWT_SECRET, { expiresIn: '2h' });

// ---------- AUTH ----------
// Register a new tenant (seller store) -> creates tenant row + its own schema + seller user
app.post('/auth/register-tenant', wrap(async (req, res) => {
  const { storeName, slug, email, password } = req.body;
  if (!storeName || !/^[a-z0-9]+$/.test(slug || '') || !email || !password)
    return res.status(400).json({ error: 'storeName, slug (a-z0-9), email, password required' });
  const schema = `tenant_${slug}`;
  const t = await pool.query('INSERT INTO tenants(slug,name,schema_name) VALUES($1,$2,$3) RETURNING id', [slug, storeName, schema]);
  await createTenantSchema(schema);
  const hash = await bcrypt.hash(password, 10);
  const u = await pool.query('INSERT INTO users(email,password_hash,role,tenant_id) VALUES($1,$2,$3,$4) RETURNING *', [email, hash, 'seller', t.rows[0].id]);
  res.status(201).json({ token: sign(u.rows[0]), tenant: slug });
}));

// Register customer (global marketplace user)
app.post('/auth/register', wrap(async (req, res) => {
  const { email, password } = req.body;
  const hash = await bcrypt.hash(password, 10);
  const u = await pool.query('INSERT INTO users(email,password_hash,role) VALUES($1,$2,$3) RETURNING *', [email, hash, 'customer']);
  res.status(201).json({ token: sign(u.rows[0]) });
}));

app.post('/auth/login', wrap(async (req, res) => {
  const { email, password } = req.body;
  const { rows } = await pool.query('SELECT * FROM users WHERE email=$1', [email]);
  if (!rows[0] || !(await bcrypt.compare(password, rows[0].password_hash)))
    return res.status(401).json({ error: 'Invalid credentials' });
  res.json({ token: sign(rows[0]) });
}));

// ---------- PUBLIC SHOP (per tenant) ----------
app.get('/shops', wrap(async (req, res) => {
  res.json((await pool.query('SELECT slug,name FROM tenants')).rows);
}));

app.get('/shops/:slug/products', tenantFromSlug, wrap(async (req, res) => {
  const rows = await withTenant(req.tenant.schema_name, c => c.query('SELECT * FROM products ORDER BY id'));
  res.json(rows.rows);
}));

// Marketplace view: aggregate across all tenant schemas (Daraz-style home page)
app.get('/marketplace/products', wrap(async (req, res) => {
  const { rows: tenants } = await pool.query('SELECT slug,name,schema_name FROM tenants');
  const all = [];
  for (const t of tenants) {
    const r = await withTenant(t.schema_name, c => c.query('SELECT * FROM products'));
    r.rows.forEach(p => all.push({ ...p, shop: t.slug }));
  }
  res.json(all);
}));

// ---------- SELLER (RBAC: seller only, scoped to own tenant schema) ----------
const seller = [auth, requireRole('seller'), tenantFromUser];

app.post('/seller/products', seller, wrap(async (req, res) => {
  const { name, description, price, stock } = req.body;
  const r = await withTenant(req.tenant.schema_name, c =>
    c.query('INSERT INTO products(name,description,price,stock) VALUES($1,$2,$3,$4) RETURNING *', [name, description, price, stock || 0]));
  res.status(201).json(r.rows[0]);
}));

app.put('/seller/products/:id', seller, wrap(async (req, res) => {
  const { name, description, price, stock } = req.body;
  const r = await withTenant(req.tenant.schema_name, c =>
    c.query('UPDATE products SET name=$1,description=$2,price=$3,stock=$4 WHERE id=$5 RETURNING *', [name, description, price, stock, req.params.id]));
  r.rows[0] ? res.json(r.rows[0]) : res.status(404).json({ error: 'Not found' });
}));

app.delete('/seller/products/:id', seller, wrap(async (req, res) => {
  await withTenant(req.tenant.schema_name, c => c.query('DELETE FROM products WHERE id=$1', [req.params.id]));
  res.status(204).end();
}));

app.get('/seller/orders', seller, wrap(async (req, res) => {
  const r = await withTenant(req.tenant.schema_name, c => c.query('SELECT * FROM orders ORDER BY id DESC'));
  res.json(r.rows);
}));

// ---------- CUSTOMER ----------
app.post('/shops/:slug/orders', auth, requireRole('customer'), tenantFromSlug, wrap(async (req, res) => {
  const { productId, quantity } = req.body;
  const out = await withTenant(req.tenant.schema_name, async c => {
    const p = (await c.query('UPDATE products SET stock=stock-$1 WHERE id=$2 AND stock>=$1 RETURNING *', [quantity, productId])).rows[0];
    if (!p) return null;
    return (await c.query('INSERT INTO orders(product_id,customer_id,quantity,total) VALUES($1,$2,$3,$4) RETURNING *',
      [productId, req.user.id, quantity, p.price * quantity])).rows[0];
  });
  out ? res.status(201).json(out) : res.status(400).json({ error: 'Product unavailable / insufficient stock' });
}));

init().then(() => app.listen(process.env.PORT || 3000, () => console.log('Running on port', process.env.PORT || 3000)))
  .catch(e => { console.error('DB init failed', e.message); process.exit(1); });
