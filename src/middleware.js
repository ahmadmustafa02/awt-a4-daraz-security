const jwt = require('jsonwebtoken');
const { pool } = require('./db');

// JWT authentication (stateless)
function auth(req, res, next) {
  const h = req.headers.authorization || '';
  const token = h.startsWith('Bearer ') ? h.slice(7) : null;
  if (!token) return res.status(401).json({ error: 'Missing token' });
  try { req.user = jwt.verify(token, process.env.JWT_SECRET); next(); }
  catch { res.status(401).json({ error: 'Invalid or expired token' }); }
}

// RBAC
const requireRole = (...roles) => (req, res, next) =>
  roles.includes(req.user.role) ? next() : res.status(403).json({ error: 'Forbidden' });

// Resolve tenant from URL slug (public shop pages)
async function tenantFromSlug(req, res, next) {
  const { rows } = await pool.query('SELECT * FROM tenants WHERE slug=$1', [req.params.slug]);
  if (!rows[0]) return res.status(404).json({ error: 'Tenant not found' });
  req.tenant = rows[0]; next();
}

// Resolve tenant from the seller's JWT (tenant isolation: user can't pick another tenant)
async function tenantFromUser(req, res, next) {
  const { rows } = await pool.query('SELECT * FROM tenants WHERE id=$1', [req.user.tenantId]);
  if (!rows[0]) return res.status(403).json({ error: 'No tenant for user' });
  req.tenant = rows[0]; next();
}
module.exports = { auth, requireRole, tenantFromSlug, tenantFromUser };
