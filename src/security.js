const { z } = require('zod');

// ---- Fail fast if the JWT secret is missing, short or the well-known default ----
function checkSecrets() {
  const s = process.env.JWT_SECRET || '';
  if (s.length < 32 || s === 'change_this_secret') {
    console.error('JWT_SECRET must be a random string of at least 32 characters. Generate one with: node -e "console.log(require(\'crypto\').randomBytes(32).toString(\'hex\'))"');
    process.exit(1);
  }
}

// ---- Input validation (zod). Unknown fields are rejected (.strict) to stop mass assignment ----
const email = z.string().trim().toLowerCase().email().max(120);
const schemas = {
  registerTenant: z.object({
    storeName: z.string().trim().min(1).max(60),
    slug: z.string().regex(/^[a-z0-9]{3,30}$/),
    email,
    password: z.string().min(8).max(72),
  }).strict(),
  register: z.object({ email, password: z.string().min(8).max(72) }).strict(),
  login: z.object({ email, password: z.string().min(1).max(72) }).strict(),
  product: z.object({
    name: z.string().trim().min(1).max(100),
    description: z.string().max(500).optional(),
    price: z.number().positive().max(10000000),
    stock: z.number().int().min(0).max(100000).optional(),
  }).strict(),
  order: z.object({
    productId: z.number().int().positive(),
    quantity: z.number().int().min(1).max(100),
  }).strict(),
};

const validate = schema => (req, res, next) => {
  const r = schema.safeParse(req.body);
  if (!r.success)
    return res.status(400).json({ error: 'Invalid input', fields: [...new Set(r.error.issues.map(i => i.path.join('.') || '(body)'))] });
  req.body = r.data; next();
};

// :id must be a positive integer
const validId = (req, res, next) => {
  const id = Number(req.params.id);
  if (!Number.isInteger(id) || id < 1) return res.status(400).json({ error: 'Invalid id' });
  req.params.id = id; next();
};

// ---- Errors: log details on the server, send a generic message to the client ----
function errorResponse(e, res) {
  console.error(e);
  if (e && e.code === '23505') return res.status(409).json({ error: 'Already exists' });
  return res.status(500).json({ error: 'Internal server error' });
}
const finalErrorHandler = (err, req, res, next) => {
  if (err && err.type === 'entity.parse.failed') return res.status(400).json({ error: 'Malformed JSON' });
  if (err && err.type === 'entity.too.large') return res.status(413).json({ error: 'Payload too large' });
  return errorResponse(err, res);
};

module.exports = { checkSecrets, schemas, validate, validId, errorResponse, finalErrorHandler };
