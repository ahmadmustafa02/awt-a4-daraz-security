require('dotenv').config();
const { Pool } = require('pg');
const pool = new Pool({ connectionString: process.env.DATABASE_URL_UNPOOLED || process.env.DATABASE_URL }); // Neon direct connection (SET search_path breaks on the pooler)

// Shared (public) schema: tenants + users
async function init() {
  await pool.query(`
    CREATE TABLE IF NOT EXISTS public.tenants (
      id SERIAL PRIMARY KEY,
      slug TEXT UNIQUE NOT NULL,
      name TEXT NOT NULL,
      schema_name TEXT UNIQUE NOT NULL,
      created_at TIMESTAMP DEFAULT NOW()
    );
    CREATE TABLE IF NOT EXISTS public.users (
      id SERIAL PRIMARY KEY,
      email TEXT UNIQUE NOT NULL,
      password_hash TEXT NOT NULL,
      role TEXT NOT NULL CHECK (role IN ('superadmin','seller','customer')),
      tenant_id INT REFERENCES public.tenants(id)
    );`);
}

// Separate schema per tenant
async function createTenantSchema(schema) {
  if (!/^tenant_[a-z0-9_]+$/.test(schema)) throw new Error('Bad schema name');
  await pool.query(`
    CREATE SCHEMA IF NOT EXISTS ${schema};
    CREATE TABLE IF NOT EXISTS ${schema}.products (
      id SERIAL PRIMARY KEY, name TEXT NOT NULL, description TEXT,
      price NUMERIC(10,2) NOT NULL, stock INT NOT NULL DEFAULT 0);
    CREATE TABLE IF NOT EXISTS ${schema}.orders (
      id SERIAL PRIMARY KEY, product_id INT REFERENCES ${schema}.products(id),
      customer_id INT NOT NULL, quantity INT NOT NULL, total NUMERIC(10,2) NOT NULL,
      created_at TIMESTAMP DEFAULT NOW());`);
}

// Run queries inside a tenant's schema only
async function withTenant(schema, fn) {
  if (!/^tenant_[a-z0-9_]+$/.test(schema)) throw new Error('Bad schema name');
  const client = await pool.connect();
  try {
    await client.query(`SET search_path TO ${schema}, public`);
    return await fn(client);
  } finally {
    await client.query('SET search_path TO public').catch(() => {});
    client.release();
  }
}
module.exports = { pool, init, createTenantSchema, withTenant };
