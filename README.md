# Multi-Tenant Daraz-style App (Shared DB, Separate Schema)

Stack: Node.js, Express, PostgreSQL, JWT, bcrypt.

## Architecture
- One PostgreSQL database.
- `public` schema (shared): `tenants`, `users`.
- Each seller store (tenant) gets its own schema `tenant_<slug>` with its own `products` and `orders` tables, created at registration.
- Each request sets `search_path` to the tenant's schema, so queries cannot touch another tenant's data.
- Auth: JWT (stateless). Access control: RBAC (`seller`, `customer`); seller's tenant comes from the JWT, never from user input.

## Run
1. Create DB: `createdb daraz_mt`
2. `cp .env.example .env` and edit
3. `npm install && npm start`

## API
| Method | Route | Role |
|---|---|---|
| POST | /auth/register-tenant | public (creates store + schema) |
| POST | /auth/register | public (customer) |
| POST | /auth/login | public |
| GET | /shops, /shops/:slug/products, /marketplace/products | public |
| POST/PUT/DELETE | /seller/products | seller |
| GET | /seller/orders | seller |
| POST | /shops/:slug/orders | customer |

## Demo
```
curl -X POST localhost:3000/auth/register-tenant -H "Content-Type: application/json" -d '{"storeName":"Tech Hub","slug":"techhub","email":"a@a.com","password":"pass123"}'
curl -X POST localhost:3000/seller/products -H "Authorization: Bearer <TOKEN>" -H "Content-Type: application/json" -d '{"name":"Mouse","price":1500,"stock":10}'
curl localhost:3000/shops/techhub/products
```

## Security hardening (Assignment 4)
- `helmet()` adds security headers and removes `X-Powered-By`.
- `zod` schemas validate every body (`src/security.js`); invalid input returns 400, unknown fields are rejected.
- `express-rate-limit`: 5 login attempts per 15 minutes per IP (429 afterwards).
- Server refuses to start unless `JWT_SECRET` is 32+ random characters.
- Errors are logged on the server; clients get a generic message.
- Deploy on Vercel: set `DATABASE_URL` (direct, non-pooled Postgres URL) and `JWT_SECRET` in project settings.
