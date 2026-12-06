// Usage: node scripts/hash-token.mjs <token>
// Prints the SHA-256 hex to put into ctxbase configuration (tokenSha256 /
// ownerTokenSha256). Tokens themselves are never stored by the server.
import { createHash } from "node:crypto";

const token = process.argv[2];
if (!token) {
  console.error("usage: node scripts/hash-token.mjs <token>");
  process.exit(1);
}
console.log(createHash("sha256").update(token).digest("hex"));
