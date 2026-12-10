// Single-purpose helper: print the SHA-256 hex of a token for manual/CI setup.
// Tokens themselves are never stored by the server.
import { createHash } from "node:crypto";

const HELP = `ctxbase hash-token（トークンの SHA-256 ハッシュ算出ヘルパー）

使い方:
  node scripts/hash-token.mjs <トークン>

補足:
  通常の新規構築では \`npm run bootstrap\`、オーナートークン再発行では
  \`npm run reset-owner-token\` を使用してください。
`;

const arg = process.argv[2];
if (!arg || arg === "--help" || arg === "-h") {
  if (!arg) {
    console.error("usage: node scripts/hash-token.mjs <token>");
    process.exit(1);
  }
  console.log(HELP.trimEnd());
  process.exit(0);
}
console.log(createHash("sha256").update(arg).digest("hex"));
