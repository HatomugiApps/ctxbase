// Owner pull: download every stored Markdown file (current + archives)
// from GET /export and write them under ./backup/ preserving key paths.
//
//   CTXBASE_URL=https://your-worker.example.workers.dev \
//   CTXBASE_OWNER_TOKEN=... \
//   npm run pull
//
// Also reads ~/.config/ctxbase/owner.env (or ./.env) when env vars are unset.
// `--token` CLI args and non-localhost HTTP URLs are refused (spec §3.G).
import { mkdir, writeFile } from "node:fs/promises";
import { dirname, join } from "node:path";

import { resolveOwnerConfig } from "./lib/owner-client.mjs";

let config;
try {
  config = resolveOwnerConfig(process.argv.slice(2));
} catch (err) {
  console.error(err instanceof Error ? err.message : String(err));
  process.exit(1);
}
const { base, ownerToken } = config;
const authHeaders = { authorization: `Bearer ${ownerToken}` };

const res = await fetch(`${base}/export`, { headers: authHeaders });
if (!res.ok) {
  console.error(`export failed: ${res.status}`);
  process.exit(1);
}
const { exportedAt, files } = await res.json();
const outDir = join(process.cwd(), "backup");
let count = 0;
for (const [key, content] of Object.entries(files)) {
  const path = join(outDir, key);
  await mkdir(dirname(path), { recursive: true });
  await writeFile(path, content, "utf8");
  count++;
}
console.log(`exportedAt=${exportedAt} files=${count} -> ${outDir}`);

// Best-effort passive digest: surface pending consolidation proposals or inbox
// items so the owner notices them without ever opening /setup.
const inboxRaw = files["spaces/inbox.md"] ?? "";
const inboxCount = (inboxRaw.match(/^---\r?\n\[[^\]]+\s\|\svia:\s[^\]]+\]/gm) ?? []).length;
if (inboxCount > 0) {
  console.log(`notice: 一時預かり（inbox）に ${inboxCount} 件のメモがあります（npm run admin -- inbox）`);
}
try {
  const stRes = await fetch(`${base}/setup/status`, { headers: authHeaders });
  if (stRes.ok) {
    const st = await stRes.json();
    const pending = Array.isArray(st?.proposals) ? st.proposals.length : 0;
    if (pending > 0) {
      console.log(`notice: 確認待ちのまとめ案が ${pending} 件あります（npm run admin -- proposal list）`);
    }
  }
} catch {
  // best-effort notice only
}
