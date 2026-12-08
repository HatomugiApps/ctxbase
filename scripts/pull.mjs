// Owner pull: download every stored Markdown file (current + archives)
// from GET /export and write them under ./backup/ preserving key paths.
//
//   CTXBASE_URL=https://your-worker.example.workers.dev \
//   CTXBASE_OWNER_TOKEN=... \
//   npm run pull
//
// Also reads ~/.config/ctxbase/owner.env (or ./.env) when env vars are unset.
// The owner token is only ever sent to your own deployment.
import { existsSync, readFileSync } from "node:fs";
import { mkdir, writeFile } from "node:fs/promises";
import { homedir } from "node:os";
import { dirname, join } from "node:path";

function loadDotEnvFiles() {
  const out = {};
  const candidates = [
    join(process.cwd(), ".env"),
    join(homedir(), ".config", "ctxbase", "env"),
    join(homedir(), ".config", "ctxbase", "owner.env"),
  ];
  for (const file of candidates) {
    if (!existsSync(file)) continue;
    try {
      for (const raw of readFileSync(file, "utf8").split(/\r?\n/)) {
        const line = raw.trim();
        if (!line || line.startsWith("#")) continue;
        const eq = line.indexOf("=");
        if (eq <= 0) continue;
        const key = line.slice(0, eq).trim();
        let val = line.slice(eq + 1).trim();
        if ((val.startsWith('"') && val.endsWith('"')) || (val.startsWith("'") && val.endsWith("'"))) {
          val = val.slice(1, -1);
        }
        if (val) out[key] = val;
      }
    } catch {
      // ignore unreadable env file
    }
  }
  return out;
}

const fileEnv = loadDotEnvFiles();
const baseRaw = process.env.CTXBASE_URL ?? fileEnv.CTXBASE_URL ?? "";
const token = process.env.CTXBASE_OWNER_TOKEN ?? fileEnv.CTXBASE_OWNER_TOKEN ?? "";
if (!baseRaw || !token) {
  console.error("CTXBASE_URL and CTXBASE_OWNER_TOKEN are required");
  process.exit(1);
}
const base = baseRaw.replace(/\/$/, "");
const authHeaders = { authorization: `Bearer ${token}` };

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
