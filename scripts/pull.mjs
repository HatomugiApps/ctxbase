// Owner pull: download every stored Markdown file (current + archives)
// from GET /export and write them under ./backup/ preserving key paths.
//
//   CTXBASE_URL=https://your-worker.example.workers.dev \
//   CTXBASE_OWNER_TOKEN=... \
//   npm run pull
//
// The owner token is only ever sent to your own deployment.
import { mkdir, writeFile } from "node:fs/promises";
import { dirname, join } from "node:path";

const base = process.env.CTXBASE_URL;
const token = process.env.CTXBASE_OWNER_TOKEN;
if (!base || !token) {
  console.error("CTXBASE_URL and CTXBASE_OWNER_TOKEN are required");
  process.exit(1);
}

const res = await fetch(`${base.replace(/\/$/, "")}/export`, {
  headers: { authorization: `Bearer ${token}` },
});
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
