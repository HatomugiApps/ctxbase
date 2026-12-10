// Empty-environment restore CLI (dry-run by default; `--apply` executes) — spec §3.K.
//
//   CTXBASE_URL=https://new-empty-worker.example.workers.dev \
//   CTXBASE_OWNER_TOKEN=ctxo_... \
//   npm run restore -- <バックアップディレクトリ> [--apply]
//
// P0 supports empty-environment restore only (`--replace` is intentionally absent).
import { runRestoreCli } from "./lib/backup-cli.mjs";

try {
  await runRestoreCli(process.argv.slice(2));
} catch (err) {
  console.error(err instanceof Error ? err.message : String(err));
  process.exit(1);
}
