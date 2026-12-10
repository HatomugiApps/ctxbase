// Config-inclusive owner backup CLI (spec §3.K).
//
//   CTXBASE_URL=https://your-worker.example.workers.dev \
//   CTXBASE_OWNER_TOKEN=ctxo_... \
//   npm run backup -- [<出力先ディレクトリ>]
//
// Also reads ~/.config/ctxbase/owner.env (or ./.env) when env vars are unset.
// `--token` CLI args and non-localhost HTTP URLs are refused.
import { runBackupCli } from "./lib/backup-cli.mjs";

try {
  await runBackupCli(process.argv.slice(2));
} catch (err) {
  console.error(err instanceof Error ? err.message : String(err));
  process.exit(1);
}
