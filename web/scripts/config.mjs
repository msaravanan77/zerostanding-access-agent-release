// Writes web/.env.local from the deployed stack's local state (~/.zerostanding/<stack>/state.json, written by infra/deploy).
// Only what a browser client needs: the public Cognito user client id and design C's harness ARN. No secrets.
import { readFileSync, writeFileSync } from "node:fs";
import { homedir } from "node:os";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";

const stack = process.env.ZS_STACK || "zs";
const home = process.env.ZS_HOME || join(homedir(), ".zerostanding");
const statePath = join(home, stack, "state.json");
let s;
try {
  s = JSON.parse(readFileSync(statePath, "utf8"));
} catch {
  console.error(`no deployed stack found (${statePath}); run python infra/deploy/deploy.py up first`);
  process.exit(1);
}
const out = join(dirname(fileURLToPath(import.meta.url)), "..", ".env.local");
writeFileSync(out, [
  `VITE_REGION=us-east-1`,
  `VITE_USER_CLIENT_ID=${s.user_client_id}`,
  `VITE_HARNESS_ARN=${s.harnesses.c.arn}`,
  "",
].join("\n"));
console.log(`wrote ${out} (stack ${stack}, design C)`);
