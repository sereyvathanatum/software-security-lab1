// Smoke test: runs each exploit. Used to verify "still vulnerable" before
// patching, and "all fixed" after.
import { spawn } from "node:child_process";

const BASE = process.env.BASE_URL ?? "http://localhost:3000";

function run(cmd: string, args: string[]): Promise<number> {
  return new Promise(resolve => {
    const p = spawn(cmd, args, { stdio: "inherit", env: { ...process.env, BASE_URL: BASE } });
    p.on("exit", c => resolve(c ?? 1));
  });
}

const tests = [
  ["Credential stuffing (alice)", "tsx", ["scripts/credential-stuffing.ts", "alice"]],
  ["Session hijack (userId=2)",   "tsx", ["scripts/session-hijack.ts", "2", "5000"]],
  ["Reset bypass (admin)",        "tsx", ["scripts/reset-bypass.ts", "admin@demo.local", "pwned"]],
] as const;

async function main() {
  for (const [name, cmd, args] of tests) {
    console.log(`\n=== ${name} ===`);
    const code = await run(cmd, [...args]);
    console.log(`exit code: ${code}  (0 = exploit worked, non-zero = patched)`);
  }
}

main();
