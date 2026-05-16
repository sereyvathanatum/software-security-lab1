// Seed weak users. Plaintext passwords on purpose (VULN #1).
import { PrismaClient } from "@prisma/client";
const db = new PrismaClient();

const users = [
  { username: "admin",   email: "admin@demo.local",   password: "admin123",  role: "admin" },
  { username: "alice",   email: "alice@demo.local",   password: "password",  role: "user" },
  { username: "bob",     email: "bob@demo.local",     password: "letmein",   role: "user" },
  { username: "charlie", email: "charlie@demo.local", password: "qwerty",    role: "user" },
  { username: "dave",    email: "dave@demo.local",    password: "123456",    role: "user" },
  { username: "eve",     email: "eve@demo.local",     password: "iloveyou",  role: "user" },
  { username: "frank",   email: "frank@demo.local",   password: "monkey",    role: "user" },
  { username: "grace",   email: "grace@demo.local",   password: "dragon",    role: "user" },
];

const notes: Record<string, string> = {
  admin:   "FLAG{admin_panel_compromised}",
  alice:   "Alice's diary: I trust this app with my secrets.",
  bob:     "Bob's TODO: change weak password (never did).",
  charlie: "Server creds: db_root / hunter2",
  dave:    "Bank PIN reminder: 1234",
  eve:     "API key: sk_live_DO_NOT_LEAK_42",
  frank:   "Crypto seed: monkey banana ape jungle...",
  grace:   "Personal note: I'm the CEO.",
};

async function main() {
  await db.note.deleteMany();
  await db.session.deleteMany();
  await db.user.deleteMany();
  // Reset SQLite autoincrement so user ids are deterministic across re-seeds.
  // Lab 3 docs/scripts reference alice's id = 2.
  await db.$executeRawUnsafe(
    `DELETE FROM sqlite_sequence WHERE name IN ('User','Note','Session');`,
  );
  for (const u of users) {
    const created = await db.user.create({ data: u });
    await db.note.create({ data: { userId: created.id, content: notes[u.username] } });
  }
  console.log(`Seeded ${users.length} users.`);
}

main().finally(() => db.$disconnect());
