// RPL demo seed — inserts seed-demo.json into rpl_db, one collection per key.
// Run once, from the server/seed folder:
//   mongosh "<your Atlas connection string>" seed-demo.mongosh.js
// If a collection already holds demo docs, that insert is skipped (no duplicates).
// Demo users in this file CANNOT log in (no Better Auth account/session rows).
// To test login, register a real account in the app and promote it to admin:
//   db.user.updateOne({ email: "<your gmail>" }, { $set: { roles: ["player", "admin"] } })

const seed = JSON.parse(fs.readFileSync("seed-demo.json", "utf8"));
const db = db.getSiblingDB("rpl_db");
const collections = ["user", "teams", "team_memberships", "tournaments", "registrations", "matches", "results", "announcements"];

for (const name of collections) {
  const docs = seed[name] || [];
  if (!docs.length) { print(`- ${name}: nothing to insert`); continue; }
  const existing = db.getCollection(name).countDocuments({ _id: { $in: docs.map((d) => d._id) } });
  if (existing > 0) { print(`- ${name}: skipped, ${existing} demo doc(s) already present`); continue; }
  const res = db.getCollection(name).insertMany(docs);
  print(`+ ${name}: inserted ${res.insertedIds.length}`);
}
print("Done. Check the app: home, tournaments, teams, matches, standings, announcements.");
