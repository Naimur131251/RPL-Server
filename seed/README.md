# RPL demo seed data

`seed-demo.json` — Atlas/Compass-এ `rpl_db`-তে insert করে app-টা ভরা অবস্থায় দেখার জন্য demo ডেটা। `seed-demo.mongosh.js` — এক কমান্ডে সব collection-এ insert করার স্ক্রিপ্ট।

## কী আছে

| Collection | সংখ্যা | কী দেখাবে |
|---|---|---|
| `user` | 14 | 1 admin, 1 moderator, 4 captain, 8 player |
| `teams` | 4 | Tigers, Lions, Eagles, Falcons (সব approved) |
| `team_memberships` | 12 | প্রতিটি দলের squad history |
| `tournaments` | 2 | Season 9 (`registration_open`), Season 8 (`completed`) |
| `registrations` | 6 | Season 9-এ 3 approved + Falcons `pending` (admin decision queue দেখাবে) |
| `matches` | 6 | 1 completed + verified result, 1 live (Tigers 86/2), 2 scheduled, 1 pending result, Season 8 final |
| `results` | 3 | 2 verified, 1 pending (admin verify queue) |
| `announcements` | 2 | 1 published, 1 draft |

`standings` ইচ্ছে করেই দেওয়া হয়নি — verified result থেকে auto-compute হয় (win = 2 points), তাই Season 9-এ Tigers-এর 2 points দেখাবে।

## Insert করবে কীভাবে

**উপায় ১ — mongosh (সবচেয়ে সহজ):** `server/seed/` ফোল্ডার থেকে

```bash
mongosh "<তোমার Atlas connection string>" seed-demo.mongosh.js
```

**উপায় ২ — Compass:** `rpl_db` খুলে প্রতিটি collection-এ গিয়ে Add Data → Insert Document-এ সেই collection-এর array-এর document-গুলো paste করো। এক collection-এর ডেটা অন্য collection-এ দিও না।

## সতর্কতা — login নিয়ে

Demo user-দের দিয়ে **login হবে না** — তাদের Better Auth-এর `account`/`session` row নেই, শুধু `user` row আছে। ওরা শুধু roster, team page, standings, public page ভরাবে। Login test করতে app-এর `/register` দিয়ে আসল account বানাও, তারপর RUNBOOK অনুযায়ী `db.user.updateOne({ email: "<তোমার gmail>" }, { $set: { roles: ["player", "admin"] } })` দিয়ে admin বানাও, logout করে আবার login করো।

## Insert-এর পর কী দেখবে

- Home / Tournaments: Season 9 `registration_open`, Season 8 completed
- Teams: 4 দল, প্রতিটিতে 3 জন করে squad
- Matches: live ম্যাচে Tigers 86/2 (10.2 ov) স্কোর দেখাবে
- Standings: Tigers 2 points (verified result থেকে)
- Admin → Registrations: Falcons pending; Admin → Results: Eagles-Lions pending result verify করার অপেক্ষায়
- Announcements: published একটা দেখাবে, draft-টা দেখাবে না
