// RPL Tournament Management System — Express server
// ==================================================
// ALL backend code lives in this single index.js file (JavaScript, ES modules).
// Sections:
//   1. Imports & config
//   2. MongoDB connection (native driver)
//   3. Express app & middleware
//   4. Socket.io
//   5. Health route
//   6. Phase 3 — Better Auth session verification, JWT helpers, verifyJWT
//   7. Phase 3 — Auth routes: exchange, swap-device, refresh, logout,
//      devices, me (device-limit login: 1 windows_web + 1 phone per user)
//   8. Phase 4 — Role middleware: loadFreshUser, requireRole, ownership
//      helpers, last-admin guard; proof ping routes; preferences API
//  8b. Phase 5 — Public read-only API: /public/* (no auth, no private
//      user fields, real DB data only)
//  8c. Phase 6 — Core API: /teams, /players, /tournaments (authenticated;
//      verifyJWT -> requireRole -> ownership; activity log on mutations)
//  8d. Phase 7 — Tournament applications (Round 3 light Apply flow)
//      and the /captain/dashboard + /player/dashboard aggregate reads
//  8e. Phase 9 — Matches, live scoring (single-scorer lock on the
//      match doc, 60s heartbeat staleness), Socket.io live rooms,
//      results (submit -> pending -> verified/rejected) & standings
//   9. Index creation (run manually: npm run create-indexes)
//  10. Server start

import "dotenv/config";
import cors from "cors";
import express from "express";
import { createServer } from "http";
import { createHash, randomUUID } from "crypto";
import jwt from "jsonwebtoken";
import { MongoClient, ObjectId } from "mongodb";
import { Server as SocketIOServer } from "socket.io";
import { z } from "zod";

// ---------------------------------------------------------------------------
// 1. Config
// ---------------------------------------------------------------------------
const PORT = Number(process.env.PORT) || 5000;
// Allowed browser origins for CORS + Socket.io (Phase 12 hardening).
// CLIENT_URL may hold ONE origin or a comma-separated list; it defaults
// to the local dev client. In production set it to the real client
// origin(s) — requests from any other origin are not granted CORS.
const CLIENT_URLS = (process.env.CLIENT_URL || "http://localhost:3000")
  .split(",")
  .map((value) => value.trim())
  .filter(Boolean);
const MONGODB_URI = process.env.MONGODB_URI;
const DB_NAME = process.env.MONGODB_DB || "rpl_db";

// JWT (Phase 3). The secret must come from server/.env in real use; when it
// is missing (or still the .env.example placeholder) a clearly-warned
// dev-only fallback is used so local smoke tests can run. NEVER rely on
// the fallback outside local development.
const JWT_ACCESS_EXPIRES = process.env.JWT_ACCESS_EXPIRES || "15m";
const JWT_REFRESH_EXPIRES = process.env.JWT_REFRESH_EXPIRES || "7d";
const JWT_SECRET_PLACEHOLDER = "replace-with-a-long-random-secret";
let JWT_SECRET = process.env.JWT_SECRET;
if (!JWT_SECRET || JWT_SECRET === JWT_SECRET_PLACEHOLDER) {
  JWT_SECRET = "rpl-dev-only-jwt-secret-DO-NOT-USE-IN-PRODUCTION";
  console.warn(
    "[jwt] JWT_SECRET is not set in server/.env — using a DEV-ONLY fallback " +
      "secret. Set a real JWT_SECRET before any real deployment.",
  );
}

// ---------------------------------------------------------------------------
// 2. MongoDB connection (native driver, shared lazy connection)
// ---------------------------------------------------------------------------
let mongoClient = null;
let mongoClientPromise = null;

function getMongoClient() {
  if (!MONGODB_URI) {
    throw new Error(
      "MONGODB_URI is not set. Copy server/.env.example to server/.env and fill it in.",
    );
  }
  if (!mongoClientPromise) {
    mongoClient = new MongoClient(MONGODB_URI);
    mongoClientPromise = mongoClient.connect();
  }
  return mongoClientPromise;
}

async function getDb() {
  const connected = await getMongoClient();
  return connected.db(DB_NAME);
}

/** Lightweight connectivity check used by GET /health. Never throws. */
async function pingDb() {
  if (!MONGODB_URI) return "not_configured";
  try {
    const connected = await getMongoClient();
    await connected.db(DB_NAME).command({ ping: 1 });
    return "connected";
  } catch {
    return "unreachable";
  }
}

/**
 * Guard for the Phase 3 auth routes: without a configured database none of
 * them can work (sessions, users and device records all live in MongoDB),
 * so they answer 503 { code: "DB_NOT_CONFIGURED" } instead of crashing.
 * Returns true when the request has been answered and the handler must stop.
 */
function dbNotConfigured(res) {
  if (MONGODB_URI) return false;
  res.status(503).json({
    code: "DB_NOT_CONFIGURED",
    message:
      "The API database is not configured yet (MONGODB_URI is not set on the server).",
  });
  return true;
}

// ---------------------------------------------------------------------------
// 3. Express app & middleware
// ---------------------------------------------------------------------------
const app = express();
const httpServer = createServer(app);

// Phase 12 hardening: do not advertise the framework.
app.disable("x-powered-by");

// Phase 12 hardening: conservative security headers on every response
// (set by hand — no extra dependency). This is a JSON API + Socket.io
// server; it never serves HTML pages or frames.
app.use((_req, res, next) => {
  res.setHeader("X-Content-Type-Options", "nosniff");
  res.setHeader("X-Frame-Options", "DENY");
  res.setHeader("Referrer-Policy", "no-referrer");
  res.setHeader("X-DNS-Prefetch-Control", "off");
  next();
});

app.use(cors({ origin: CLIENT_URLS, credentials: true }));
app.use(express.json({ limit: "1mb" }));

// ---------------------------------------------------------------------------
// Phase 12 hardening — in-memory fixed-window rate limiting.
//
// NOTE: the counters live in this process's memory. That is correct for
// the single-instance deployment this project targets; a multi-instance
// deployment would need a shared store (e.g. Redis) instead. Windows are
// fixed (not sliding) and keyed by client IP. Expired windows are swept
// lazily so the map cannot grow without bound.
// ---------------------------------------------------------------------------
function createRateLimiter({ windowMs, max, label }) {
  const hits = new Map(); // ip -> { count, resetAt }
  return function rateLimiter(req, res, next) {
    const now = Date.now();
    const ip = req.ip || req.socket?.remoteAddress || "unknown";
    let entry = hits.get(ip);
    if (!entry || now >= entry.resetAt) {
      entry = { count: 0, resetAt: now + windowMs };
      hits.set(ip, entry);
    }
    entry.count += 1;
    if (entry.count > max) {
      res.setHeader(
        "Retry-After",
        String(Math.max(1, Math.ceil((entry.resetAt - now) / 1000))),
      );
      console.warn(
        `[rate-limit] ${label}: ${ip} exceeded ${max} requests per ${windowMs}ms`,
      );
      return res.status(429).json({
        error: "Too many requests",
        code: "RATE_LIMITED",
      });
    }
    // Lazy sweep: occasionally drop expired entries.
    if (hits.size > 1000) {
      for (const [key, value] of hits) {
        if (now >= value.resetAt) hits.delete(key);
      }
    }
    return next();
  };
}

// General limiter: applied to every route registered AFTER the /health
// route below (see section 5), so /health itself stays unlimited for
// uptime checks.
const generalRateLimiter = createRateLimiter({
  windowMs: 10 * 60 * 1000,
  max: 600,
  label: "general",
});

// Strict limiter for the auth-sensitive token endpoints (applied per
// route in section 7): session exchange, device swap and token refresh
// are the endpoints an attacker would hammer to brute-force sessions.
const authRateLimiter = createRateLimiter({
  windowMs: 10 * 60 * 1000,
  max: 30,
  label: "auth",
});

// ---------------------------------------------------------------------------
// 4. Socket.io
// ---------------------------------------------------------------------------
const io = new SocketIOServer(httpServer, {
  cors: { origin: CLIENT_URLS, credentials: true },
});

io.on("connection", (socket) => {
  console.log(`[socket.io] client connected: ${socket.id}`);
  // Phase 3: a signed-in client joins its personal room `user:<userId>`
  // so the server can target it with a "force-logout" event when its
  // device record is swapped away or deleted from another device.
  socket.on("join", ({ userId } = {}) => {
    if (userId) {
      socket.join(`user:${userId}`);
      console.log(`[socket.io] socket ${socket.id} joined room user:${userId}`);
    }
  });
  // Group chat (Round 4): joining a PRIVATE chat room takes more
  // than claiming an id — the client sends its access token, and the
  // server verifies it plus the derived group membership (see the
  // group-chat section) before joining `chat:<groupKey>`. A rejected
  // join is silent; the client then relies on REST polling.
  socket.on("join-chat", async (payload = {}) => {
    try {
      const { groupKey, token } = payload ?? {};
      if (!groupKey || !token || !MONGODB_URI) return;
      const decoded = jwt.verify(token, JWT_SECRET);
      if (decoded.type !== "access") return;
      const db = await getDb();
      const user = await findUserById(db, decoded.sub);
      if (!user || (user.status ?? "active") !== "active") return;
      const group = await resolveChatGroup(db, parseChatGroupKey(groupKey));
      if (!group) return;
      if (!chatAccessFor(user, group)) return;
      socket.join(`chat:${group.key}`);
    } catch {
      // Bad/expired token or no database — nothing to join.
    }
  });
  socket.on("leave-chat", (payload = {}) => {
    const groupKey = typeof payload === "string" ? payload : payload?.groupKey;
    if (groupKey) socket.leave(`chat:${groupKey}`);
  });
  // Phase 9: public live-match viewing. Anyone (signed in or not) may
  // join `match:<matchId>` to receive "score-updated" / "match-updated"
  // / "standings-updated" events for that match, and
  // `tournament:<tournamentId>` for standings updates. Joining a room
  // grants no write access of any kind — scoring is guarded by the
  // scorer lock on the REST API.
  socket.on("join-match", (payload = {}) => {
    const matchId = typeof payload === "string" ? payload : payload?.matchId;
    if (matchId) socket.join(`match:${matchId}`);
  });
  socket.on("leave-match", (payload = {}) => {
    const matchId = typeof payload === "string" ? payload : payload?.matchId;
    if (matchId) socket.leave(`match:${matchId}`);
  });
  socket.on("join-tournament", (payload = {}) => {
    const tournamentId =
      typeof payload === "string" ? payload : payload?.tournamentId;
    if (tournamentId) socket.join(`tournament:${tournamentId}`);
  });
  socket.on("leave-tournament", (payload = {}) => {
    const tournamentId =
      typeof payload === "string" ? payload : payload?.tournamentId;
    if (tournamentId) socket.leave(`tournament:${tournamentId}`);
  });
  socket.on("disconnect", (reason) => {
    console.log(`[socket.io] client disconnected: ${socket.id} (${reason})`);
  });
});

// ---------------------------------------------------------------------------
// 5. Health route
// ---------------------------------------------------------------------------
app.get("/health", async (_req, res) => {
  const db = await pingDb();
  res.status(200).json({
    status: "ok",
    service: "rpl-server",
    db,
    timestamp: new Date().toISOString(),
  });
});

// Phase 12: the general rate limiter covers every route registered from
// here on. /health (registered above) is intentionally exempt.
app.use(generalRateLimiter);

// ---------------------------------------------------------------------------
// 5b. Google Sheet live sync (backup mirror)
// ---------------------------------------------------------------------------
// Mirrors the important collections into Coder's Google Sheet through an
// Apps Script Web App webhook (see google-sheet-script.gs in the delivery
// pack). Configured purely by env:
//   GOOGLE_SHEET_WEBHOOK_URL — the Apps Script Web App URL
//   GOOGLE_SHEET_SECRET      — shared secret the script checks
// When either is missing every sync is a silent no-op, so the site works
// exactly as before. Syncs are fire-and-forget: they NEVER block or fail
// the user's request; failures are only logged.
//
// Triggers: a small middleware watches successful mutations and re-syncs
// the affected tab row(s) from fresh DB state. Registration happens in
// the Next.js client (Better Auth), so the reliable server-side moment a
// new player exists is the first /auth/exchange (login) right after
// registering — that syncs the Players row. Profile edits made through
// Better Auth are picked up on the next login/exchange, and the admin
// "Sync all" button (POST /admin/sheet-sync-all) backfills everything.
// NO passwords, PIN hashes or tokens are ever sent to the sheet.

const GOOGLE_SHEET_WEBHOOK_URL = process.env.GOOGLE_SHEET_WEBHOOK_URL || "";
const GOOGLE_SHEET_SECRET = process.env.GOOGLE_SHEET_SECRET || "";

const SHEET_TABS = {
  Players: [
    "ID", "Name", "Phone", "Email", "Category", "Position", "Team",
    "Jersey", "Roles", "Status", "Registered", "Image",
  ],
  Teams: ["ID", "Name", "Captain", "Players", "Status", "Created"],
  Tournaments: ["ID", "Name", "Start", "End", "Status", "Champion"],
  Matches: [
    "ID", "Tournament", "Team A", "Team B", "Date", "Venue", "Status",
    "Result",
  ],
  Payments: ["ID", "Team", "Player", "Amount (Tk)", "Updated"],
  Applications: ["ID", "Tournament", "Team", "Status", "Applied"],
  BallByBall: ["ID", "Match", "Tournament", "Date", "Innings", "Over.Ball", "Bowler", "Striker", "Non-Striker", "Bat Runs", "Extra", "Extra Runs", "Ball Total", "Wicket?", "Dismissed", "Dismissal", "Fielder", "Score After", "Scorer (Moderator)", "Details"],
  Batting: ["ID", "Match", "Tournament", "Date", "Innings", "Team", "Player", "Runs", "Balls", "4s", "6s", "Strike Rate", "Out?", "Dismissal", "Bowler", "Fielder", "Scorer (Moderator)"],
  Bowling: ["ID", "Match", "Tournament", "Date", "Innings", "Team", "Bowler", "Overs", "Maidens", "Runs", "Wickets", "Economy", "Scorer (Moderator)"],
  Moderators: ["ID", "Name", "Phone", "Email", "Category", "Position", "Team", "Roles", "Status", "Assigned Matches", "Scored Matches", "Registered", "Image"],
};

function sheetConfigured() {
  return Boolean(GOOGLE_SHEET_WEBHOOK_URL && GOOGLE_SHEET_SECRET);
}

function sheetCell(value) {
  if (value == null) return "";
  if (value instanceof Date) return value.toISOString();
  if (Array.isArray(value)) return value.join(", ");
  return String(value);
}

/** Build every tab's rows (arrays of strings, ID first) from the DB. */
async function buildSheetRows(db) {
  const [users, teams, tournaments, matches, payments, regs, results] =
    await Promise.all([
      db.collection("user").find({}).toArray(),
      db.collection("teams").find({}).toArray(),
      db.collection("tournaments").find({}).toArray(),
      db.collection("matches").find({}).toArray(),
      db.collection("team_payments").find({}).toArray(),
      db.collection("registrations").find({}).toArray(),
      db.collection("results").find({ status: "verified" }).toArray(),
    ]);
  const userById = new Map(users.map((u) => [String(u._id), u]));
  const teamById = new Map(teams.map((t) => [String(t._id), t]));
  const tournamentById = new Map(
    tournaments.map((t) => [String(t._id), t]),
  );
  const resultByMatch = new Map(
    results.map((r) => [String(r.matchId), r]),
  );
  const teamName = (id) =>
    id != null ? (teamById.get(String(id))?.name ?? "") : "";
  const userName = (id) =>
    id != null ? (userById.get(String(id))?.name ?? "") : "";
  const tournamentName = (id) =>
    id != null ? (tournamentById.get(String(id))?.name ?? "") : "";
  const playerCount = (teamId) =>
    users.filter((u) => u.teamId != null && String(u.teamId) === teamId)
      .length;

  const byCreated = (a, b) =>
    String(a.createdAt ?? "").localeCompare(String(b.createdAt ?? ""));

  const detailTabs = buildMatchDetailTabs({
    users, matches, resultByMatch, teamName, userName, tournamentName,
  });

  return {
    Players: [...users].sort(byCreated).map((u) => [
      String(u._id),
      sheetCell(u.name),
      sheetCell(u.phoneNumber),
      sheetCell(u.email),
      sheetCell(u.category),
      sheetCell(u.position),
      teamName(u.teamId),
      sheetCell(u.jerseyNumber),
      sheetCell(u.roles ?? ["player"]),
      sheetCell(u.status ?? "active"),
      sheetCell(u.createdAt),
      sheetCell(u.image),
    ]),
    Teams: [...teams].sort(byCreated).map((t) => [
      String(t._id),
      sheetCell(t.name),
      userName(t.captainId),
      String(playerCount(String(t._id))),
      sheetCell(t.status),
      sheetCell(t.createdAt),
    ]),
    Tournaments: [...tournaments].sort(byCreated).map((t) => [
      String(t._id),
      sheetCell(t.name),
      sheetCell(t.startDate),
      sheetCell(t.endDate),
      sheetCell(t.status),
      sheetCell(
        t.championTeamName ??
          (t.championTeamId != null ? teamName(t.championTeamId) : ""),
      ),
    ]),
    Matches: [...matches]
      .sort((a, b) =>
        String(a.date ?? "").localeCompare(String(b.date ?? "")),
      )
      .map((m) => {
        const result = resultByMatch.get(String(m._id));
        const resultText = result
          ? (result.resultSummary ??
            (result.winnerTeamId != null
              ? `${teamName(result.winnerTeamId)} won`
              : ""))
          : "";
        return [
          String(m._id),
          tournamentName(m.tournamentId),
          teamName(m.teamAId) || sheetCell(m.teamAName),
          teamName(m.teamBId) || sheetCell(m.teamBName),
          sheetCell(m.date),
          sheetCell(m.venue),
          sheetCell(m.status),
          sheetCell(resultText),
        ];
      }),
    Payments: payments.map((p) => [
      String(p._id),
      teamName(p.teamId),
      userName(p.playerId),
      sheetCell(p.amount),
      sheetCell(p.updatedAt),
    ]),
    Applications: [...regs].sort(byCreated).map((r) => [
      String(r._id),
      tournamentName(r.tournamentId),
      teamName(r.teamId),
      sheetCell(r.status),
      sheetCell(r.createdAt),
    ]),
    BallByBall: detailTabs.BallByBall,
    Batting: detailTabs.Batting,
    Bowling: detailTabs.Bowling,
    Moderators: detailTabs.Moderators,
  };
}

/**
 * Build the four match-detail tabs (BallByBall / Batting / Bowling /
 * Moderators). Ball-by-ball rows come from scorecard innings
 * `deliveries` (recorded by the live console; older matches scored
 * before that have batting/bowling summaries only). Scorecard source
 * per match: verified result scorecard, else the live match scorecard.
 */
function buildMatchDetailTabs({
  users, matches, resultByMatch, teamName, userName, tournamentName,
}) {
  const ballRows = [];
  const battingRows = [];
  const bowlingRows = [];
  const sorted = [...matches].sort((a, b) =>
    String(a.date ?? "").localeCompare(String(b.date ?? "")),
  );
  const scorerOf = (m, result) =>
    m.scorerName ||
    userName(m.scorerId) ||
    userName(m.liveScore?.updatedBy) ||
    userName(result?.submittedBy) ||
    userName(m.assignedModeratorId) ||
    "";
  for (const m of sorted) {
    const result = resultByMatch.get(String(m._id));
    const scorecard = result?.scorecard ?? m.scorecard ?? [];
    if (!Array.isArray(scorecard) || scorecard.length === 0) continue;
    const matchLabel = `${teamName(m.teamAId) || m.teamAName || "?"} vs ${teamName(m.teamBId) || m.teamBName || "?"}`;
    const tournament = tournamentName(m.tournamentId);
    const scorer = scorerOf(m, result);
    for (const inn of scorecard) {
      if (!inn) continue;
      const inningsNo = inn.inningsNo ?? "";
      const battingTeam = teamName(inn.battingTeamId);
      const bowlingTeam =
        String(inn.battingTeamId) === String(m.teamAId)
          ? teamName(m.teamBId)
          : teamName(m.teamAId);
      const nameIn = (entry) =>
        entry?.name || userName(entry?.playerId) || "";
      for (const d of inn.deliveries ?? []) {
        const extraLabel =
          d.extra === "wide" ? "Wide" : d.extra === "noBall" ? "No ball" : "";
        const ballTotal = (Number(d.runs) || 0) + (Number(d.extraRuns) || 0);
        const desc = d.wicket
          ? `WICKET! ${d.dismissedName || ""} ${d.dismissalHow || ""}`.trim()
          : d.extra
            ? extraLabel.toLowerCase()
            : d.runs === 0
              ? "dot ball"
              : d.runs === 4
                ? "FOUR"
                : d.runs === 6
                  ? "SIX"
                  : `${d.runs} run${d.runs === 1 ? "" : "s"}`;
        ballRows.push([
          `${m._id}-${inningsNo}-${d.seq ?? ballRows.length + 1}`,
          matchLabel, tournament, sheetCell(m.date), String(inningsNo),
          `${d.over ?? ""}.${d.ball ?? ""}`,
          d.bowlerName || userName(d.bowlerId),
          d.strikerName || userName(d.strikerId),
          d.nonStrikerName || userName(d.nonStrikerId),
          String(Number(d.runs) || 0), extraLabel,
          String(Number(d.extraRuns) || 0), String(ballTotal),
          d.wicket ? "YES" : "No",
          d.dismissedName || userName(d.dismissedId),
          sheetCell(d.dismissalHow),
          d.fielderName || userName(d.fielderId),
          sheetCell(d.scoreAfter), scorer,
          `${d.bowlerName || userName(d.bowlerId)} to ${d.strikerName || userName(d.strikerId)}, ${desc}`,
        ]);
      }
      for (const b of inn.batting ?? []) {
        const balls = Number(b.balls ?? b.ballsFaced) || 0;
        const runs = Number(b.runs) || 0;
        battingRows.push([
          `${m._id}-${inningsNo}-bat-${b.playerId ?? nameIn(b)}`,
          matchLabel, tournament, sheetCell(m.date), String(inningsNo),
          battingTeam, nameIn(b), String(runs), String(balls),
          String(Number(b.fours) || 0), String(Number(b.sixes) || 0),
          balls > 0 ? (Math.round((runs / balls) * 10000) / 100).toFixed(2) : "0.00",
          b.dismissal ? "Out" : "Not out",
          b.dismissal?.text || sheetCell(b.dismissal?.how),
          userName(b.dismissal?.bowlerId),
          userName(b.dismissal?.fielderId),
          scorer,
        ]);
      }
      for (const b of inn.bowling ?? []) {
        const balls = Number(b.balls) || 0;
        const runs = Number(b.runs) || 0;
        bowlingRows.push([
          `${m._id}-${inningsNo}-bowl-${b.playerId ?? nameIn(b)}`,
          matchLabel, tournament, sheetCell(m.date), String(inningsNo),
          bowlingTeam, nameIn(b),
          `${Math.floor(balls / 6)}.${balls % 6}`,
          String(Number(b.maidens) || 0), String(runs),
          String(Number(b.wickets) || 0),
          balls > 0 ? (Math.round((runs / (balls / 6)) * 100) / 100).toFixed(2) : "0.00",
          scorer,
        ]);
      }
    }
  }
  const moderators = users.filter((u) => (u.roles ?? []).includes("moderator"));
  const moderatorRows = moderators.map((u) => {
    const assigned = matches.filter(
      (m) => String(m.assignedModeratorId) === String(u._id),
    ).length;
    const scoredIds = new Set();
    for (const m of matches) {
      const result = resultByMatch.get(String(m._id));
      if (
        String(m.scorerId) === String(u._id) ||
        String(m.liveScore?.updatedBy) === String(u._id) ||
        String(result?.submittedBy) === String(u._id)
      ) {
        scoredIds.add(String(m._id));
      }
    }
    return [
      String(u._id),
      sheetCell(u.name), sheetCell(u.phoneNumber), sheetCell(u.email),
      sheetCell(u.category), sheetCell(u.position), teamName(u.teamId),
      sheetCell(u.roles ?? ["player"]), sheetCell(u.status ?? "active"),
      String(assigned), String(scoredIds.size), sheetCell(u.createdAt),
      sheetCell(u.image),
    ];
  });

  return {
    BallByBall: ballRows,
    Batting: battingRows,
    Bowling: bowlingRows,
    Moderators: moderatorRows,
  };
}

/** POST one payload to the Apps Script webhook. Throws on failure. */
async function postToSheet(payload) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 10000);
  try {
    const response = await fetch(GOOGLE_SHEET_WEBHOOK_URL, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ secret: GOOGLE_SHEET_SECRET, ...payload }),
      signal: controller.signal,
      redirect: "follow",
    });
    const text = await response.text();
    let data = null;
    try {
      data = JSON.parse(text);
    } catch {
      /* Apps Script sometimes answers plain text on error */
    }
    if (!response.ok || data?.ok !== true) {
      throw new Error(
        `sheet webhook failed (${response.status}): ${text.slice(0, 200)}`,
      );
    }
    return data;
  } finally {
    clearTimeout(timer);
  }
}

/** Replace whole tabs in the sheet. Awaited only by the admin endpoint. */
async function syncSheetTabs(tabNames) {
  const db = await getDb();
  const allRows = await buildSheetRows(db);
  const counts = {};
  for (const tab of tabNames) {
    await postToSheet({
      action: "syncAll",
      tab,
      headers: SHEET_TABS[tab],
      rows: allRows[tab],
    });
    counts[tab] = allRows[tab].length;
  }
  return counts;
}

/**
 * Fire-and-forget tab refresh; never throws into a user request.
 * Debounced/coalesced (4s window): during live scoring a ball lands
 * every few seconds, so bursts collapse into one whole-tab refresh
 * instead of hammering the Apps Script webhook per delivery.
 */
const pendingSheetTabs = new Set();
let sheetSyncTimer = null;
function queueSheetSync(tabNames) {
  if (!sheetConfigured() || tabNames.length === 0) return;
  for (const tab of tabNames) pendingSheetTabs.add(tab);
  if (sheetSyncTimer) return;
  sheetSyncTimer = setTimeout(() => {
    sheetSyncTimer = null;
    const tabs = [...pendingSheetTabs];
    pendingSheetTabs.clear();
    syncSheetTabs(tabs).catch((error) => {
      console.error("[google-sheet] sync failed:", error.message);
    });
  }, 4000);
  if (typeof sheetSyncTimer.unref === "function") sheetSyncTimer.unref();
}

/**
 * Which tabs a successful mutation affects, by method + path. Whole-tab
 * refresh keeps the sheet exactly mirroring MongoDB (creates, edits,
 * deletes and membership knock-on effects all land correctly) and the
 * data is small (hundreds of rows), so this stays cheap.
 */
function sheetTabsForRequest(method, path) {
  if (!["POST", "PATCH", "PUT", "DELETE"].includes(method)) return [];
  // Login (incl. first login right after registering) + device swap:
  // the player's row appears / refreshes.
  if (path === "/auth/exchange" || path === "/auth/swap-device") {
    return ["Players"];
  }
  if (path.startsWith("/admin/users/")) return ["Players", "Teams", "Moderators", "BallByBall", "Batting", "Bowling"];
  if (path === "/teams" || path.startsWith("/teams/")) {
    if (path.includes("/payment")) return ["Payments"];
    return ["Teams", "Players", "Moderators", "BallByBall", "Batting", "Bowling"];
  }
  if (path.startsWith("/admin/squad-requests")) return ["Teams", "Players"];
  if (path === "/tournaments" || path.startsWith("/tournaments/")) {
    if (path.endsWith("/apply")) return ["Applications"];
    return ["Tournaments", "Matches", "Applications", "BallByBall", "Batting", "Bowling"];
  }
  if (path.startsWith("/admin/applications/")) return ["Applications"];
  if (path === "/matches" || path.startsWith("/matches/")) {
    if (path.includes("/scorer/") || path.includes("/streams") || path.endsWith("/messages")) return [];
    // Includes PATCH /matches/:id/score (every ball / undo) and
    // fixture create/update/assign-moderator.
    return ["Matches", "BallByBall", "Batting", "Bowling", "Moderators"];
  }
  if (path === "/results" || path.startsWith("/results/")) {
    return ["Matches", "BallByBall", "Batting", "Bowling", "Moderators"];
  }
  if (path.startsWith("/payment-requests/")) return ["Payments"];
  return [];
}

app.use((req, res, next) => {
  if (sheetConfigured()) {
    res.on("finish", () => {
      if (res.statusCode >= 400) return;
      queueSheetSync(sheetTabsForRequest(req.method, req.path));
    });
  }
  next();
});

/**
 * POST /admin/sheet-sync-all — admin only. Pushes the full current data
 * for every tab (backfill + repair). Answers { counts } or
 * 503 { code: "SHEET_NOT_CONFIGURED" } when the env vars are unset.
 */
app.post(
  "/admin/sheet-sync-all",
  verifyJWT,
  requireRole("admin"),
  async (_req, res) => {
    if (!sheetConfigured()) {
      return res.status(503).json({
        code: "SHEET_NOT_CONFIGURED",
        message:
          "Google Sheet sync is not configured (GOOGLE_SHEET_WEBHOOK_URL / GOOGLE_SHEET_SECRET).",
      });
    }
    try {
      const counts = await syncSheetTabs(Object.keys(SHEET_TABS));
      return res.status(200).json({ counts });
    } catch (error) {
      console.error("[google-sheet] sync-all failed:", error);
      return res.status(502).json({
        code: "SHEET_SYNC_FAILED",
        message: "Could not reach the Google Sheet webhook.",
      });
    }
  },
);

/**
 * POST /me/profile-updated — profile edits happen in Better Auth
 * (Next.js), outside this server, so the client pings here after a
 * successful save; the Players/Moderators tabs (incl. the Image
 * column) refresh in the Sheet. Fire-and-forget, always ok.
 */
app.post("/me/profile-updated", verifyJWT, async (_req, res) => {
  queueSheetSync(["Players", "Moderators"]);
  return res.status(200).json({ ok: true });
});

// ---------------------------------------------------------------------------
// 6. Phase 3 — session verification, JWT helpers, verifyJWT middleware
// ---------------------------------------------------------------------------

/** Find a user document by id, tolerating string vs ObjectId storage. */
async function findUserById(db, id) {
  if (!id) return null;
  const idString = String(id);
  let user = await db.collection("user").findOne({ _id: idString });
  if (!user && ObjectId.isValid(idString)) {
    user = await db.collection("user").findOne({ _id: new ObjectId(idString) });
  }
  return user;
}

/**
 * Verify a Better Auth session token against the shared MongoDB database.
 *
 * What Phase 2's Better Auth v1.7 actually stores (checked in the
 * installed package): the `session` collection holds the RAW token in
 * its `token` field — the internal adapter's findSession() looks the
 * session up by exact token match, and no hashing of the stored token
 * happens in this configuration (no secondary storage is configured).
 * The browser cookie, however, carries a SIGNED value
 * ("<token>.<signature>"), so if a signed value is passed in we also
 * try the part before the last "." as a fallback.
 *
 * Returns { session, user } or null when the token is unknown/expired.
 */
async function verifyBetterAuthSession(sessionToken) {
  if (!sessionToken || typeof sessionToken !== "string") return null;
  const db = await getDb();

  const candidates = [sessionToken];
  const lastDot = sessionToken.lastIndexOf(".");
  if (lastDot > 0) candidates.push(sessionToken.slice(0, lastDot));

  let session = null;
  for (const candidate of candidates) {
    session = await db.collection("session").findOne({ token: candidate });
    if (session) break;
  }
  if (!session) return null;
  if (!session.expiresAt || new Date(session.expiresAt) <= new Date()) {
    return null;
  }

  const user = await findUserById(db, session.userId);
  if (!user) return null;
  return { session, user };
}

/** The public user shape returned by the auth endpoints. */
function publicUser(user) {
  return {
    id: String(user._id),
    name: user.name ?? null,
    phoneNumber: user.phoneNumber ?? null,
    roles: user.roles ?? ["player"],
    teamId: user.teamId ?? null,
  };
}

function sha256Hex(value) {
  return createHash("sha256").update(value).digest("hex");
}

/**
 * Issue an access + refresh JWT pair for a user on a device.
 * Only the SHA-256 hash of the refresh token is ever stored (in the
 * user_devices record); the refresh token itself lives only on the client.
 */
function issueTokens(user, deviceId) {
  const base = {
    sub: String(user._id),
    roles: user.roles ?? ["player"],
    teamId: user.teamId ?? null,
    deviceId,
  };
  const accessToken = jwt.sign({ ...base, type: "access" }, JWT_SECRET, {
    expiresIn: JWT_ACCESS_EXPIRES,
  });
  // jti makes every refresh token unique, so rotation always produces a
  // different token even when it happens within the same second.
  const refreshToken = jwt.sign(
    { ...base, type: "refresh", jti: randomUUID() },
    JWT_SECRET,
    { expiresIn: JWT_REFRESH_EXPIRES },
  );
  return { accessToken, refreshToken };
}

/**
 * verifyJWT middleware — reusable by all later phases.
 * Parses `Authorization: Bearer <access token>`, verifies signature,
 * expiry and type === "access", and attaches
 * req.user = { userId, roles, teamId, deviceId }. 401 on any failure.
 * NOTE: this only IDENTIFIES the caller from the token. Permission
 * decisions must re-read the user from the database (see GET /auth/me).
 */
function verifyJWT(req, res, next) {
  const header = req.headers.authorization || "";
  const [scheme, token] = header.split(" ");
  if (scheme !== "Bearer" || !token) {
    return res.status(401).json({
      code: "UNAUTHORIZED",
      message: "Missing or malformed Authorization header.",
    });
  }
  try {
    const decoded = jwt.verify(token, JWT_SECRET);
    if (decoded.type !== "access") throw new Error("not an access token");
    req.user = {
      userId: decoded.sub,
      roles: decoded.roles ?? ["player"],
      teamId: decoded.teamId ?? null,
      deviceId: decoded.deviceId,
    };
    return next();
  } catch {
    return res.status(401).json({
      code: "UNAUTHORIZED",
      message: "Invalid or expired access token.",
    });
  }
}

// ---------------------------------------------------------------------------
// Phase 4 — fresh-user loading, requireRole middleware, ownership helpers,
// last-admin guard
//
// THE RULE (approved plan, sections 8–9): verifyJWT only IDENTIFIES the
// caller from the token. Every permission decision re-reads the user from
// the database, so a role/status change made after the token was issued
// applies on the very next request. Middleware chain order for protected
// routes is therefore: verifyJWT -> requireRole (fresh user -> account
// status -> role) -> ownership check (route-level, later phases).
// ---------------------------------------------------------------------------

/**
 * Load the caller's user document fresh from the database, using the
 * userId that verifyJWT put on req.user. Returns null when the user no
 * longer exists. (Requires the DB; callers guard with dbNotConfigured.)
 */
async function loadFreshUser(req) {
  const userId = req.user?.userId;
  if (!userId) return null;
  const db = await getDb();
  return findUserById(db, userId);
}

/**
 * requireRole(...roles) — middleware factory, used AFTER verifyJWT.
 * Loads the FRESH user from the database:
 *   - user gone                 -> 401 { code: "UNAUTHORIZED" }
 *   - status !== "active"       -> 403 { code: "ACCOUNT_NOT_ACTIVE" }
 *   - fresh roles share nothing
 *     with the required roles   -> 403 { code: "FORBIDDEN" }
 * On success it REPLACES req.user.roles/teamId with the fresh values
 * (and adds req.user.status) so downstream handlers never act on stale
 * JWT claims, then continues.
 */
function requireRole(...requiredRoles) {
  return async function requireRoleMiddleware(req, res, next) {
    if (dbNotConfigured(res)) return;
    try {
      const user = await loadFreshUser(req);
      if (!user) {
        return res.status(401).json({
          code: "UNAUTHORIZED",
          message: "User no longer exists.",
        });
      }
      const status = user.status ?? "active";
      if (status !== "active") {
        return res.status(403).json({
          code: "ACCOUNT_NOT_ACTIVE",
          message: "This account is not active.",
        });
      }
      const freshRoles = user.roles ?? ["player"];
      const allowed = requiredRoles.some((role) => freshRoles.includes(role));
      if (!allowed) {
        return res.status(403).json({
          code: "FORBIDDEN",
          message: "Your role does not allow this action.",
        });
      }
      req.user.roles = freshRoles;
      req.user.teamId = user.teamId ?? null;
      req.user.status = status;
      return next();
    } catch (error) {
      console.error("[requireRole] failed:", error);
      return res
        .status(500)
        .json({ code: "SERVER_ERROR", message: "Role check failed." });
    }
  };
}

/** The id of a user document/object in any shape used in this codebase. */
function userIdOf(user) {
  if (!user) return "";
  return String(user._id ?? user.id ?? user.userId ?? "");
}

/**
 * Ownership helpers — small building blocks for Phase 6+ routes (teams,
 * squad, registrations). They take the FRESH user object (a DB document
 * or the /auth/me shape) so callers never decide from stale JWT claims.
 */

/** True when the user is an admin OR the captain of this team. */
function userOwnsTeam(user, team) {
  if (!user || !team) return false;
  const roles = user.roles ?? ["player"];
  if (roles.includes("admin")) return true;
  const uid = userIdOf(user);
  return uid !== "" && String(team.captainId ?? "") === uid;
}

/** True when the user is an admin OR their assigned team is teamId. */
function userIsTeamMember(user, teamId) {
  if (!user || !teamId) return false;
  const roles = user.roles ?? ["player"];
  if (roles.includes("admin")) return true;
  return user.teamId != null && String(user.teamId) === String(teamId);
}

/**
 * guardLastAdmin(targetUserId, change) — the last-admin guard.
 *
 * change = { removingAdminRole?: boolean, deactivating?: boolean }
 * describes what a caller is ABOUT to do to the target user (Phase 8's
 * role-change / status endpoints will call this before writing).
 *
 * Returns { blocked: true, code: "LAST_ADMIN" } when the target is
 * currently an ACTIVE admin, the change would remove the admin role or
 * deactivate the account, and the number of active admins is <= 1 —
 * i.e. this change would leave the platform with no active admin.
 * Otherwise returns { blocked: false }.
 */
async function guardLastAdmin(targetUserId, change = {}) {
  const removingAdminRole = change?.removingAdminRole === true;
  const deactivating = change?.deactivating === true;
  if (!removingAdminRole && !deactivating) return { blocked: false };

  const db = await getDb();
  const target = await findUserById(db, targetUserId);
  if (!target) return { blocked: false };

  const targetRoles = target.roles ?? ["player"];
  const targetIsActiveAdmin =
    targetRoles.includes("admin") && (target.status ?? "active") === "active";
  if (!targetIsActiveAdmin) return { blocked: false };

  // Active admins: roles contain "admin" and status is "active"
  // (a missing status field means "active" everywhere in this codebase).
  const activeAdminCount = await db.collection("user").countDocuments({
    roles: "admin",
    $or: [{ status: "active" }, { status: { $exists: false } }],
  });
  if (activeAdminCount <= 1) return { blocked: true, code: "LAST_ADMIN" };
  return { blocked: false };
}

/**
 * Fixed-admin protection (Coder's rule): an admin whose user
 * document carries `isFixedAdmin: true` in MongoDB can never lose
 * the admin role or be blocked/suspended by anyone, including
 * themselves. Coder sets/removes the flag directly in MongoDB
 * (Atlas/Compass) on whichever admin account(s) he chooses — there
 * is deliberately no UI for it. Attempts answer
 * 403 FIXED_ADMIN_PROTECTED and the client shows the Developer's
 * funny warning. Admins without the flag stay removable as before;
 * guardLastAdmin above is untouched. Until the flag is set on an
 * account, nobody is protected.
 */
function isFixedAdmin(user) {
  return user?.isFixedAdmin === true;
}

const FIXED_ADMIN_PROTECTED_BODY = {
  code: "FIXED_ADMIN_PROTECTED",
  message:
    "Careful! Try to remove the Developer and you might get removed yourself.",
};

const DEVICE_TYPES = ["windows_web", "phone"];

/** Shared body validation for /auth/exchange and /auth/swap-device. */
function parseDeviceBody(body) {
  const { sessionToken, deviceId, deviceName, deviceType } = body ?? {};
  if (!sessionToken || typeof sessionToken !== "string") return null;
  if (!deviceId || typeof deviceId !== "string") return null;
  if (!DEVICE_TYPES.includes(deviceType)) return null;
  return {
    sessionToken,
    deviceId,
    deviceName:
      typeof deviceName === "string" && deviceName ? deviceName : deviceType,
    deviceType,
  };
}

/**
 * Create (or update) the device record for (userId, deviceId) with a
 * fresh refresh-token hash, and return the token pair to send back.
 */
async function createDeviceAndTokens(db, user, device) {
  const { accessToken, refreshToken } = issueTokens(user, device.deviceId);
  const now = new Date();
  await db.collection("user_devices").updateOne(
    { userId: String(user._id), deviceId: device.deviceId },
    {
      $set: {
        userId: String(user._id),
        deviceType: device.deviceType,
        deviceId: device.deviceId,
        deviceName: device.deviceName,
        refreshTokenHash: sha256Hex(refreshToken),
        // A fresh exchange/swap starts a clean rotation chain — any
        // grace entry from a previous pair is void.
        prevRefreshTokenHash: null,
        prevRefreshExpiresAt: null,
        lastActiveAt: now,
      },
      $setOnInsert: { createdAt: now },
    },
    { upsert: true },
  );
  return { accessToken, refreshToken };
}

// ---------------------------------------------------------------------------
// 7. Phase 3 — Auth routes
// ---------------------------------------------------------------------------

/**
 * POST /auth/exchange — Better Auth session token -> JWT pair, with the
 * device-slot rule enforced:
 *  - same deviceId already registered        -> update it, issue tokens (200)
 *  - the slot for this deviceType is taken
 *    by ANOTHER device                        -> 409 DEVICE_LIMIT, nothing issued
 *  - slot free                                -> create record, issue tokens (200)
 * Bad/expired session -> 401. DB not configured -> 503.
 */
app.post("/auth/exchange", authRateLimiter, async (req, res) => {
  if (dbNotConfigured(res)) return;
  const device = parseDeviceBody(req.body);
  if (!device) {
    return res.status(400).json({
      code: "BAD_REQUEST",
      message: "sessionToken, deviceId and a valid deviceType are required.",
    });
  }
  try {
    const verified = await verifyBetterAuthSession(device.sessionToken);
    if (!verified) {
      return res.status(401).json({
        code: "INVALID_SESSION",
        message: "Better Auth session is missing or expired.",
      });
    }
    const { user } = verified;
    if ((user.status ?? "active") !== "active") {
      return res.status(403).json({
        code: "ACCOUNT_NOT_ACTIVE",
        message: "This account is not active.",
      });
    }

    const db = await getDb();
    const userId = String(user._id);
    const devices = db.collection("user_devices");

    const sameDevice = await devices.findOne({
      userId,
      deviceId: device.deviceId,
    });
    if (!sameDevice) {
      const conflict = await devices.findOne({
        userId,
        deviceType: device.deviceType,
        deviceId: { $ne: device.deviceId },
      });
      if (conflict) {
        return res.status(409).json({
          code: "DEVICE_LIMIT",
          message:
            "This account is already logged in on another device of the same type.",
          existingDevice: {
            deviceName: conflict.deviceName,
            deviceType: conflict.deviceType,
            lastActiveAt: conflict.lastActiveAt,
          },
        });
      }
    }

    const tokens = await createDeviceAndTokens(db, user, device);
    return res.status(200).json({ ...tokens, user: publicUser(user) });
  } catch (error) {
    console.error("[auth/exchange] failed:", error);
    return res
      .status(500)
      .json({ code: "SERVER_ERROR", message: "Exchange failed." });
  }
});

/**
 * POST /auth/swap-device — like exchange, but the conflicting device is
 * forcibly logged out first:
 *  - its user_devices record is deleted (refresh token dies with it),
 *  - its Better Auth sessions are deleted (all of the user's sessions
 *    EXCEPT the one presented with this request, which belongs to the
 *    new device that just signed in),
 *  - a Socket.io "force-logout" event is emitted to room user:<userId>
 *    carrying the OLD deviceId (clients act only if it matches theirs),
 *  - an activity_logs entry is written,
 * then the new device record is created and tokens are issued (200).
 */
app.post("/auth/swap-device", authRateLimiter, async (req, res) => {
  if (dbNotConfigured(res)) return;
  const device = parseDeviceBody(req.body);
  if (!device) {
    return res.status(400).json({
      code: "BAD_REQUEST",
      message: "sessionToken, deviceId and a valid deviceType are required.",
    });
  }
  try {
    const verified = await verifyBetterAuthSession(device.sessionToken);
    if (!verified) {
      return res.status(401).json({
        code: "INVALID_SESSION",
        message: "Better Auth session is missing or expired.",
      });
    }
    const { session, user } = verified;
    if ((user.status ?? "active") !== "active") {
      return res.status(403).json({
        code: "ACCOUNT_NOT_ACTIVE",
        message: "This account is not active.",
      });
    }

    const db = await getDb();
    const userId = String(user._id);
    const devices = db.collection("user_devices");

    const conflict = await devices.findOne({
      userId,
      deviceType: device.deviceType,
      deviceId: { $ne: device.deviceId },
    });

    if (conflict) {
      await devices.deleteOne({ _id: conflict._id });
      // Log the old device out of Better Auth too: delete every session
      // of this user except the current one (the new device's session,
      // which was used to make this very request).
      await db.collection("session").deleteMany({
        userId: session.userId,
        token: { $ne: session.token },
      });
      io.to(`user:${userId}`).emit("force-logout", {
        deviceId: conflict.deviceId,
      });
      await db.collection("activity_logs").insertOne({
        actorId: userId,
        action: "device_swap",
        details: {
          deviceType: device.deviceType,
          swappedOutDeviceName: conflict.deviceName,
          newDeviceName: device.deviceName,
        },
        createdAt: new Date(),
      });
    }

    const tokens = await createDeviceAndTokens(db, user, device);
    return res.status(200).json({ ...tokens, user: publicUser(user) });
  } catch (error) {
    console.error("[auth/swap-device] failed:", error);
    return res
      .status(500)
      .json({ code: "SERVER_ERROR", message: "Device swap failed." });
  }
});

/** Grace window for the just-rotated-out refresh token (see below). */
const REFRESH_GRACE_MS = 30 * 1000;

/**
 * POST /auth/refresh — rotate a refresh token: verify the JWT (type
 * "refresh"), find the device record by deviceId, compare the stored
 * SHA-256 hash, then issue a NEW pair and store the NEW hash.
 *
 * Grace (2026-12-03, the occasional-NO_SESSION fix): tabs share
 * localStorage, so two tabs can present the SAME refresh token at
 * nearly the same moment. The first rotates it; without grace the
 * second would be rejected and its client would wipe the pair —
 * killing the session in every tab. The rotated-out hash therefore
 * stays acceptable for REFRESH_GRACE_MS (as prevRefreshTokenHash):
 * a grace hit rotates again from the current state and returns the
 * fresh pair, so both tabs converge on the newest stored pair. Any
 * other mismatch -> 401.
 */
app.post("/auth/refresh", authRateLimiter, async (req, res) => {
  if (dbNotConfigured(res)) return;
  const { refreshToken, deviceId } = req.body ?? {};
  if (!refreshToken || !deviceId) {
    return res.status(400).json({
      code: "BAD_REQUEST",
      message: "refreshToken and deviceId are required.",
    });
  }
  let decoded;
  try {
    decoded = jwt.verify(refreshToken, JWT_SECRET);
    if (decoded.type !== "refresh") throw new Error("not a refresh token");
    if (decoded.deviceId !== deviceId) throw new Error("device mismatch");
  } catch {
    return res.status(401).json({
      code: "UNAUTHORIZED",
      message: "Invalid or expired refresh token.",
    });
  }
  try {
    const db = await getDb();
    const devices = db.collection("user_devices");
    const record = await devices.findOne({
      userId: decoded.sub,
      deviceId,
    });
    const presentedHash = sha256Hex(refreshToken);
    const matchesCurrent =
      record !== null && record.refreshTokenHash === presentedHash;
    const matchesGrace =
      record !== null &&
      record.prevRefreshTokenHash === presentedHash &&
      record.prevRefreshExpiresAt &&
      new Date(record.prevRefreshExpiresAt) > new Date();
    if (!record || (!matchesCurrent && !matchesGrace)) {
      return res.status(401).json({
        code: "UNAUTHORIZED",
        message: "Refresh token is no longer valid for this device.",
      });
    }
    const user = await findUserById(db, decoded.sub);
    if (!user) {
      return res.status(401).json({
        code: "UNAUTHORIZED",
        message: "User no longer exists.",
      });
    }
    const tokens = issueTokens(user, deviceId);
    await devices.updateOne(
      { _id: record._id },
      {
        $set: {
          // The hash being replaced becomes the grace entry, so a
          // racing tab still holding it succeeds instead of wiping
          // the pair (see the route comment above).
          prevRefreshTokenHash: record.refreshTokenHash,
          prevRefreshExpiresAt: new Date(Date.now() + REFRESH_GRACE_MS),
          refreshTokenHash: sha256Hex(tokens.refreshToken),
          lastActiveAt: new Date(),
        },
      },
    );
    return res.status(200).json({ ...tokens, user: publicUser(user) });
  } catch (error) {
    console.error("[auth/refresh] failed:", error);
    return res
      .status(500)
      .json({ code: "SERVER_ERROR", message: "Refresh failed." });
  }
});

/**
 * POST /auth/logout — delete this device's record (its refresh token
 * dies with it). Accepts { deviceId } in the body and/or an
 * Authorization Bearer access token to identify the device.
 * Always responds success — logging out must never fail the client.
 */
app.post("/auth/logout", async (req, res) => {
  let { deviceId } = req.body ?? {};
  let userId = null;

  const header = req.headers.authorization || "";
  const [scheme, token] = header.split(" ");
  if (scheme === "Bearer" && token) {
    try {
      const decoded = jwt.verify(token, JWT_SECRET);
      userId = decoded.sub ?? null;
      if (!deviceId) deviceId = decoded.deviceId;
    } catch {
      // An expired/invalid token still gets a successful logout response.
    }
  }

  if (MONGODB_URI && deviceId) {
    try {
      const db = await getDb();
      const query = userId ? { userId, deviceId } : { deviceId };
      await db.collection("user_devices").deleteOne(query);
    } catch (error) {
      console.error("[auth/logout] device record delete failed:", error);
    }
  }
  return res.status(200).json({ ok: true });
});

/** GET /auth/devices — the signed-in user's active device records. */
app.get("/auth/devices", verifyJWT, async (req, res) => {
  if (dbNotConfigured(res)) return;
  try {
    const db = await getDb();
    const records = await db
      .collection("user_devices")
      .find({ userId: req.user.userId })
      .sort({ createdAt: 1 })
      .toArray();
    return res.status(200).json({
      devices: records.map((record) => ({
        deviceId: record.deviceId,
        deviceName: record.deviceName,
        deviceType: record.deviceType,
        lastActiveAt: record.lastActiveAt,
        createdAt: record.createdAt,
        isCurrent: record.deviceId === req.user.deviceId,
      })),
    });
  } catch (error) {
    console.error("[auth/devices] failed:", error);
    return res
      .status(500)
      .json({ code: "SERVER_ERROR", message: "Could not list devices." });
  }
});

/**
 * DELETE /auth/devices/:deviceId — remove one of the user's devices
 * (e.g. from a settings page) and force-log it out via Socket.io.
 */
app.delete("/auth/devices/:deviceId", verifyJWT, async (req, res) => {
  if (dbNotConfigured(res)) return;
  try {
    const db = await getDb();
    const result = await db.collection("user_devices").deleteOne({
      userId: req.user.userId,
      deviceId: req.params.deviceId,
    });
    if (result.deletedCount > 0) {
      io.to(`user:${req.user.userId}`).emit("force-logout", {
        deviceId: req.params.deviceId,
      });
    }
    return res.status(200).json({ ok: true, deleted: result.deletedCount > 0 });
  } catch (error) {
    console.error("[auth/devices delete] failed:", error);
    return res
      .status(500)
      .json({ code: "SERVER_ERROR", message: "Could not delete device." });
  }
});

/**
 * GET /auth/me — the Phase 3 rule in action: the JWT only IDENTIFIES
 * the caller; the answer comes from a FRESH database read, so role or
 * status changes made after the token was issued apply immediately.
 * 403 when the account is not active.
 */
app.get("/auth/me", verifyJWT, async (req, res) => {
  if (dbNotConfigured(res)) return;
  try {
    const db = await getDb();
    const user = await findUserById(db, req.user.userId);
    if (!user) {
      return res.status(401).json({
        code: "UNAUTHORIZED",
        message: "User no longer exists.",
      });
    }
    if ((user.status ?? "active") !== "active") {
      return res.status(403).json({
        code: "ACCOUNT_NOT_ACTIVE",
        message: "This account is not active.",
      });
    }
    return res.status(200).json({
      user: {
        id: String(user._id),
        name: user.name ?? null,
        phoneNumber: user.phoneNumber ?? null,
        email: user.email ?? null,
        roles: user.roles ?? ["player"],
        teamId: user.teamId ?? null,
        status: user.status ?? "active",
      },
    });
  } catch (error) {
    console.error("[auth/me] failed:", error);
    return res
      .status(500)
      .json({ code: "SERVER_ERROR", message: "Could not load profile." });
  }
});

// ---------------------------------------------------------------------------
// Phase 4 — proof ping routes (verification endpoints only; the real
// role dashboards/APIs arrive in their own phases). Every user always
// has the "player" role, so /player/ping passes for all active users.
// ---------------------------------------------------------------------------
for (const role of ["admin", "captain", "moderator", "player"]) {
  app.get(`/${role}/ping`, verifyJWT, requireRole(role), (req, res) => {
    return res.status(200).json({ ok: true, role, userId: req.user.userId });
  });
}

// ---------------------------------------------------------------------------
// Phase 4 — user preferences (theme + language)
//
// Defaults per the approved plan: theme "dark", language "bn".
// GET only needs verifyJWT (no specific role); if the fresh user exists
// and is not active it still answers 403, like the rest of the system.
// ---------------------------------------------------------------------------
const DEFAULT_PREFERENCES = { theme: "dark", language: "bn", chatIcon: true };

const preferencesPatchSchema = z
  .object({
    theme: z.enum(["dark", "light"]).optional(),
    language: z.enum(["bn", "en"]).optional(),
    // Round 4 follow-up: the floating chat bubble's show/hide
    // toggle from settings. Default ON (see DEFAULT_PREFERENCES).
    chatIcon: z.boolean().optional(),
  })
  .refine(
    (data) =>
      data.theme !== undefined ||
      data.language !== undefined ||
      data.chatIcon !== undefined,
    {
      message: "At least one of theme, language or chatIcon is required.",
    },
  );

/** Shared fresh-user gate for the preferences routes. Returns the user,
 *  or null after having already answered the request with an error. */
async function loadActiveUserOrRespond(req, res) {
  const user = await loadFreshUser(req);
  if (!user) {
    res.status(401).json({
      code: "UNAUTHORIZED",
      message: "User no longer exists.",
    });
    return null;
  }
  if ((user.status ?? "active") !== "active") {
    res.status(403).json({
      code: "ACCOUNT_NOT_ACTIVE",
      message: "This account is not active.",
    });
    return null;
  }
  return user;
}

/** GET /preferences — the user's saved preferences, or the defaults. */
app.get("/preferences", verifyJWT, async (req, res) => {
  if (dbNotConfigured(res)) return;
  try {
    const user = await loadActiveUserOrRespond(req, res);
    if (!user) return;
    const db = await getDb();
    const doc = await db
      .collection("user_preferences")
      .findOne({ userId: req.user.userId });
    return res.status(200).json({
      preferences: {
        theme: doc?.theme ?? DEFAULT_PREFERENCES.theme,
        language: doc?.language ?? DEFAULT_PREFERENCES.language,
        chatIcon: doc?.chatIcon ?? DEFAULT_PREFERENCES.chatIcon,
      },
    });
  } catch (error) {
    console.error("[preferences get] failed:", error);
    return res
      .status(500)
      .json({ code: "SERVER_ERROR", message: "Could not load preferences." });
  }
});

/** PATCH /preferences — upsert theme and/or language for the user. */
app.patch("/preferences", verifyJWT, async (req, res) => {
  if (dbNotConfigured(res)) return;
  const parsed = preferencesPatchSchema.safeParse(req.body ?? {});
  if (!parsed.success) {
    return res.status(400).json({
      code: "BAD_REQUEST",
      message:
        "theme must be dark/light, language bn/en and chatIcon a boolean; send at least one.",
    });
  }
  try {
    const user = await loadActiveUserOrRespond(req, res);
    if (!user) return;
    const db = await getDb();
    const updates = { ...parsed.data, updatedAt: new Date() };
    await db
      .collection("user_preferences")
      .updateOne(
        { userId: req.user.userId },
        { $set: updates, $setOnInsert: { userId: req.user.userId } },
        { upsert: true },
      );
    const doc = await db
      .collection("user_preferences")
      .findOne({ userId: req.user.userId });
    return res.status(200).json({
      preferences: {
        theme: doc?.theme ?? DEFAULT_PREFERENCES.theme,
        language: doc?.language ?? DEFAULT_PREFERENCES.language,
        chatIcon: doc?.chatIcon ?? DEFAULT_PREFERENCES.chatIcon,
      },
    });
  } catch (error) {
    console.error("[preferences patch] failed:", error);
    return res
      .status(500)
      .json({ code: "SERVER_ERROR", message: "Could not save preferences." });
  }
});

// ---------------------------------------------------------------------------
// 8b. Phase 5 — Public read-only API (no auth).
//
// PRIVACY RULE: these endpoints NEVER expose private user fields. The
// only user data that may leave the server here is a person's public
// display name and (for rosters) position + avatar image. Email and
// phoneNumber are never selected into a public response.
//
// DATA RULE: everything below reads real MongoDB documents only.
// Nothing is seeded or invented; empty collections simply produce
// empty lists, and without MONGODB_URI every endpoint answers
// 503 { code: "DB_NOT_CONFIGURED" } (the DB check runs FIRST, before
// any id validation).
// ---------------------------------------------------------------------------

const VISIBLE_TOURNAMENT_STATUSES = [
  "published",
  "registration_open",
  "registration_closed",
  "completed",
];
const PUBLIC_TEAM_STATUSES = ["approved", "active"];

/** String form of any doc's _id (docs may use string or ObjectId ids). */
function idOf(doc) {
  return doc?._id != null ? String(doc._id) : null;
}

/**
 * Find one document by id, tolerating both string ids and ObjectIds
 * (Better Auth writes string ids; other writers may use ObjectIds).
 */
async function findDocById(collection, id) {
  if (id == null) return null;
  const byString = await collection.findOne({ _id: String(id) });
  if (byString) return byString;
  if (ObjectId.isValid(String(id))) {
    return collection.findOne({ _id: new ObjectId(String(id)) });
  }
  return null;
}

/** Id equality that tolerates string/ObjectId mixing across collections. */
function sameId(a, b) {
  return a != null && b != null && String(a) === String(b);
}

function publicTournament(t) {
  return {
    id: idOf(t),
    name: t.name ?? null,
    bannerUrl: t.bannerUrl ?? null,
    category: t.category ?? null,
    description: t.description ?? null,
    startDate: t.startDate ?? null,
    endDate: t.endDate ?? null,
    registrationStart: t.registrationStart ?? null,
    registrationDeadline: t.registrationDeadline ?? null,
    maxTeams: t.maxTeams ?? null,
    format: t.format ?? null,
    status: t.status ?? null,
    // Modification Round 3: captains APPLY (one click) instead of the
    // old registration flow; an admin opens/closes applications.
    applicationsOpen: t.applicationsOpen === true,
  };
}

function teamBrief(team) {
  if (!team) return null;
  return {
    id: idOf(team),
    name: team.name ?? null,
    logoUrl: team.logoUrl ?? null,
  };
}

/** The score summary of a result doc, whichever field name it carries. */
function resultScore(result) {
  return result.score ?? result.scoreSummary ?? result.summary ?? null;
}

/** "120/5 (18.3 ov)" display line for one team's innings score. */
function formatScoreLine(score) {
  if (!score || typeof score !== "object") return null;
  return `${score.runs ?? 0}/${score.wickets ?? 0} (${score.overs ?? 0} ov)`;
}

/**
 * The public score payload of a result doc. Older docs may carry a
 * free-form `score`/`scoreSummary`/`summary`; Phase 9 docs carry
 * structured teamAScore/teamBScore, which are rendered into the same
 * { teamA, teamB } display object the Phase 5 UI already understands.
 */
function publicResultScore(result) {
  const stored = resultScore(result);
  if (stored != null) return stored;
  if (result?.teamAScore || result?.teamBScore) {
    return {
      teamA: formatScoreLine(result.teamAScore),
      teamB: formatScoreLine(result.teamBScore),
    };
  }
  return null;
}

function publicVerifiedResult(result) {
  if (!result) return null;
  return {
    score: publicResultScore(result),
    teamAScore: result.teamAScore ?? null,
    teamBScore: result.teamBScore ?? null,
    resultSummary: result.resultSummary ?? null,
    manOfTheMatch: result.manOfTheMatch ?? null,
    scorecard: result.scorecard ?? null,
    isTie: result.isTie ?? (result.winnerTeamId == null ? true : false),
    winnerTeamId:
      result.winnerTeamId != null ? String(result.winnerTeamId) : null,
  };
}

async function loadTeamMap(db) {
  const teams = await db.collection("teams").find({}).toArray();
  const map = new Map();
  for (const team of teams) map.set(String(team._id), team);
  return map;
}

/**
 * Team map for DISPLAY joins (matches / leaderboards). Live team docs
 * win; when a referenced team was deleted, fall back to the name/logo
 * snapshot stored on its standings rows so old fixtures and player
 * rows keep a readable team name instead of "—".
 */
async function loadTeamDisplayMap(db) {
  const map = await loadTeamMap(db);
  const standings = await db.collection("standings").find({}).toArray();
  for (const row of standings) {
    if (row.teamId == null) continue;
    const key = String(row.teamId);
    if (!map.has(key) && row.teamName) {
      map.set(key, {
        _id: key,
        name: row.teamName,
        logoUrl: row.teamLogoUrl ?? null,
      });
    }
  }
  return map;
}

async function loadTournamentMap(db) {
  const tournaments = await db.collection("tournaments").find({}).toArray();
  const map = new Map();
  for (const t of tournaments) map.set(String(t._id), t);
  return map;
}

/** Public display name of a user — the ONLY user field public routes expose (plus roster position/image). */
async function publicUserName(db, userId) {
  if (userId == null) return null;
  const user = await findDocById(db.collection("user"), userId);
  return user?.name ?? null;
}

async function getVerifiedResultsByMatch(db, matchIds) {
  if (!matchIds.length) return new Map();
  const results = await db
    .collection("results")
    .find({ status: "verified" })
    .toArray();
  const wanted = new Set(matchIds.map(String));
  const map = new Map();
  for (const r of results) {
    if (r.matchId != null && wanted.has(String(r.matchId))) {
      map.set(String(r.matchId), r);
    }
  }
  return map;
}

/**
 * Modification Round 3: a match is either a TOURNAMENT match (it
 * belongs to a tournament) or a standalone NORMAL match. New matches
 * store `kind` explicitly; for older documents the kind is derived
 * from the presence of tournamentId.
 */
function matchKindOf(m) {
  if (m.kind === "tournament" || m.kind === "normal") return m.kind;
  return m.tournamentId != null ? "tournament" : "normal";
}

/** True when a match document is an official (tournament) match. */
function isTournamentMatchDoc(m) {
  return m != null && matchKindOf(m) === "tournament";
}

function publicMatch(m, { teamMap, tournamentMap, verifiedResult }) {
  return {
    id: idOf(m),
    kind: matchKindOf(m),
    tournamentId: m.tournamentId != null ? String(m.tournamentId) : null,
    tournamentName:
      (m.tournamentId != null &&
        tournamentMap.get(String(m.tournamentId))?.name) ??
      null,
    teamA:
      teamBrief(m.teamAId != null ? teamMap.get(String(m.teamAId)) : null) ??
      (m.teamAId != null
        ? {
            id: String(m.teamAId),
            name: m.teamAName ?? null,
            logoUrl: m.teamALogoUrl ?? null,
          }
        : null),
    teamB:
      teamBrief(m.teamBId != null ? teamMap.get(String(m.teamBId)) : null) ??
      (m.teamBId != null
        ? {
            id: String(m.teamBId),
            name: m.teamBName ?? null,
            logoUrl: m.teamBLogoUrl ?? null,
          }
        : null),
    date: m.date ?? null,
    time: m.time ?? null,
    venue: m.venue ?? null,
    format: m.format ?? null,
    round: m.round ?? null,
    status: m.status ?? null,
    // Phase 9: the in-progress score is public while the match is
    // live. Scorer internals (scorerId, lock timestamps) are NEVER
    // part of the public shape.
    liveScore: m.status === "live" ? (m.liveScore ?? null) : null,
    // Phase 9 scorecard: full innings detail (names + numbers only,
    // as sent by the scorer client) plus who is batting / bowling now.
    scorecard: m.scorecard ?? null,
    currentBatters: m.currentBatters ?? null,
    verifiedResult: publicVerifiedResult(verifiedResult ?? null),
  };
}

async function shapeMatches(db, matches) {
  const teamMap = await loadTeamDisplayMap(db);
  const tournamentMap = await loadTournamentMap(db);
  const resultsByMatch = await getVerifiedResultsByMatch(
    db,
    matches.map((m) => m._id),
  );
  return matches.map((m) =>
    publicMatch(m, {
      teamMap,
      tournamentMap,
      verifiedResult: resultsByMatch.get(String(m._id)) ?? null,
    }),
  );
}

/**
 * Standings for one tournament. If the `standings` collection already
 * holds rows for the tournament they are returned as stored (shaped
 * with team names/logos). Otherwise the table is computed from
 * VERIFIED results only: a win is worth 2 points and a loss 0, unless
 * a result doc carries an explicit `pointsWinner` number, which wins.
 * Rows start from the tournament's approved registered teams plus any
 * team appearing in its matches, so teams with no verified result yet
 * show played 0. Sorted by points desc, then wins desc, then name.
 */
function round2(value) {
  return Math.round(value * 100) / 100;
}

function round3(value) {
  return Math.round(value * 1000) / 1000;
}

/**
 * One innings' contribution to Net Run Rate, from a stored scorecard.
 * Runs = batting runs + all extras. Legal balls come from the bowling
 * figures. ALL-OUT RULE: a side that loses 10 wickets is deemed to
 * have faced its full allocation (maxOvers), for BOTH teams' rates.
 */
function inningsNrrFigures(innings) {
  const batting = Array.isArray(innings?.batting) ? innings.batting : [];
  const bowling = Array.isArray(innings?.bowling) ? innings.bowling : [];
  const extras = innings?.extras ?? {};
  const battingRuns = batting.reduce(
    (sum, entry) => sum + (Number(entry?.runs) || 0),
    0,
  );
  const extrasRuns =
    (Number(extras.wides) || 0) +
    (Number(extras.noBalls) || 0) +
    (Number(extras.byes) || 0) +
    (Number(extras.legByes) || 0);
  const legalBalls = bowling.reduce(
    (sum, entry) => sum + (Number(entry?.balls) || 0),
    0,
  );
  const wicketsLost = batting.filter(
    (entry) => entry?.dismissal != null && entry.dismissal.how !== "retired",
  ).length;
  const maxOvers = Number(innings?.maxOvers) || 0;
  const effectiveBalls =
    wicketsLost >= 10 && maxOvers > 0 ? maxOvers * 6 : legalBalls;
  return { runs: battingRuns + extrasRuns, effectiveBalls };
}

async function computeStandings(db, tournamentId) {
  const teamMap = await loadTeamMap(db);
  const stored = await db
    .collection("standings")
    .find({ tournamentId: String(tournamentId) })
    .toArray();
  // Stored rows may key the tournament by ObjectId instead of string.
  const storedRows = stored.length
    ? stored
    : (await db.collection("standings").find({}).toArray()).filter((row) =>
        sameId(row.tournamentId, tournamentId),
      );

  if (storedRows.length) {
    return storedRows
      .map((row) => {
        const team =
          row.teamId != null ? teamMap.get(String(row.teamId)) : null;
        return {
          team: teamBrief(team) ?? {
            id: row.teamId != null ? String(row.teamId) : null,
            name: row.teamName ?? null,
            logoUrl: row.teamLogoUrl ?? null,
          },
          played: row.played ?? 0,
          wins: row.wins ?? 0,
          losses: row.losses ?? 0,
          tied: row.tied ?? 0,
          noResult: row.noResult ?? 0,
          nrr: row.nrr ?? null,
          points: row.points ?? 0,
        };
      })
      .sort(
        (a, b) =>
          b.points - a.points ||
          (b.nrr ?? -Infinity) - (a.nrr ?? -Infinity) ||
          b.wins - a.wins ||
          String(a.team?.name ?? "").localeCompare(String(b.team?.name ?? "")),
      );
  }

  const matches = await db
    .collection("matches")
    .find({ tournamentId: String(tournamentId) })
    .toArray();
  const matchDocs = matches.length
    ? matches
    : (await db.collection("matches").find({}).toArray()).filter((m) =>
        sameId(m.tournamentId, tournamentId),
      );

  const rows = new Map();
  const ensureRow = (teamId) => {
    if (teamId == null) return null;
    const key = String(teamId);
    if (!rows.has(key)) {
      rows.set(key, {
        team: teamBrief(teamMap.get(key)) ?? {
          id: key,
          name: null,
          logoUrl: null,
        },
        played: 0,
        wins: 0,
        losses: 0,
        tied: 0,
        noResult: 0,
        nrr: null,
        points: 0,
      });
    }
    return rows.get(key);
  };

  const registrations = await db
    .collection("registrations")
    .find({ tournamentId: String(tournamentId), status: "approved" })
    .toArray();
  for (const reg of registrations) ensureRow(reg.teamId);
  for (const m of matchDocs) {
    ensureRow(m.teamAId);
    ensureRow(m.teamBId);
  }

  const resultsByMatch = await getVerifiedResultsByMatch(
    db,
    matchDocs.map((m) => m._id),
  );
  // NRR aggregates per team, fed ONLY by verified results that carry
  // a scorecard; results without one still count for points/wins/
  // losses exactly as before but contribute nothing here.
  const nrrAgg = new Map();
  const ensureNrr = (teamId) => {
    const key = String(teamId);
    if (!nrrAgg.has(key)) {
      nrrAgg.set(key, {
        runsFor: 0,
        ballsFaced: 0,
        runsAgainst: 0,
        ballsBowled: 0,
      });
    }
    return nrrAgg.get(key);
  };
  for (const m of matchDocs) {
    const result = resultsByMatch.get(String(m._id));
    if (!result) continue;
    if (Array.isArray(result.scorecard)) {
      for (const innings of result.scorecard) {
        if (!innings || innings.battingTeamId == null) continue;
        const battingId = String(innings.battingTeamId);
        const fieldingId = sameId(innings.battingTeamId, m.teamAId)
          ? m.teamBId
          : sameId(innings.battingTeamId, m.teamBId)
            ? m.teamAId
            : null;
        if (fieldingId == null) continue;
        const { runs, effectiveBalls } = inningsNrrFigures(innings);
        const battingAgg = ensureNrr(battingId);
        battingAgg.runsFor += runs;
        battingAgg.ballsFaced += effectiveBalls;
        const fieldingAgg = ensureNrr(fieldingId);
        fieldingAgg.runsAgainst += runs;
        fieldingAgg.ballsBowled += effectiveBalls;
      }
    }
    if (result.winnerTeamId == null) {
      // A verified result with no winner is a tie / no-result: both
      // teams are credited with a played match and a noResult (and a
      // tie, since result docs mark winner-less results isTie).
      // Points behavior is unchanged — no points are awarded here.
      for (const teamId of [m.teamAId, m.teamBId]) {
        const row = ensureRow(teamId);
        if (row) {
          row.played += 1;
          row.noResult += 1;
          row.tied += 1;
        }
      }
      continue;
    }
    const winnerId = String(result.winnerTeamId);
    const loserId = sameId(result.winnerTeamId, m.teamAId)
      ? m.teamBId
      : sameId(result.winnerTeamId, m.teamBId)
        ? m.teamAId
        : null;
    const winnerRow = ensureRow(winnerId);
    if (winnerRow) {
      winnerRow.played += 1;
      winnerRow.wins += 1;
      winnerRow.points +=
        typeof result.pointsWinner === "number" ? result.pointsWinner : 2;
    }
    if (loserId != null) {
      const loserRow = ensureRow(loserId);
      if (loserRow) {
        loserRow.played += 1;
        loserRow.losses += 1;
      }
    }
  }

  for (const row of rows.values()) {
    const agg = nrrAgg.get(String(row.team?.id ?? ""));
    row.nrr =
      agg && agg.ballsFaced > 0 && agg.ballsBowled > 0
        ? round3(
            agg.runsFor / (agg.ballsFaced / 6) -
              agg.runsAgainst / (agg.ballsBowled / 6),
          )
        : null;
  }

  return [...rows.values()].sort(
    (a, b) =>
      b.points - a.points ||
      (b.nrr ?? -Infinity) - (a.nrr ?? -Infinity) ||
      b.wins - a.wins ||
      String(a.team?.name ?? "").localeCompare(String(b.team?.name ?? "")),
  );
}

async function getVisibleTournaments(db) {
  return db
    .collection("tournaments")
    .find({ status: { $in: VISIBLE_TOURNAMENT_STATUSES } })
    .toArray();
}

function isPublishedAnnouncement(a) {
  return a.status === "published" || a.published === true;
}

async function getPublishedAnnouncements(db, limit) {
  const all = await db.collection("announcements").find({}).toArray();
  return all
    .filter(isPublishedAnnouncement)
    .sort((a, b) =>
      String(b.publishDate ?? b.createdAt ?? "").localeCompare(
        String(a.publishDate ?? a.createdAt ?? ""),
      ),
    )
    .slice(0, limit ?? all.length)
    .map((a) => ({
      id: idOf(a),
      title: a.title ?? null,
      content: a.content ?? null,
      category: a.category ?? null,
      tournamentId: a.tournamentId != null ? String(a.tournamentId) : null,
      publishDate: a.publishDate ?? a.createdAt ?? null,
      createdAt: a.createdAt ?? null,
    }));
}

/** GET /public/tournaments — visible tournaments, ?status= ?category= ?q= */
app.get("/public/tournaments", async (req, res) => {
  if (dbNotConfigured(res)) return;
  try {
    const db = await getDb();
    let tournaments = await getVisibleTournaments(db);
    const { status, category, q } = req.query;
    if (status) tournaments = tournaments.filter((t) => t.status === status);
    if (category)
      tournaments = tournaments.filter((t) => t.category === category);
    if (q) {
      const needle = String(q).toLowerCase();
      tournaments = tournaments.filter((t) =>
        String(t.name ?? "")
          .toLowerCase()
          .includes(needle),
      );
    }
    tournaments.sort((a, b) =>
      String(a.startDate ?? "").localeCompare(String(b.startDate ?? "")),
    );
    return res
      .status(200)
      .json({ tournaments: tournaments.map(publicTournament) });
  } catch (error) {
    console.error("[public tournaments] failed:", error);
    return res.status(500).json({ code: "SERVER_ERROR" });
  }
});

/** GET /public/tournaments/:id — tournament + teams + matches + results + standings */
app.get("/public/tournaments/:id", async (req, res) => {
  if (dbNotConfigured(res)) return;
  try {
    const db = await getDb();
    const tournament = await findDocById(
      db.collection("tournaments"),
      req.params.id,
    );
    if (
      !tournament ||
      !VISIBLE_TOURNAMENT_STATUSES.includes(tournament.status)
    ) {
      return res.status(404).json({ code: "NOT_FOUND" });
    }
    const tournamentId = idOf(tournament);

    // Modification Round 3: the participating teams are the teams
    // whose tournament APPLICATION was approved (public shape: team
    // brief only — name + logo; no captain identity).
    const registrations = await db
      .collection("registrations")
      .find({ tournamentId, status: "approved" })
      .toArray();
    const teamMap = await loadTeamMap(db);
    const participatingTeams = [];
    for (const reg of registrations) {
      const team = reg.teamId != null ? teamMap.get(String(reg.teamId)) : null;
      if (!team) continue;
      // Trading cards: public-safe roster (name/image/category/
      // position only — never phone/email/amounts) + captainId so
      // the client can pin/badge the captain card.
      const rosterDocs = await db
        .collection("user")
        .find({ teamId: { $in: idCandidates(idOf(team)) } })
        .project({ name: 1, image: 1, category: 1, position: 1 })
        .toArray();
      participatingTeams.push({
        ...teamBrief(team),
        captainId: team.captainId != null ? String(team.captainId) : null,
        roster: rosterDocs.map((u) => ({
          id: String(u._id),
          name: u.name ?? null,
          image: u.image ?? null,
          category: u.category ?? null,
          position: u.position ?? null,
        })),
      });
    }

    const matchDocs = (
      await db.collection("matches").find({}).toArray()
    ).filter((m) => sameId(m.tournamentId, tournamentId));
    const matches = await shapeMatches(db, matchDocs);
    const resultsByMatch = await getVerifiedResultsByMatch(
      db,
      matchDocs.map((m) => m._id),
    );
    const results = matchDocs
      .filter((m) => resultsByMatch.has(String(m._id)))
      .map((m) => {
        const shaped = matches.find((x) => x.id === String(m._id));
        const result = resultsByMatch.get(String(m._id));
        return {
          matchId: String(m._id),
          teamA: shaped?.teamA ?? null,
          teamB: shaped?.teamB ?? null,
          date: m.date ?? null,
          score: publicResultScore(result),
          winnerTeamId:
            result.winnerTeamId != null ? String(result.winnerTeamId) : null,
        };
      });

    const standings = await computeStandings(db, tournamentId);
    return res.status(200).json({
      tournament: {
        ...publicTournament(tournament),
        rules: tournament.rules ?? null,
        entryRequirements: tournament.entryRequirements ?? null,
        registrationStatus: tournament.status ?? null,
      },
      participatingTeams,
      matches,
      results,
      standings,
    });
  } catch (error) {
    console.error("[public tournament] failed:", error);
    return res.status(500).json({ code: "SERVER_ERROR" });
  }
});

/** GET /public/teams — approved/active teams, ?q= search */
app.get("/public/teams", async (req, res) => {
  if (dbNotConfigured(res)) return;
  try {
    const db = await getDb();
    let teams = await db
      .collection("teams")
      .find({ status: { $in: PUBLIC_TEAM_STATUSES } })
      .toArray();
    if (req.query.q) {
      const needle = String(req.query.q).toLowerCase();
      teams = teams.filter((t) =>
        String(t.name ?? "")
          .toLowerCase()
          .includes(needle),
      );
    }
    const shaped = [];
    for (const team of teams) {
      const playerCount = await db
        .collection("user")
        .countDocuments({ teamId: { $in: idCandidates(idOf(team)) } });
      shaped.push({
        id: idOf(team),
        name: team.name ?? null,
        logoUrl: team.logoUrl ?? null,
        description: team.description ?? null,
        captainName: await publicUserName(db, team.captainId),
        playerCount,
      });
    }
    return res.status(200).json({ teams: shaped });
  } catch (error) {
    console.error("[public teams] failed:", error);
    return res.status(500).json({ code: "SERVER_ERROR" });
  }
});

/** GET /public/teams/:id — team + roster + participation + history + stats */
app.get("/public/teams/:id", async (req, res) => {
  if (dbNotConfigured(res)) return;
  try {
    const db = await getDb();
    const team = await findDocById(db.collection("teams"), req.params.id);
    if (!team || !PUBLIC_TEAM_STATUSES.includes(team.status)) {
      return res.status(404).json({ code: "NOT_FOUND" });
    }
    const teamId = idOf(team);

    const rosterDocs = await db
      .collection("user")
      .find({ teamId: { $in: idCandidates(teamId) } })
      .project({
        name: 1,
        position: 1,
        image: 1,
        nickname: 1,
        battingStyle: 1,
        bowlingStyle: 1,
        jerseyNumber: 1,
        category: 1,
      })
      .toArray();
    const roster = rosterDocs.map((u) => ({
      id: String(u._id),
      name: u.name ?? null,
      position: u.position ?? null,
      image: u.image ?? null,
      nickname: u.nickname ?? null,
      battingStyle: u.battingStyle ?? null,
      bowlingStyle: u.bowlingStyle ?? null,
      jerseyNumber: u.jerseyNumber ?? null,
      category: u.category ?? null,
    }));

    const tournamentMap = await loadTournamentMap(db);
    const registrations = await db
      .collection("registrations")
      .find({ teamId: { $in: idCandidates(teamId) }, status: "approved" })
      .toArray();
    const participation = registrations.map((reg) => {
      const t =
        reg.tournamentId != null
          ? tournamentMap.get(String(reg.tournamentId))
          : null;
      return {
        tournamentId:
          reg.tournamentId != null ? String(reg.tournamentId) : null,
        tournamentName: t?.name ?? null,
        tournamentStatus: t?.status ?? null,
        applicationStatus: normalizeApplicationStatus(reg.status),
      };
    });

    const matchDocs = (
      await db.collection("matches").find({}).toArray()
    ).filter((m) => sameId(m.teamAId, teamId) || sameId(m.teamBId, teamId));
    const matchHistory = await shapeMatches(db, matchDocs);

    let played = 0;
    let wins = 0;
    let losses = 0;
    const resultsByMatch = await getVerifiedResultsByMatch(
      db,
      matchDocs.map((m) => m._id),
    );
    for (const m of matchDocs) {
      const result = resultsByMatch.get(String(m._id));
      if (!result || result.winnerTeamId == null) continue;
      played += 1;
      if (sameId(result.winnerTeamId, teamId)) wins += 1;
      else losses += 1;
    }

    return res.status(200).json({
      team: {
        id: teamId,
        name: team.name ?? null,
        logoUrl: team.logoUrl ?? null,
        description: team.description ?? null,
        status: team.status ?? null,
        // captainId lets the public team page pin the captain first
        // and badge the captain card (id only — no contact details).
        captainId: team.captainId != null ? String(team.captainId) : null,
        captainName: await publicUserName(db, team.captainId),
      },
      roster,
      participation,
      matchHistory,
      stats: { played, wins, losses },
    });
  } catch (error) {
    console.error("[public team] failed:", error);
    return res.status(500).json({ code: "SERVER_ERROR" });
  }
});

/** GET /public/matches — ?tournamentId= ?teamId= ?status= ?kind= (Round 3) */
app.get("/public/matches", async (req, res) => {
  if (dbNotConfigured(res)) return;
  try {
    const db = await getDb();
    let matchDocs = await db.collection("matches").find({}).toArray();
    const { tournamentId, teamId, status, kind } = req.query;
    if (kind === "tournament" || kind === "normal")
      matchDocs = matchDocs.filter((m) => matchKindOf(m) === kind);
    if (tournamentId)
      matchDocs = matchDocs.filter((m) => sameId(m.tournamentId, tournamentId));
    if (teamId)
      matchDocs = matchDocs.filter(
        (m) => sameId(m.teamAId, teamId) || sameId(m.teamBId, teamId),
      );
    if (status) matchDocs = matchDocs.filter((m) => m.status === status);
    matchDocs.sort((a, b) =>
      String(a.date ?? "").localeCompare(String(b.date ?? "")),
    );
    const matches = await shapeMatches(db, matchDocs);
    return res.status(200).json({ matches });
  } catch (error) {
    console.error("[public matches] failed:", error);
    return res.status(500).json({ code: "SERVER_ERROR" });
  }
});

/** GET /public/matches/:id */
app.get("/public/matches/:id", async (req, res) => {
  if (dbNotConfigured(res)) return;
  try {
    const db = await getDb();
    const match = await findDocById(db.collection("matches"), req.params.id);
    if (!match) return res.status(404).json({ code: "NOT_FOUND" });
    const [shaped] = await shapeMatches(db, [match]);
    return res.status(200).json({ match: shaped });
  } catch (error) {
    console.error("[public match] failed:", error);
    return res.status(500).json({ code: "SERVER_ERROR" });
  }
});

// --- Match chat (match_messages) ----------------------------------------------
//
// Public read, signed-in write. Messages live in their own collection
// keyed by the match's string id; the write path mirrors POST /reports
// (any active role, fresh user loaded for the display name).

function shapeMatchMessage(message) {
  return {
    id: idOf(message),
    matchId: message.matchId != null ? String(message.matchId) : null,
    userId: message.userId != null ? String(message.userId) : null,
    userName: message.userName ?? null,
    text: message.text ?? null,
    createdAt: message.createdAt ?? null,
  };
}

/** GET /public/matches/:id/messages — latest 100, oldest first. */
app.get("/public/matches/:id/messages", async (req, res) => {
  if (dbNotConfigured(res)) return;
  try {
    const db = await getDb();
    const match = await findDocById(db.collection("matches"), req.params.id);
    if (!match) return res.status(404).json({ code: "MATCH_NOT_FOUND" });
    const docs = await db
      .collection("match_messages")
      .find({ matchId: idOf(match) })
      .sort({ createdAt: -1 })
      .limit(100)
      .toArray();
    docs.reverse();
    return res.status(200).json({ messages: docs.map(shapeMatchMessage) });
  } catch (error) {
    console.error("[public match messages] failed:", error);
    return res.status(500).json({ code: "SERVER_ERROR" });
  }
});

const createMatchMessageSchema = z.object({
  text: z.string().trim().min(1).max(300),
});

/** POST /matches/:id/messages — any authenticated active role. */
app.post(
  "/matches/:id/messages",
  verifyJWT,
  requireRole("admin", "captain", "moderator", "player"),
  async (req, res) => {
    const data = validateBody(createMatchMessageSchema, req, res);
    if (!data) return;
    try {
      const db = await getDb();
      const match = await findDocById(db.collection("matches"), req.params.id);
      if (!match) return res.status(404).json({ code: "MATCH_NOT_FOUND" });
      const me = await findUserById(db, req.user.userId);
      const doc = {
        matchId: idOf(match),
        userId: String(req.user.userId),
        userName: me?.name ?? null,
        text: data.text,
        createdAt: new Date(),
      };
      const inserted = await db.collection("match_messages").insertOne(doc);
      const message = shapeMatchMessage({ ...doc, _id: inserted.insertedId });
      io.to(`match:${idOf(match)}`).emit("match-chat", message);
      // Chat push (push-only): previous participants of this match
      // chat (its derived membership) minus the sender.
      void pushMatchChatMessage(db, match, req.user.userId, doc);
      return res.status(201).json({ message });
    } catch (error) {
      console.error("[match message create] failed:", error);
      return res
        .status(500)
        .json({ code: "SERVER_ERROR", message: "Could not send message." });
    }
  },
);


// --- Live match video (match_streams + LiveKit) ------------------------------
//
// In-website live video (Coder's spec, 2026-12-20): a logged-in user
// taps "Live করুন" on the live match page, their phone camera starts,
// and viewers watch inside the website — video on top, score strip
// overlay below, swipe between 2-3 streamers. The video itself never
// touches this server: a hosted WebRTC service (LiveKit Cloud) carries
// it phone -> viewers, so the site stays light. This server only:
//   * keeps the stream registry (`match_streams`: who is live now),
//   * signs short-lived LiveKit access tokens (room `match-<id>`;
//     publish only for a logged-in user during a live match,
//     subscribe-only for viewers, guests included).
// Identity note: streamer = `streamer-<userId>`, viewer =
// `viewer-<userId|random>` — LiveKit kicks duplicate identities, so a
// streamer watching their own match must not collide with themselves.
// Env: LIVEKIT_URL (wss://...), LIVEKIT_API_KEY, LIVEKIT_API_SECRET.
// Without them everything degrades gracefully: the stream list reports
// configured:false and start/view-token answer 503 LIVE_NOT_CONFIGURED
// — the match page simply shows the normal (no-video) UI.
// A stream whose heartbeat is older than 90s is treated as ended
// (phone died / tab closed without pressing stop).

const LIVEKIT_URL = process.env.LIVEKIT_URL || "";
const LIVEKIT_API_KEY = process.env.LIVEKIT_API_KEY || "";
const LIVEKIT_API_SECRET = process.env.LIVEKIT_API_SECRET || "";
const MAX_STREAMERS_PER_MATCH = 4;
const STREAM_STALE_MS = 90_000;

function livekitConfigured() {
  return Boolean(LIVEKIT_URL && LIVEKIT_API_KEY && LIVEKIT_API_SECRET);
}

/** Sign a LiveKit access token (HS256 JWT with the `video` grant). */
function signLiveKitToken({ identity, name, room, canPublish }) {
  return jwt.sign(
    {
      name: name ?? identity,
      video: {
        room,
        roomJoin: true,
        canPublish: Boolean(canPublish),
        canSubscribe: true,
        canPublishData: false,
      },
    },
    LIVEKIT_API_SECRET,
    {
      algorithm: "HS256",
      issuer: LIVEKIT_API_KEY,
      subject: identity,
      expiresIn: "6h",
    },
  );
}

function shapeStream(stream) {
  return {
    id: idOf(stream),
    matchId: stream.matchId != null ? String(stream.matchId) : null,
    userId: stream.userId != null ? String(stream.userId) : null,
    userName: stream.userName ?? null,
    userImage: stream.userImage ?? null,
    startedAt: stream.startedAt ?? null,
  };
}

/** Active (heartbeat-fresh) streams of a match; stale rows are ended. */
async function activeStreams(db, matchId) {
  const docs = await db
    .collection("match_streams")
    .find({ matchId: String(matchId), active: true })
    .sort({ startedAt: 1 })
    .toArray();
  const now = Date.now();
  const fresh = [];
  for (const doc of docs) {
    const seen = new Date(doc.updatedAt ?? doc.startedAt ?? 0).getTime();
    if (now - seen > STREAM_STALE_MS) {
      await db
        .collection("match_streams")
        .updateOne(
          { _id: doc._id },
          { $set: { active: false, endedAt: new Date() } },
        );
    } else {
      fresh.push(doc);
    }
  }
  return fresh;
}

async function emitStreams(db, matchId) {
  const streams = await activeStreams(db, matchId);
  io.to(`match:${String(matchId)}`).emit("match-streams", {
    streams: streams.map(shapeStream),
  });
  return streams;
}

/** GET /public/matches/:id/streams — who is live now (public). */
app.get("/public/matches/:id/streams", async (req, res) => {
  if (dbNotConfigured(res)) return;
  try {
    const db = await getDb();
    const match = await findDocById(db.collection("matches"), req.params.id);
    if (!match) return res.status(404).json({ code: "MATCH_NOT_FOUND" });
    if (match.status !== "live" || !livekitConfigured()) {
      return res
        .status(200)
        .json({ configured: livekitConfigured(), streams: [] });
    }
    const streams = await activeStreams(db, idOf(match));
    return res.status(200).json({
      configured: true,
      streams: streams.map(shapeStream),
    });
  } catch (error) {
    console.error("[streams list] failed:", error);
    return res.status(500).json({ code: "SERVER_ERROR" });
  }
});

/**
 * POST /matches/:id/streams/start — logged-in user goes live.
 * Registers (or refreshes) their stream and returns a publish token.
 * Max 4 concurrent streamers per match; re-starting replaces own row.
 */
app.post(
  "/matches/:id/streams/start",
  verifyJWT,
  requireRole("admin", "captain", "moderator", "player"),
  async (req, res) => {
    if (!livekitConfigured()) {
      return res.status(503).json({
        code: "LIVE_NOT_CONFIGURED",
        message: "Live video is not set up yet.",
      });
    }
    try {
      const db = await getDb();
      const match = await findDocById(db.collection("matches"), req.params.id);
      if (!match) return res.status(404).json({ code: "MATCH_NOT_FOUND" });
      if (match.status !== "live") {
        return res.status(409).json({
          code: "MATCH_NOT_LIVE",
          message: "This match is not live.",
        });
      }
      const matchId = idOf(match);
      const userId = String(req.user.userId);
      const current = await activeStreams(db, matchId);
      const mine = current.find((s) => String(s.userId) === userId);
      if (!mine && current.length >= MAX_STREAMERS_PER_MATCH) {
        return res.status(409).json({
          code: "STREAM_LIMIT",
          message: "Too many people are already live in this match.",
        });
      }
      const me = await findUserById(db, userId);
      const now = new Date();
      let streamDoc;
      if (mine) {
        await db
          .collection("match_streams")
          .updateOne({ _id: mine._id }, { $set: { updatedAt: now } });
        streamDoc = { ...mine, updatedAt: now };
      } else {
        const doc = {
          matchId,
          userId,
          userName: me?.name ?? null,
          userImage: me?.image ?? null,
          active: true,
          startedAt: now,
          updatedAt: now,
          endedAt: null,
        };
        const inserted = await db.collection("match_streams").insertOne(doc);
        streamDoc = { ...doc, _id: inserted.insertedId };
        await logActivity(db, req, {
          action: "stream_started",
          targetType: "match",
          targetId: matchId,
          details: { streamId: idOf(streamDoc) },
        });
      }
      const room = `match-${matchId}`;
      const token = signLiveKitToken({
        identity: `streamer-${userId}`,
        name: me?.name ?? "Streamer",
        room,
        canPublish: true,
      });
      await emitStreams(db, matchId);
      return res.status(200).json({
        url: LIVEKIT_URL,
        room,
        token,
        stream: shapeStream(streamDoc),
      });
    } catch (error) {
      console.error("[stream start] failed:", error);
      return res
        .status(500)
        .json({ code: "SERVER_ERROR", message: "Could not start live." });
    }
  },
);

/**
 * POST /matches/:id/streams/view-token — subscribe-only token.
 * Public: guests may watch. Identity is always a fresh viewer id so
 * it can never collide with a streamer identity in the room.
 */
app.post("/matches/:id/streams/view-token", async (req, res) => {
  if (dbNotConfigured(res)) return;
  if (!livekitConfigured()) {
    return res.status(503).json({
      code: "LIVE_NOT_CONFIGURED",
      message: "Live video is not set up yet.",
    });
  }
  try {
    const db = await getDb();
    const match = await findDocById(db.collection("matches"), req.params.id);
    if (!match) return res.status(404).json({ code: "MATCH_NOT_FOUND" });
    if (match.status !== "live") {
      return res.status(409).json({
        code: "MATCH_NOT_LIVE",
        message: "This match is not live.",
      });
    }
    const room = `match-${idOf(match)}`;
    const token = signLiveKitToken({
      identity: `viewer-${Math.random().toString(36).slice(2, 10)}`,
      name: "Viewer",
      room,
      canPublish: false,
    });
    return res.status(200).json({ url: LIVEKIT_URL, room, token });
  } catch (error) {
    console.error("[stream view-token] failed:", error);
    return res.status(500).json({ code: "SERVER_ERROR" });
  }
});

/** POST /matches/:id/streams/heartbeat — streamer keeps stream alive. */
app.post(
  "/matches/:id/streams/heartbeat",
  verifyJWT,
  requireRole("admin", "captain", "moderator", "player"),
  async (req, res) => {
    try {
      const db = await getDb();
      const match = await findDocById(db.collection("matches"), req.params.id);
      if (!match) return res.status(404).json({ code: "MATCH_NOT_FOUND" });
      await db.collection("match_streams").updateMany(
        {
          matchId: idOf(match),
          userId: String(req.user.userId),
          active: true,
        },
        { $set: { updatedAt: new Date() } },
      );
      return res.status(200).json({ ok: true });
    } catch (error) {
      console.error("[stream heartbeat] failed:", error);
      return res.status(500).json({ code: "SERVER_ERROR" });
    }
  },
);

/** POST /matches/:id/streams/stop — streamer ends their own stream. */
app.post(
  "/matches/:id/streams/stop",
  verifyJWT,
  requireRole("admin", "captain", "moderator", "player"),
  async (req, res) => {
    try {
      const db = await getDb();
      const match = await findDocById(db.collection("matches"), req.params.id);
      if (!match) return res.status(404).json({ code: "MATCH_NOT_FOUND" });
      const matchId = idOf(match);
      await db.collection("match_streams").updateMany(
        { matchId, userId: String(req.user.userId), active: true },
        { $set: { active: false, endedAt: new Date() } },
      );
      await logActivity(db, req, {
        action: "stream_stopped",
        targetType: "match",
        targetId: matchId,
        details: {},
      });
      await emitStreams(db, matchId);
      return res.status(200).json({ ok: true });
    } catch (error) {
      console.error("[stream stop] failed:", error);
      return res.status(500).json({ code: "SERVER_ERROR" });
    }
  },
);

/**
 * DELETE /matches/:id/streams/:streamId — own stream, or any stream
 * for admin/moderator (oversight).
 */
app.delete(
  "/matches/:id/streams/:streamId",
  verifyJWT,
  requireRole("admin", "captain", "moderator", "player"),
  async (req, res) => {
    try {
      const db = await getDb();
      const match = await findDocById(db.collection("matches"), req.params.id);
      if (!match) return res.status(404).json({ code: "MATCH_NOT_FOUND" });
      const stream = await findDocById(
        db.collection("match_streams"),
        req.params.streamId,
      );
      if (!stream || String(stream.matchId) !== idOf(match)) {
        return res.status(404).json({ code: "STREAM_NOT_FOUND" });
      }
      const roles = req.user.roles ?? [];
      const own = String(stream.userId) === String(req.user.userId);
      if (!own && !roles.includes("admin") && !roles.includes("moderator")) {
        return res.status(403).json({
          code: "FORBIDDEN",
          message: "You cannot stop this stream.",
        });
      }
      await db
        .collection("match_streams")
        .updateOne(
          { _id: stream._id },
          { $set: { active: false, endedAt: new Date() } },
        );
      await logActivity(db, req, {
        action: "stream_stopped",
        targetType: "match",
        targetId: idOf(match),
        details: { streamId: idOf(stream), byOversight: !own },
      });
      await emitStreams(db, idOf(match));
      return res.status(200).json({ ok: true });
    } catch (error) {
      console.error("[stream delete] failed:", error);
      return res.status(500).json({ code: "SERVER_ERROR" });
    }
  },
);

// --- Group chat (team chat + captains chat) -----------------------------------
//
// Modification Round 4 (2026-12-02, Coder's request): two kinds of
// private group chat with AUTOMATIC membership. No member list is
// stored anywhere — membership is derived live from the source of
// truth on every request, so it can never drift:
//   * "team:<teamId>" — the team's captain plus every user whose
//     teamId is that team. A player joins the chat the moment they
//     join the team and loses ALL access (read included) the moment
//     they leave or are switched — exactly the requested behaviour.
//   * "captains" — every user holding the captain role, plus admins
//     (Coder's decision: the admin sits in the captains chat too).
//     Granting the captain role adds the user; removing it removes
//     them, with no extra bookkeeping.
// Admins may additionally enter ANY team chat (oversight): read,
// send, and delete any message there.
// Messages live in `chat_messages`; per-user read marks live in
// `chat_reads` (lastReadAt per group). Realtime delivery uses the
// Socket.io room `chat:<groupKey>` — clients join it via the
// "join-chat" event with their access token, and the server
// verifies the token AND the derived membership before joining.
// Offline support lives on the client (cached history + an outbox
// queue); a queued send carries a clientId and the POST below is
// idempotent per (senderId, clientId), so a retry never duplicates.

function parseChatGroupKey(raw) {
  const key = typeof raw === "string" ? raw : "";
  if (key === "captains") return { key, type: "captains", teamId: null };
  if (key.startsWith("team:") && key.length > 5) {
    return { key, type: "team", teamId: key.slice(5) };
  }
  return null;
}

/** Resolve a parsed group key to its live record (team doc for teams). */
async function resolveChatGroup(db, parsed) {
  if (!parsed) return null;
  if (parsed.type === "captains") {
    return { ...parsed, title: null, team: null };
  }
  const team = await findDocById(db.collection("teams"), parsed.teamId);
  if (!team) return null;
  const teamId = idOf(team);
  return {
    key: `team:${teamId}`,
    type: "team",
    teamId,
    title: team.name ?? null,
    team,
  };
}

/** Id lookup variants — ids are stored as strings, but stay tolerant. */
function chatIdVariants(id) {
  const variants = [String(id)];
  if (ObjectId.isValid(String(id))) variants.push(new ObjectId(String(id)));
  return variants;
}

/**
 * The user's access to a group: "member", "admin" (oversight of a
 * team chat) or null. `user` is the FRESH user document and `group`
 * a resolved group (see resolveChatGroup).
 */
function chatAccessFor(user, group) {
  const roles = user.roles ?? ["player"];
  if (group.type === "captains") {
    return roles.includes("captain") || roles.includes("admin")
      ? "member"
      : null;
  }
  if (group.team && sameId(group.team.captainId, user._id)) return "member";
  if (user.teamId != null && String(user.teamId) === group.teamId) {
    return "member";
  }
  if (roles.includes("admin")) return "admin";
  return null;
}

/**
 * The group's member user docs (id/name/image only), derived live
 * with the same rules chatAccessFor enforces: captains chat = every
 * captain/admin; team chat = every user with that teamId, plus the
 * team's captain. (An admin with oversight-only access to a team
 * chat is NOT a member and is not listed.) Feeds the group summary's
 * member list (the client's @-mention popup) and mention validation
 * on send; the summary's memberCount is this list's length, which
 * matches the old count exactly.
 */
async function chatGroupMembers(db, group) {
  const projection = { _id: 1, name: 1, image: 1 };
  let docs;
  if (group.type === "captains") {
    docs = await db
      .collection("user")
      .find({ roles: { $in: ["captain", "admin"] } }, { projection })
      .toArray();
  } else {
    docs = await db
      .collection("user")
      .find({ teamId: { $in: chatIdVariants(group.teamId) } }, { projection })
      .toArray();
    if (group.team?.captainId != null) {
      const captainId = String(group.team.captainId);
      if (!docs.some((d) => String(d._id) === captainId)) {
        const captain = await findDocById(
          db.collection("user"),
          group.team.captainId,
        );
        if (captain) {
          docs.push({
            _id: captain._id,
            name: captain.name ?? null,
            image: captain.image ?? null,
          });
        }
      }
    }
  }
  docs.sort((a, b) => String(a.name ?? "").localeCompare(String(b.name ?? "")));
  return docs;
}

function shapeChatMessage(message, group) {
  let senderBadge = null;
  const senderRoles = Array.isArray(message.senderRoles)
    ? message.senderRoles
    : [];
  if (senderRoles.includes("admin")) {
    senderBadge = "admin";
  } else if (
    group?.type === "team" &&
    group.team &&
    message.senderId != null &&
    sameId(group.team.captainId, message.senderId)
  ) {
    senderBadge = "captain";
  }
  return {
    id: idOf(message),
    groupKey: message.groupKey ?? null,
    senderId: message.senderId != null ? String(message.senderId) : null,
    senderName: message.senderName ?? null,
    senderImage: message.senderImage ?? null,
    senderBadge,
    text: message.text ?? null,
    clientId: message.clientId ?? null,
    createdAt: message.createdAt ?? null,
    // Pack 15: reply snapshot (name + excerpt frozen at send time, so
    // the quote still renders after the target is deleted) and the
    // validated @-mentions as { id, name } snapshots.
    replyToId: message.replyToId ?? null,
    replyToName: message.replyToName ?? null,
    replyToText: message.replyToText ?? null,
    mentions: Array.isArray(message.mentions) ? message.mentions : [],
  };
}

async function chatGroupSummary(db, user, group) {
  const messagesCol = db.collection("chat_messages");
  const lastDocs = await messagesCol
    .find({ groupKey: group.key })
    .sort({ createdAt: -1 })
    .limit(1)
    .toArray();
  const read = await db
    .collection("chat_reads")
    .findOne({ userId: String(user._id), groupKey: group.key });
  const unreadQuery = {
    groupKey: group.key,
    senderId: { $ne: String(user._id) },
  };
  if (read?.lastReadAt) unreadQuery.createdAt = { $gt: read.lastReadAt };
  const unreadCount = await messagesCol.countDocuments(unreadQuery);
  const members = await chatGroupMembers(db, group);
  return {
    key: group.key,
    type: group.type,
    teamId: group.teamId,
    title: group.title,
    memberCount: members.length,
    // Pack 15: the member list itself (id/name/image only) — the
    // client's @-mention popup reads it from here.
    members: members.map((m) => ({
      id: String(m._id),
      name: m.name ?? null,
      image: m.image ?? null,
    })),
    lastMessage: lastDocs[0] ? shapeChatMessage(lastDocs[0], group) : null,
    unreadCount,
  };
}

/** Every group the user belongs to (derived), with summaries. */
async function myChatGroups(db, user) {
  const roles = user.roles ?? ["player"];
  const groups = [];
  if (roles.includes("captain") || roles.includes("admin")) {
    groups.push(await resolveChatGroup(db, parseChatGroupKey("captains")));
  }
  const seenTeams = new Set();
  const addTeam = async (teamDoc) => {
    if (!teamDoc) return;
    const tid = idOf(teamDoc);
    if (seenTeams.has(tid)) return;
    seenTeams.add(tid);
    groups.push(
      await resolveChatGroup(db, {
        key: `team:${tid}`,
        type: "team",
        teamId: tid,
      }),
    );
  };
  if (user.teamId != null) {
    await addTeam(
      await findDocById(db.collection("teams"), String(user.teamId)),
    );
  }
  const ledTeam = await db
    .collection("teams")
    .findOne({ captainId: { $in: chatIdVariants(user._id) } });
  await addTeam(ledTeam);
  if (roles.includes("admin")) {
    const allTeams = await db.collection("teams").find({}).toArray();
    for (const team of allTeams) await addTeam(team);
  }
  const summaries = [];
  for (const group of groups) {
    if (group) summaries.push(await chatGroupSummary(db, user, group));
  }
  summaries.sort((a, b) => {
    const at = a.lastMessage?.createdAt
      ? new Date(a.lastMessage.createdAt).getTime()
      : 0;
    const bt = b.lastMessage?.createdAt
      ? new Date(b.lastMessage.createdAt).getTime()
      : 0;
    return bt - at;
  });
  return summaries;
}

/** Shared guard for the /chats/:groupKey routes. */
async function loadChatGroupForUser(req, res) {
  const db = await getDb();
  const group = await resolveChatGroup(
    db,
    parseChatGroupKey(req.params.groupKey),
  );
  if (!group) {
    res.status(404).json({ code: "CHAT_GROUP_NOT_FOUND" });
    return null;
  }
  const me = await findUserById(db, req.user.userId);
  if (!me) {
    res.status(401).json({ code: "UNAUTHORIZED" });
    return null;
  }
  const access = chatAccessFor(me, group);
  if (!access) {
    res.status(403).json({ code: "NOT_A_MEMBER" });
    return null;
  }
  return { db, group, me, access };
}

/** GET /chats — my groups (derived membership), newest activity first. */
app.get(
  "/chats",
  verifyJWT,
  requireRole("admin", "captain", "moderator", "player"),
  async (req, res) => {
    try {
      const db = await getDb();
      const me = await findUserById(db, req.user.userId);
      if (!me) return res.status(401).json({ code: "UNAUTHORIZED" });
      return res.status(200).json({ groups: await myChatGroups(db, me) });
    } catch (error) {
      console.error("[chats list] failed:", error);
      return res.status(500).json({ code: "SERVER_ERROR" });
    }
  },
);

/** GET /chats/unread-total — total unread across my groups (nav badge). */
app.get(
  "/chats/unread-total",
  verifyJWT,
  requireRole("admin", "captain", "moderator", "player"),
  async (req, res) => {
    try {
      const db = await getDb();
      const me = await findUserById(db, req.user.userId);
      if (!me) return res.status(401).json({ code: "UNAUTHORIZED" });
      const groups = await myChatGroups(db, me);
      const count = groups.reduce((sum, g) => sum + (g.unreadCount || 0), 0);
      return res.status(200).json({ count });
    } catch (error) {
      console.error("[chats unread-total] failed:", error);
      return res.status(500).json({ code: "SERVER_ERROR" });
    }
  },
);

/** GET /chats/:groupKey/messages — latest page, oldest first. */
app.get(
  "/chats/:groupKey/messages",
  verifyJWT,
  requireRole("admin", "captain", "moderator", "player"),
  async (req, res) => {
    const ctx = await loadChatGroupForUser(req, res);
    if (!ctx) return;
    try {
      const { db, group } = ctx;
      const limit = Math.min(
        Math.max(parseInt(req.query.limit, 10) || 50, 1),
        100,
      );
      const query = { groupKey: group.key };
      const beforeRaw = req.query.before;
      if (typeof beforeRaw === "string" && beforeRaw) {
        const before = new Date(beforeRaw);
        if (!Number.isNaN(before.getTime())) {
          query.createdAt = { $lt: before };
        }
      }
      const docs = await db
        .collection("chat_messages")
        .find(query)
        .sort({ createdAt: -1 })
        .limit(limit + 1)
        .toArray();
      const hasMore = docs.length > limit;
      const page = docs.slice(0, limit).reverse();
      return res.status(200).json({
        messages: page.map((doc) => shapeChatMessage(doc, group)),
        hasMore,
      });
    } catch (error) {
      console.error("[chat messages] failed:", error);
      return res.status(500).json({ code: "SERVER_ERROR" });
    }
  },
);

const sendChatMessageSchema = z.object({
  text: z.string().trim().min(1).max(1000),
  clientId: z.string().trim().min(1).max(64).optional(),
  // Pack 15: reply target + @-mention user ids. Both are re-validated
  // against live data in the handler — the client is never trusted
  // for the reply snapshot or the mentioned names.
  replyToId: z.string().trim().min(1).max(64).optional(),
  mentions: z.array(z.string().trim().min(1).max(64)).max(20).optional(),
});

/** POST /chats/:groupKey/messages — idempotent per (senderId, clientId). */
app.post(
  "/chats/:groupKey/messages",
  verifyJWT,
  requireRole("admin", "captain", "moderator", "player"),
  async (req, res) => {
    const data = validateBody(sendChatMessageSchema, req, res);
    if (!data) return;
    const ctx = await loadChatGroupForUser(req, res);
    if (!ctx) return;
    try {
      const { db, group, me } = ctx;
      const senderId = String(me._id);
      if (data.clientId) {
        const existing = await db
          .collection("chat_messages")
          .findOne({ senderId, clientId: data.clientId });
        if (existing) {
          return res.status(200).json({
            message: shapeChatMessage(existing, group),
            deduped: true,
          });
        }
      }
      // Pack 15 — reply snapshot: resolve the target inside THIS
      // group only and freeze its sender name + a text excerpt on
      // the new message. An unknown or foreign replyToId is ignored
      // (the message still posts, without reply fields).
      let replyFields = {};
      if (data.replyToId) {
        const target = await findDocById(
          db.collection("chat_messages"),
          data.replyToId,
        );
        if (target && target.groupKey === group.key) {
          replyFields = {
            replyToId: idOf(target),
            replyToName: target.senderName ?? null,
            replyToText: String(target.text ?? "").slice(0, 120),
          };
        }
      }
      // Pack 15 — mentions: keep only ids that are members of this
      // group right now (derived membership), deduped, capped at 20,
      // stored as { id, name } snapshots so rendering never needs a
      // user lookup.
      let mentionDocs = [];
      if (Array.isArray(data.mentions) && data.mentions.length > 0) {
        const members = await chatGroupMembers(db, group);
        const byId = new Map(members.map((m) => [String(m._id), m]));
        const seen = new Set();
        for (const rawId of data.mentions) {
          const id = String(rawId);
          if (seen.has(id)) continue;
          seen.add(id);
          const member = byId.get(id);
          if (member) {
            mentionDocs.push({ id, name: member.name ?? null });
          }
          if (mentionDocs.length >= 20) break;
        }
      }
      const doc = {
        groupKey: group.key,
        senderId,
        senderName: me.name ?? null,
        senderImage: me.image ?? null,
        senderRoles: me.roles ?? ["player"],
        text: data.text,
        clientId: data.clientId ?? null,
        ...replyFields,
        mentions: mentionDocs,
        createdAt: new Date(),
      };
      const inserted = await db.collection("chat_messages").insertOne(doc);
      const message = shapeChatMessage(
        { ...doc, _id: inserted.insertedId },
        group,
      );
      io.to(`chat:${group.key}`).emit("chat-message", message);
      // Chat push (push-only, no in-app notification record): other
      // derived members get a phone notification. Fire-and-forget.
      void pushGroupChatMessage(db, group, me, doc, mentionDocs);
      return res.status(201).json({ message });
    } catch (error) {
      console.error("[chat message create] failed:", error);
      return res
        .status(500)
        .json({ code: "SERVER_ERROR", message: "Could not send message." });
    }
  },
);

/** POST /chats/:groupKey/read — mark everything in the group as read. */
app.post(
  "/chats/:groupKey/read",
  verifyJWT,
  requireRole("admin", "captain", "moderator", "player"),
  async (req, res) => {
    const ctx = await loadChatGroupForUser(req, res);
    if (!ctx) return;
    try {
      const { db, group, me } = ctx;
      await db
        .collection("chat_reads")
        .updateOne(
          { userId: String(me._id), groupKey: group.key },
          { $set: { lastReadAt: new Date() } },
          { upsert: true },
        );
      return res.status(200).json({ ok: true });
    } catch (error) {
      console.error("[chat mark read] failed:", error);
      return res.status(500).json({ code: "SERVER_ERROR" });
    }
  },
);

/** DELETE /chats/:groupKey/messages/:messageId — own message, or admin. */
app.delete(
  "/chats/:groupKey/messages/:messageId",
  verifyJWT,
  requireRole("admin", "captain", "moderator", "player"),
  async (req, res) => {
    const ctx = await loadChatGroupForUser(req, res);
    if (!ctx) return;
    try {
      const { db, group, me } = ctx;
      const message = await findDocById(
        db.collection("chat_messages"),
        req.params.messageId,
      );
      if (!message || message.groupKey !== group.key) {
        return res.status(404).json({ code: "MESSAGE_NOT_FOUND" });
      }
      const isOwn = String(message.senderId) === String(me._id);
      const isAdmin = (me.roles ?? []).includes("admin");
      if (!isOwn && !isAdmin) {
        return res.status(403).json({ code: "FORBIDDEN" });
      }
      await db.collection("chat_messages").deleteOne({ _id: message._id });
      io.to(`chat:${group.key}`).emit("chat-message-deleted", {
        groupKey: group.key,
        id: idOf(message),
      });
      return res.status(200).json({ ok: true });
    } catch (error) {
      console.error("[chat message delete] failed:", error);
      return res.status(500).json({ code: "SERVER_ERROR" });
    }
  },
);

// --- Player stats + leaderboards (from verified scorecards) -------------------
//
// Badge thresholds — named so tuning them is a one-line change.
const SIX_MACHINE_SIXES = 10; // "six_machine" badge at this many career sixes
const FIFTY_CLUB_FIFTIES = 3; // "fifty_club" badge at this many career fifties

function scorecardEntryPlayerId(entry) {
  const raw = entry?.playerId ?? entry?.id ?? entry?.userId ?? null;
  return raw != null ? String(raw) : null;
}

function bowlingEntryBalls(entry) {
  if (entry?.balls != null) return Number(entry.balls) || 0;
  if (entry?.overs != null) {
    const overs = Number(entry.overs) || 0;
    return Math.floor(overs) * 6 + Math.round((overs - Math.floor(overs)) * 10);
  }
  return 0;
}

function bowlingEntryRuns(entry) {
  return Number(entry?.runsConceded ?? entry?.runs) || 0;
}

function emptyPlayerAgg() {
  return {
    name: null,
    matchIds: new Set(),
    bowlingMatchIds: new Set(),
    battingInnings: 0,
    notOuts: 0,
    runs: 0,
    balls: 0,
    highest: null,
    fifties: 0,
    hundreds: 0,
    thirties: 0,
    fours: 0,
    sixes: 0,
    wickets: 0,
    bowlingBalls: 0,
    runsConceded: 0,
    bestBowling: null,
    threeWicketHauls: 0,
    fiveWicketHauls: 0,
    maidens: 0,
    catches: 0,
    runOuts: 0,
    stumpings: 0,
  };
}

/** Aggregate every verified result that carries a scorecard, per player. */
function aggregateScorecards(verifiedScorecardResults) {
  const byPlayer = new Map();
  const ensure = (playerId) => {
    if (!byPlayer.has(playerId)) byPlayer.set(playerId, emptyPlayerAgg());
    return byPlayer.get(playerId);
  };
  for (const result of verifiedScorecardResults) {
    const matchKey = result.matchId != null ? String(result.matchId) : null;
    for (const innings of result.scorecard ?? []) {
      for (const entry of innings?.batting ?? []) {
        const playerId = scorecardEntryPlayerId(entry);
        if (!playerId) continue;
        const agg = ensure(playerId);
        if (entry.name) agg.name = entry.name;
        if (matchKey) agg.matchIds.add(matchKey);
        const runs = Number(entry.runs) || 0;
        const balls = Number(entry.balls ?? entry.ballsFaced) || 0;
        const notOut = entry.dismissal == null;
        agg.battingInnings += 1;
        if (notOut) agg.notOuts += 1;
        agg.runs += runs;
        agg.balls += balls;
        if (!agg.highest || runs > agg.highest.runs) {
          agg.highest = { runs, notOut };
        }
        if (runs >= 100) agg.hundreds += 1;
        else if (runs >= 50) agg.fifties += 1;
        else if (runs >= 30) agg.thirties += 1;
        agg.fours += Number(entry.fours) || 0;
        agg.sixes += Number(entry.sixes) || 0;
        const fielderId =
          entry.dismissal?.fielderId != null
            ? String(entry.dismissal.fielderId)
            : null;
        if (fielderId) {
          const fieldingAgg = ensure(fielderId);
          if (entry.dismissal.how === "caught") fieldingAgg.catches += 1;
          else if (entry.dismissal.how === "run_out") fieldingAgg.runOuts += 1;
          else if (entry.dismissal.how === "stumped")
            fieldingAgg.stumpings += 1;
        }
      }
      for (const entry of innings?.bowling ?? []) {
        const playerId = scorecardEntryPlayerId(entry);
        if (!playerId) continue;
        const agg = ensure(playerId);
        if (entry.name) agg.name = entry.name;
        if (matchKey) {
          agg.matchIds.add(matchKey);
          agg.bowlingMatchIds.add(matchKey);
        }
        const wickets = Number(entry.wickets) || 0;
        const runsConceded = bowlingEntryRuns(entry);
        agg.wickets += wickets;
        agg.bowlingBalls += bowlingEntryBalls(entry);
        agg.runsConceded += runsConceded;
        agg.maidens += Number(entry.maidens) || 0;
        if (
          !agg.bestBowling ||
          wickets > agg.bestBowling.wickets ||
          (wickets === agg.bestBowling.wickets &&
            runsConceded < agg.bestBowling.runs)
        ) {
          agg.bestBowling = { wickets, runs: runsConceded };
        }
        if (wickets >= 5) agg.fiveWicketHauls += 1;
        else if (wickets >= 3) agg.threeWicketHauls += 1;
      }
    }
  }
  return byPlayer;
}

async function loadVerifiedScorecardResults(db) {
  const results = await db
    .collection("results")
    .find({ status: "verified" })
    .toArray();
  return results.filter((r) => Array.isArray(r.scorecard));
}

/**
 * Modification Round 3: OFFICIAL aggregates (leaderboards, player
 * stats incl. recent form + badges, MOTM awards) count TOURNAMENT
 * matches only. A result belongs to a tournament match when its
 * match has kind "tournament" (or, for older docs, a tournamentId).
 * Normal-match results still verify and display — they are simply
 * never fed into these aggregates. (Standings were already
 * per-tournament and needed no change.)
 */
function filterTournamentResults(results, matchMap) {
  return results.filter((r) =>
    isTournamentMatchDoc(
      r.matchId != null ? matchMap.get(String(r.matchId)) : null,
    ),
  );
}

function playerAppearsInScorecard(scorecard, playerId) {
  for (const innings of scorecard ?? []) {
    for (const entry of [
      ...(innings?.batting ?? []),
      ...(innings?.bowling ?? []),
    ]) {
      if (scorecardEntryPlayerId(entry) === String(playerId)) return true;
    }
  }
  return false;
}

/**
 * Man-of-the-match counting — results store manOfTheMatch as a NAME
 * string only (no player id), so this is a name-matching fallback:
 * a verified result counts when its manOfTheMatch text equals the
 * player's name (trimmed, case-insensitive) AND the player either
 * appears in that result's scorecard or belongs to one of the two
 * teams that played the match.
 */
function countMotmAwards(user, verifiedResults, matchMap) {
  const target = String(user.name ?? "")
    .trim()
    .toLowerCase();
  if (!target) return 0;
  let count = 0;
  for (const result of verifiedResults) {
    if (
      String(result.manOfTheMatch ?? "")
        .trim()
        .toLowerCase() !== target
    ) {
      continue;
    }
    const match =
      result.matchId != null ? matchMap.get(String(result.matchId)) : null;
    const inScorecard =
      Array.isArray(result.scorecard) &&
      playerAppearsInScorecard(result.scorecard, user._id);
    const inMatchTeams =
      match &&
      user.teamId != null &&
      (sameId(user.teamId, match.teamAId) ||
        sameId(user.teamId, match.teamBId));
    if (inScorecard || inMatchTeams) count += 1;
  }
  return count;
}

function publicStatsPlayer(user, team) {
  return {
    id: String(user._id),
    name: user.name ?? null,
    image: user.image ?? null,
    nickname: user.nickname ?? null,
    position: user.position ?? null,
    battingStyle: user.battingStyle ?? null,
    bowlingStyle: user.bowlingStyle ?? null,
    jerseyNumber: user.jerseyNumber ?? null,
    teamId: user.teamId != null ? String(user.teamId) : null,
    teamName: team?.name ?? null,
    teamLogoUrl: team?.logoUrl ?? null,
    isCaptain:
      team != null && user._id != null && sameId(team.captainId, user._id),
  };
}

/** GET /public/players/:id/stats — career stats from verified scorecards. */
app.get("/public/players/:id/stats", async (req, res) => {
  if (dbNotConfigured(res)) return;
  try {
    const db = await getDb();
    const user = await findUserById(db, req.params.id);
    if (!user) return res.status(404).json({ code: "PLAYER_NOT_FOUND" });
    const playerId = String(user._id);
    const teamMap = await loadTeamMap(db);
    const team =
      user.teamId != null ? (teamMap.get(String(user.teamId)) ?? null) : null;

    const matchDocs = await db.collection("matches").find({}).toArray();
    const matchMap = new Map(matchDocs.map((m) => [String(m._id), m]));
    // Round 3: official stats count TOURNAMENT matches only.
    const scorecardResults = filterTournamentResults(
      await loadVerifiedScorecardResults(db),
      matchMap,
    );
    const allVerified = filterTournamentResults(
      await db.collection("results").find({ status: "verified" }).toArray(),
      matchMap,
    );

    const agg =
      aggregateScorecards(scorecardResults).get(playerId) ?? emptyPlayerAgg();

    const dismissals = agg.battingInnings - agg.notOuts;
    const batting = {
      matches: agg.matchIds.size,
      innings: agg.battingInnings,
      notOuts: agg.notOuts,
      runs: agg.runs,
      balls: agg.balls,
      highest: agg.highest ?? { runs: 0, notOut: false },
      dismissals,
      average: dismissals > 0 ? round2(agg.runs / dismissals) : agg.runs,
      strikeRate: agg.balls > 0 ? round2((agg.runs / agg.balls) * 100) : 0,
      fifties: agg.fifties,
      hundreds: agg.hundreds,
      thirties: agg.thirties,
      fours: agg.fours,
      sixes: agg.sixes,
    };
    const bowling = {
      matches: agg.bowlingMatchIds.size,
      wickets: agg.wickets,
      balls: agg.bowlingBalls,
      overs: `${Math.floor(agg.bowlingBalls / 6)}.${agg.bowlingBalls % 6}`,
      runsConceded: agg.runsConceded,
      economy:
        agg.bowlingBalls > 0
          ? round2(agg.runsConceded / (agg.bowlingBalls / 6))
          : 0,
      average: agg.wickets > 0 ? round2(agg.runsConceded / agg.wickets) : null,
      bestBowling: agg.bestBowling ?? { wickets: 0, runs: 0 },
      threeWicketHauls: agg.threeWicketHauls,
      fiveWicketHauls: agg.fiveWicketHauls,
      maidens: agg.maidens,
    };
    const fielding = {
      catches: agg.catches,
      runOuts: agg.runOuts,
      stumpings: agg.stumpings,
    };

    const motmAwards = countMotmAwards(user, allVerified, matchMap);

    const matchDateOf = (match) =>
      String(match?.date ?? match?.scheduledAt ?? "");
    const recentForm = scorecardResults
      .filter((r) => playerAppearsInScorecard(r.scorecard, playerId))
      .sort((a, b) =>
        matchDateOf(matchMap.get(String(b.matchId))).localeCompare(
          matchDateOf(matchMap.get(String(a.matchId))),
        ),
      )
      .slice(0, 5)
      .map((result) => {
        const match =
          result.matchId != null ? matchMap.get(String(result.matchId)) : null;
        let battingEntry = null;
        let battingInnings = null;
        let bowlingEntry = null;
        let bowlingInnings = null;
        for (const innings of result.scorecard ?? []) {
          for (const entry of innings?.batting ?? []) {
            if (!battingEntry && scorecardEntryPlayerId(entry) === playerId) {
              battingEntry = entry;
              battingInnings = innings;
            }
          }
          for (const entry of innings?.bowling ?? []) {
            if (!bowlingEntry && scorecardEntryPlayerId(entry) === playerId) {
              bowlingEntry = entry;
              bowlingInnings = innings;
            }
          }
        }
        // The player's team in THIS match: the side they batted for,
        // or (if they only bowled) the fielding side of that innings.
        const ownTeamId =
          battingInnings?.battingTeamId ??
          (bowlingInnings
            ? sameId(bowlingInnings.battingTeamId, match?.teamAId)
              ? match?.teamBId
              : match?.teamAId
            : user.teamId);
        const opponentId =
          match && ownTeamId != null
            ? sameId(ownTeamId, match.teamAId)
              ? match.teamBId
              : match.teamAId
            : null;
        const opponent =
          opponentId != null ? teamMap.get(String(opponentId)) : null;
        return {
          matchId: result.matchId != null ? String(result.matchId) : null,
          date: match?.date ?? match?.scheduledAt ?? null,
          opponent: opponent?.name ?? null,
          batting: battingEntry
            ? `${Number(battingEntry.runs) || 0}${battingEntry.dismissal == null ? "*" : ""}(${Number(battingEntry.balls ?? battingEntry.ballsFaced) || 0})`
            : null,
          bowling: bowlingEntry
            ? `${Number(bowlingEntry.wickets) || 0}/${bowlingEntryRuns(bowlingEntry)}`
            : null,
        };
      });

    const badges = [];
    if (motmAwards >= 1) badges.push({ key: "motm_x", count: motmAwards });
    if (agg.sixes >= SIX_MACHINE_SIXES) badges.push({ key: "six_machine" });
    if (agg.fiveWicketHauls >= 1) badges.push({ key: "five_wicket_haul" });
    if (agg.hundreds >= 1) badges.push({ key: "century" });
    if (agg.fifties >= FIFTY_CLUB_FIFTIES) badges.push({ key: "fifty_club" });

    return res.status(200).json({
      player: publicStatsPlayer(user, team),
      batting,
      bowling,
      fielding,
      motmAwards,
      recentForm,
      badges,
    });
  } catch (error) {
    console.error("[public player stats] failed:", error);
    return res.status(500).json({ code: "SERVER_ERROR" });
  }
});

/** GET /public/leaderboards — top 10s across verified scorecards of
 *  TOURNAMENT matches only (Modification Round 3). */
app.get("/public/leaderboards", async (req, res) => {
  if (dbNotConfigured(res)) return;
  try {
    const db = await getDb();
    const teamMap = await loadTeamDisplayMap(db);
    const users = await db.collection("user").find({}).toArray();
    const userMap = new Map(users.map((u) => [String(u._id), u]));
    const matchDocs = await db.collection("matches").find({}).toArray();
    const matchMap = new Map(matchDocs.map((m) => [String(m._id), m]));
    // Round 3: official leaderboards count TOURNAMENT matches only.
    const scorecardResults = filterTournamentResults(
      await loadVerifiedScorecardResults(db),
      matchMap,
    );
    const allVerified = filterTournamentResults(
      await db.collection("results").find({ status: "verified" }).toArray(),
      matchMap,
    );
    const byPlayer = aggregateScorecards(scorecardResults);

    const baseFor = (playerId, agg) => {
      const user = userMap.get(playerId) ?? null;
      const team =
        user?.teamId != null
          ? (teamMap.get(String(user.teamId)) ?? null)
          : null;
      return {
        playerId,
        name: user?.name ?? agg.name ?? null,
        image: user?.image ?? null,
        teamId: user?.teamId != null ? String(user.teamId) : null,
        teamName: team?.name ?? null,
        isCaptain:
          team != null && user != null && sameId(team.captainId, user._id),
      };
    };
    const top10 = (entries, valueOf) =>
      entries
        .filter((entry) => valueOf(entry) > 0)
        .sort((a, b) => valueOf(b) - valueOf(a))
        .slice(0, 10);

    const aggEntries = [...byPlayer.entries()];
    const mostRuns = top10(
      aggEntries.map(([playerId, agg]) => ({
        ...baseFor(playerId, agg),
        runs: agg.runs,
        innings: agg.battingInnings,
        strikeRate: agg.balls > 0 ? round2((agg.runs / agg.balls) * 100) : 0,
      })),
      (e) => e.runs,
    );
    const mostWickets = top10(
      aggEntries.map(([playerId, agg]) => ({
        ...baseFor(playerId, agg),
        wickets: agg.wickets,
        economy:
          agg.bowlingBalls > 0
            ? round2(agg.runsConceded / (agg.bowlingBalls / 6))
            : 0,
      })),
      (e) => e.wickets,
    );
    const mostSixes = top10(
      aggEntries.map(([playerId, agg]) => ({
        ...baseFor(playerId, agg),
        sixes: agg.sixes,
        runs: agg.runs,
      })),
      (e) => e.sixes,
    );
    const mostMotm = top10(
      users.map((user) => {
        const team =
          user.teamId != null
            ? (teamMap.get(String(user.teamId)) ?? null)
            : null;
        return {
          playerId: String(user._id),
          name: user.name ?? null,
          image: user.image ?? null,
          teamId: user.teamId != null ? String(user.teamId) : null,
          teamName: team?.name ?? null,
          isCaptain: team != null && sameId(team.captainId, user._id),
          motmAwards: countMotmAwards(user, allVerified, matchMap),
        };
      }),
      (e) => e.motmAwards,
    );

    return res.status(200).json({ mostRuns, mostWickets, mostSixes, mostMotm });
  } catch (error) {
    console.error("[public leaderboards] failed:", error);
    return res.status(500).json({ code: "SERVER_ERROR" });
  }
});

/** GET /public/standings — ?tournamentId= (defaults to the most recent visible tournament) */
app.get("/public/standings", async (req, res) => {
  if (dbNotConfigured(res)) return;
  try {
    const db = await getDb();
    let tournamentId = req.query.tournamentId
      ? String(req.query.tournamentId)
      : null;
    if (!tournamentId) {
      const visible = await getVisibleTournaments(db);
      visible.sort((a, b) =>
        String(b.startDate ?? b.createdAt ?? "").localeCompare(
          String(a.startDate ?? a.createdAt ?? ""),
        ),
      );
      tournamentId = visible.length ? idOf(visible[0]) : null;
    }
    if (!tournamentId) {
      return res.status(200).json({ tournamentId: null, standings: [] });
    }
    const standings = await computeStandings(db, tournamentId);
    return res.status(200).json({ tournamentId, standings });
  } catch (error) {
    console.error("[public standings] failed:", error);
    return res.status(500).json({ code: "SERVER_ERROR" });
  }
});

/** GET /public/announcements — published only, newest first */
app.get("/public/announcements", async (_req, res) => {
  if (dbNotConfigured(res)) return;
  try {
    const db = await getDb();
    const announcements = await getPublishedAnnouncements(db);
    return res.status(200).json({ announcements });
  } catch (error) {
    console.error("[public announcements] failed:", error);
    return res.status(500).json({ code: "SERVER_ERROR" });
  }
});

/** GET /public/home — aggregate for the public home page */
app.get("/public/home", async (_req, res) => {
  if (dbNotConfigured(res)) return;
  try {
    const db = await getDb();
    const visible = await getVisibleTournaments(db);
    const nowIso = new Date().toISOString().slice(0, 10);
    const upcoming = visible
      .filter((t) => !t.endDate || String(t.endDate) >= nowIso)
      .sort((a, b) =>
        String(a.startDate ?? "9999").localeCompare(
          String(b.startDate ?? "9999"),
        ),
      );
    const latestVisible = [...visible].sort((a, b) =>
      String(b.startDate ?? b.createdAt ?? "").localeCompare(
        String(a.startDate ?? a.createdAt ?? ""),
      ),
    )[0];
    const featured =
      upcoming.find((t) => t.status === "registration_open") ??
      upcoming[0] ??
      latestVisible ??
      null;

    const allMatches = await db.collection("matches").find({}).toArray();
    const upcomingDocs = allMatches
      .filter((m) => ["scheduled", "live"].includes(m.status))
      .sort((a, b) => String(a.date ?? "").localeCompare(String(b.date ?? "")))
      .slice(0, 5);
    const upcomingMatches = await shapeMatches(db, upcomingDocs);

    const resultsByMatch = await getVerifiedResultsByMatch(
      db,
      allMatches.map((m) => m._id),
    );
    const shapedAll = await shapeMatches(db, allMatches);
    const latestResults = allMatches
      .filter((m) => resultsByMatch.has(String(m._id)))
      .sort((a, b) =>
        String(
          resultsByMatch.get(String(b._id))?.verifiedAt ??
            resultsByMatch.get(String(b._id))?.createdAt ??
            b.date ??
            "",
        ).localeCompare(
          String(
            resultsByMatch.get(String(a._id))?.verifiedAt ??
              resultsByMatch.get(String(a._id))?.createdAt ??
              a.date ??
              "",
          ),
        ),
      )
      .slice(0, 5)
      .map((m) => {
        const shaped = shapedAll.find((x) => x.id === String(m._id));
        return {
          matchId: String(m._id),
          teamA: shaped?.teamA ?? null,
          teamB: shaped?.teamB ?? null,
          tournamentName: shaped?.tournamentName ?? null,
          date: m.date ?? null,
          verifiedResult: shaped?.verifiedResult ?? null,
        };
      });

    // Standings preview: start from the same default the /standings
    // page uses (most recent visible tournament), but skip ahead to
    // the next tournament that actually has a table — the featured /
    // upcoming tournament often has no results yet and would show a
    // single zero row while /standings shows the real table.
    let standingsPreview = [];
    const standingsCandidates = [...visible].sort((a, b) =>
      String(b.startDate ?? b.createdAt ?? "").localeCompare(
        String(a.startDate ?? a.createdAt ?? ""),
      ),
    );
    if (featured) {
      const featuredId = idOf(featured);
      const idx = standingsCandidates.findIndex(
        (t) => idOf(t) === featuredId,
      );
      if (idx > 1) {
        const [f] = standingsCandidates.splice(idx, 1);
        standingsCandidates.splice(1, 0, f);
      }
    }
    for (const candidate of standingsCandidates) {
      const rows = await computeStandings(db, idOf(candidate));
      const hasData =
        rows.length > 1 ||
        rows.some((row) => (row.played ?? 0) > 0 || (row.points ?? 0) > 0);
      if (hasData) {
        standingsPreview = rows.slice(0, 5);
        break;
      }
      if (standingsPreview.length === 0) standingsPreview = rows.slice(0, 5);
    }

    const latestAnnouncements = await getPublishedAnnouncements(db, 3);

    return res.status(200).json({
      featuredTournament: featured ? publicTournament(featured) : null,
      upcomingMatches,
      latestResults,
      topTeams: standingsPreview.slice(0, 5),
      standingsPreview,
      latestAnnouncements,
    });
  } catch (error) {
    console.error("[public home] failed:", error);
    return res.status(500).json({ code: "SERVER_ERROR" });
  }
});

// ---------------------------------------------------------------------------
// 8c. Phase 6 — Core API: teams, players, tournaments (authenticated).
//
// Route order for every endpoint below:
//   verifyJWT (401 without a valid access token)
//   -> requireRole (loads the FRESH user: 401 user gone, 403
//      ACCOUNT_NOT_ACTIVE, 403 FORBIDDEN; it also answers
//      503 DB_NOT_CONFIGURED when MONGODB_URI is not set, because the
//      fresh user cannot be loaded without a database)
//   -> ownership checks inside the handler (403 FORBIDDEN)
//   -> zod body validation (400 VALIDATION_ERROR with issues)
// Every successful mutation writes an activity_logs entry via
// logActivity(). Ids are tolerated as string or ObjectId everywhere,
// reusing the Phase 5 helpers (findDocById / sameId / idOf).
// ---------------------------------------------------------------------------

/** Write one activity_logs entry. Details must never carry sensitive data. */
async function logActivity(
  db,
  req,
  { action, targetType, targetId, details = {} },
) {
  const roles = req.user?.roles ?? ["player"];
  const actorRole =
    ["admin", "captain", "moderator", "player"].find((role) =>
      roles.includes(role),
    ) ?? "player";
  await db.collection("activity_logs").insertOne({
    actorId: req.user?.userId ?? null,
    actorRole,
    action,
    targetType,
    targetId: targetId != null ? String(targetId) : null,
    details,
    createdAt: new Date(),
  });
}

/** [stringId, ObjectId?] candidates for querying an id-keyed field. */
function idCandidates(id) {
  const asString = String(id);
  const candidates = [asString];
  if (ObjectId.isValid(asString)) candidates.push(new ObjectId(asString));
  return candidates;
}

/** Validate req.body with a zod schema; on failure answer
 *  400 { code: "VALIDATION_ERROR", issues } and return null. */
function validateBody(schema, req, res) {
  const parsed = schema.safeParse(req.body ?? {});
  if (!parsed.success) {
    res.status(400).json({
      code: "VALIDATION_ERROR",
      issues: parsed.error.issues,
    });
    return null;
  }
  return parsed.data;
}

const urlOrEmptySchema = z
  .string()
  .trim()
  .refine(
    (value) => {
      if (value === "") return true;
      try {
        new URL(value);
        return true;
      } catch {
        return false;
      }
    },
    { message: "Must be a valid URL or an empty string." },
  );

function nullIfEmpty(value) {
  return value == null || value === "" ? null : value;
}

/** The fresh caller as a user-shaped object for the ownership helpers. */
function freshActor(req) {
  return {
    _id: req.user.userId,
    id: req.user.userId,
    roles: req.user.roles ?? ["player"],
    teamId: req.user.teamId ?? null,
    status: req.user.status ?? "active",
  };
}

function isAdmin(req) {
  return (req.user.roles ?? []).includes("admin");
}

const ALL_ROLES = ["admin", "captain", "moderator", "player"];

// --- Pack 19: team payment constants ---------------------------------------

/** Team payment amounts are whole taka, 0..100000 (Pack 19, section 8m). */
const PAYMENT_AMOUNT_MAX = 100000;

// --- Phase 6 shaping helpers -------------------------------------------------

function shapeSquadUser(
  user,
  { includeContact = false, includePhone = false } = {},
) {
  const shaped = {
    id: String(user._id),
    name: user.name ?? null,
    image: user.image ?? null,
    position: user.position ?? null,
    nickname: user.nickname ?? null,
    battingStyle: user.battingStyle ?? null,
    bowlingStyle: user.bowlingStyle ?? null,
    jerseyNumber: user.jerseyNumber ?? null,
    category: user.category ?? null,
    roles: user.roles ?? ["player"],
    status: user.status ?? "active",
  };
  // Email/phoneNumber leave the server in Phase 6 responses ONLY for
  // squad views requested by an admin (see GET /teams/:id). Phone alone
  // (never email) is also shared with the team's own captain and members
  // so teammates can contact each other (includePhone, same endpoint).
  if (includeContact) {
    shaped.email = user.email ?? null;
    shaped.phoneNumber = user.phoneNumber ?? null;
  } else if (includePhone) {
    shaped.phoneNumber = user.phoneNumber ?? null;
  }
  return shaped;
}

async function countTeamPlayers(db, teamId) {
  return db
    .collection("user")
    .countDocuments({ teamId: { $in: idCandidates(teamId) } });
}

async function shapeTeam(db, team) {
  const teamId = idOf(team);
  return {
    id: teamId,
    name: team.name ?? null,
    logoUrl: team.logoUrl ?? null,
    description: team.description ?? null,
    captainId: team.captainId != null ? String(team.captainId) : null,
    captainName: await publicUserName(db, team.captainId),
    // Modification Round 2: "captain" for captain self-service teams,
    // "admin" for admin-created ones (null on pre-round documents).
    origin: team.origin ?? null,
    status: team.status ?? null,
    playerCount: await countTeamPlayers(db, teamId),
    createdAt: team.createdAt ?? null,
  };
}

async function findTeamByName(db, name) {
  const needle = String(name).trim().toLowerCase();
  const teams = await db.collection("teams").find({}).toArray();
  return (
    teams.find(
      (t) =>
        String(t.name ?? "")
          .trim()
          .toLowerCase() === needle,
    ) ?? null
  );
}

// --- Shared team-membership mechanics ----------------------------------------
//
// The single implementation of "player joins / leaves a team", used by
// the Phase 6 squad endpoints AND the Phase 8 admin team assignment
// (PATCH /admin/users/:id/team) so both paths behave identically:
// the membership HISTORY is closed, never deleted, and the user's
// teamId is the live pointer. Callers do their own permission checks
// and activity logging (the action name differs per caller).

/** Close the player's open membership row in a team, if one exists. */
async function closeOpenMembership(
  db,
  playerId,
  teamId,
  { removedBy, reason, now },
) {
  await db.collection("team_memberships").updateOne(
    {
      playerId: String(playerId),
      teamId: { $in: idCandidates(teamId) },
      leftAt: null,
    },
    { $set: { leftAt: now, removedBy, reason } },
  );
}

/** Open a fresh membership row for a player joining a team. */
async function openMembership(db, playerId, teamId, now) {
  await db.collection("team_memberships").insertOne({
    playerId: String(playerId),
    teamId: String(teamId),
    joinedAt: now,
    leftAt: null,
    removedBy: null,
    reason: null,
  });
}

/**
 * Move a player INTO a team: an open membership in a DIFFERENT team is
 * closed first with reason "switched" (the admin switch), then the
 * user's teamId is updated and a new membership row is opened.
 * Returns { fromTeamId } — the team switched away from, or null when
 * the player was free (or already in this team).
 */
async function movePlayerToTeam(db, player, teamId, { removedBy, now }) {
  const targetTeamId = String(teamId);
  const currentTeamId = player.teamId != null ? String(player.teamId) : null;
  const fromTeamId =
    currentTeamId != null && currentTeamId !== targetTeamId
      ? currentTeamId
      : null;
  if (fromTeamId != null) {
    await closeOpenMembership(db, player._id, fromTeamId, {
      removedBy,
      reason: "switched",
      now,
    });
  }
  await db
    .collection("user")
    .updateOne({ _id: player._id }, { $set: { teamId: targetTeamId } });
  await openMembership(db, player._id, targetTeamId, now);
  return { fromTeamId };
}

/**
 * Remove a player from their current team: teamId cleared, the open
 * membership closed with reason "removed". Returns { fromTeamId }
 * (null when the player was already free — a no-op).
 */
async function removePlayerFromCurrentTeam(db, player, { removedBy, now }) {
  const fromTeamId = player.teamId != null ? String(player.teamId) : null;
  if (fromTeamId == null) return { fromTeamId: null };
  await db
    .collection("user")
    .updateOne({ _id: player._id }, { $set: { teamId: null } });
  await closeOpenMembership(db, player._id, fromTeamId, {
    removedBy,
    reason: "removed",
    now,
  });
  return { fromTeamId };
}

// --- Teams -------------------------------------------------------------------

const createTeamSchema = z.object({
  name: z.string().trim().min(1),
  logoUrl: urlOrEmptySchema.optional(),
  description: z.string().trim().optional(),
  captainId: z.string().trim().min(1),
  status: z.enum(["pending", "approved"]).default("pending"),
});

/**
 * Modification Round 2 — a captain creating his OWN team sends only
 * name/logo/description: captainId is always the caller and the
 * status is always "pending" (an admin decides). Any captainId or
 * status in the body is ignored (zod strips unknown keys).
 */
const captainCreateTeamSchema = z.object({
  name: z.string().trim().min(1),
  logoUrl: urlOrEmptySchema.optional(),
  description: z.string().trim().optional(),
});

const adminPatchTeamSchema = z
  .object({
    name: z.string().trim().min(1).optional(),
    description: z.string().trim().optional(),
    logoUrl: urlOrEmptySchema.optional(),
    captainId: z.string().trim().min(1).optional(),
  })
  .refine((data) => Object.keys(data).length > 0, {
    message: "At least one field is required.",
  });

const captainPatchTeamSchema = z
  .object({
    description: z.string().trim().optional(),
    logoUrl: urlOrEmptySchema.optional(),
  })
  .refine((data) => Object.keys(data).length > 0, {
    message: "At least one field is required.",
  });

// Fields a captain may NEVER patch on their own team (admin-only).
const CAPTAIN_FORBIDDEN_TEAM_FIELDS = ["name", "captainId", "status"];

const teamStatusSchema = z.object({
  status: z.enum(["approved", "rejected", "suspended", "active", "pending"]),
});

const addPlayerSchema = z.object({
  playerId: z.string().trim().min(1),
});

/**
 * GET /teams — any authenticated active user. All teams are listed for
 * every role (squads are semi-public inside the platform); filters
 * ?q= (name), ?status=, ?captainId=.
 */
app.get("/teams", verifyJWT, requireRole(...ALL_ROLES), async (req, res) => {
  try {
    const db = await getDb();
    let teams = await db.collection("teams").find({}).toArray();
    const { q, status, captainId } = req.query;
    if (q) {
      const needle = String(q).toLowerCase();
      teams = teams.filter((t) =>
        String(t.name ?? "")
          .toLowerCase()
          .includes(needle),
      );
    }
    if (status) teams = teams.filter((t) => t.status === status);
    if (captainId) teams = teams.filter((t) => sameId(t.captainId, captainId));
    teams.sort((a, b) =>
      String(a.name ?? "").localeCompare(String(b.name ?? "")),
    );
    const shaped = [];
    for (const team of teams) shaped.push(await shapeTeam(db, team));
    return res.status(200).json({ teams: shaped });
  } catch (error) {
    console.error("[teams list] failed:", error);
    return res
      .status(500)
      .json({ code: "SERVER_ERROR", message: "Could not list teams." });
  }
});

/** GET /teams/:id — team + squad + captain + membership history count. */
app.get(
  "/teams/:id",
  verifyJWT,
  requireRole(...ALL_ROLES),
  async (req, res) => {
    try {
      const db = await getDb();
      const team = await findDocById(db.collection("teams"), req.params.id);
      if (!team) return res.status(404).json({ code: "NOT_FOUND" });
      const teamId = idOf(team);
      const includeContact = isAdmin(req);
      // The team's own captain and members also receive phone numbers
      // (not emails) so teammates can contact each other.
      const viewerId = idOf(req.user);
      const viewerIsMember =
        !!viewerId &&
        (String(team.captainId ?? "") === viewerId ||
          idCandidates(teamId)
            .map(String)
            .includes(String(req.user.teamId ?? "")));
      const includePhone = includeContact || viewerIsMember;

      const squadDocs = await db
        .collection("user")
        .find({ teamId: { $in: idCandidates(teamId) } })
        .toArray();
      squadDocs.sort((a, b) =>
        String(a.name ?? "").localeCompare(String(b.name ?? "")),
      );
      const captainDoc = team.captainId
        ? await findUserById(db, team.captainId)
        : null;
      const membershipHistoryCount = await db
        .collection("team_memberships")
        .countDocuments({ teamId: { $in: idCandidates(teamId) } });

      // Pack 19 — team payment privacy. A member's amountPaid is
      // visible ONLY to an admin, this team's captain, or that member
      // themself; for everyone else the field is omitted entirely
      // (never null/0, so its absence leaks nothing). Membership for
      // payments = user.teamId is this team OR the viewer is the
      // team's captainId (the captain counts as a member even if his
      // own teamId lags, like teamMemberIds in section 8j).
      const viewerUserId = String(req.user.userId);
      const viewerIsTeamCaptain = sameId(team.captainId, viewerUserId);
      const viewerIsTeamMember =
        viewerIsTeamCaptain || sameId(req.user.teamId, teamId);
      const canSeeAllPayments = includeContact || viewerIsTeamCaptain;
      let paymentMap = new Map();
      let pendingPaymentRequests = null;
      let myPayment = null;
      if (canSeeAllPayments || viewerIsTeamMember) {
        paymentMap = await loadTeamPaymentMap(db, teamId);
      }
      if (canSeeAllPayments) {
        pendingPaymentRequests = await shapePaymentRequests(
          db,
          await loadPendingPaymentRequests(db, teamId),
          paymentMap,
        );
      }
      if (viewerIsTeamMember) {
        const myPending = await db.collection("payment_requests").findOne({
          teamId: { $in: idCandidates(teamId) },
          playerId: { $in: idCandidates(viewerUserId) },
          status: "pending",
        });
        myPayment = {
          amountPaid: paymentMap.get(viewerUserId) ?? 0,
          pendingRequest: myPending
            ? {
                id: idOf(myPending),
                amount: myPending.amount ?? 0,
                createdAt: myPending.createdAt ?? null,
              }
            : null,
        };
      }
      const withAmountPaid = (shaped, userDoc) => {
        if (canSeeAllPayments || sameId(userDoc._id, viewerUserId)) {
          shaped.amountPaid = paymentMap.get(String(userDoc._id)) ?? 0;
        }
        return shaped;
      };

      return res.status(200).json({
        team: {
          ...(await shapeTeam(db, team)),
          updatedAt: team.updatedAt ?? null,
        },
        squad: squadDocs.map((u) =>
          withAmountPaid(
            shapeSquadUser(u, { includeContact, includePhone }),
            u,
          ),
        ),
        captain: captainDoc
          ? withAmountPaid(
              shapeSquadUser(captainDoc, { includeContact, includePhone }),
              captainDoc,
            )
          : null,
        membershipHistoryCount,
        // Pack 19: present only for the viewers described above.
        ...(myPayment ? { myPayment } : {}),
        ...(pendingPaymentRequests
          ? {
              pendingPaymentRequests,
              pendingPaymentRequestCount: pendingPaymentRequests.length,
            }
          : {}),
      });
    } catch (error) {
      console.error("[team details] failed:", error);
      return res
        .status(500)
        .json({ code: "SERVER_ERROR", message: "Could not load team." });
    }
  },
);

/**
 * POST /teams — admin OR captain, with different semantics per role.
 *
 * Admin (unchanged Phase 6 behaviour): creates a team for the given
 * captainId with the requested status. NOTE: assigning a captainId
 * here does NOT grant that user the "captain" role — role granting
 * is a separate Phase 8 admin action (PATCH /users/:id/roles).
 *
 * Captain (Modification Round 2): creates his OWN team — captainId
 * is forced to the caller and the status is always "pending"; every
 * active admin is notified (type "team_created") and an admin then
 * approves or rejects via PATCH /teams/:id/status. A captain who
 * already leads a pending/approved/active/suspended team gets
 * 409 CAPTAIN_HAS_TEAM (a rejected team does not block a new one).
 */
app.post(
  "/teams",
  verifyJWT,
  requireRole("admin", "captain"),
  async (req, res) => {
    // Branch on intent, not on the admin role alone: the admin flow
    // names a captainId, a captain creating his OWN team never sends
    // one. A user holding BOTH admin and captain roles must still
    // reach the captain flow from the captain form (which sends no
    // captainId) — checking isAdmin alone sent such users into the
    // admin schema and failed them with a captainId 400.
    const captainIdProvided =
      typeof req.body?.captainId === "string" &&
      req.body.captainId.trim() !== "";
    const captainSelfCreate =
      (req.user.roles ?? []).includes("captain") && !captainIdProvided;
    if (captainSelfCreate) {
      const data = validateBody(captainCreateTeamSchema, req, res);
      if (!data) return;
      try {
        const db = await getDb();
        const myTeams = await findCaptainTeams(db, req.user.userId);
        const blocking = myTeams.find((t) =>
          ["pending", "approved", "active", "suspended"].includes(
            t.status ?? "",
          ),
        );
        if (blocking) {
          return res.status(409).json({
            code: "CAPTAIN_HAS_TEAM",
            message:
              "You already lead a team that is pending or active — an admin must reject or remove it before you create another.",
          });
        }
        const duplicate = await findTeamByName(db, data.name);
        if (duplicate) {
          return res.status(409).json({
            code: "TEAM_NAME_TAKEN",
            message: "A team with this name already exists.",
          });
        }
        const captain = await findUserById(db, req.user.userId);
        const now = new Date();
        const doc = {
          name: data.name,
          logoUrl: nullIfEmpty(data.logoUrl),
          description: data.description ?? null,
          captainId: req.user.userId,
          status: "pending",
          origin: "captain",
          createdBy: req.user.userId,
          createdAt: now,
          updatedAt: now,
        };
        const result = await db.collection("teams").insertOne(doc);
        const created = { ...doc, _id: result.insertedId };
        const teamId = idOf(created);
        await logActivity(db, req, {
          action: "team_created",
          targetType: "team",
          targetId: created._id,
          details: {
            name: doc.name,
            captainId: doc.captainId,
            status: doc.status,
            origin: "captain",
          },
        });
        // Modification Round 2: every active admin hears a captain
        // created a team and it awaits a decision.
        await notifyAdmins(
          db,
          "team_created",
          {
            teamId,
            teamName: doc.name,
            captainName: captain?.name ?? null,
          },
          "/admin/approvals",
          { relatedType: "team", relatedId: teamId },
        );
        return res.status(201).json({ team: await shapeTeam(db, created) });
      } catch (error) {
        console.error("[team create:captain] failed:", error);
        return res.status(500).json({
          code: "SERVER_ERROR",
          message: "Could not create team.",
        });
      }
    }

    // Admin flow: only a true admin may create a team for a captain.
    if (!isAdmin(req)) {
      return res.status(403).json({
        code: "FORBIDDEN",
        message: "Only an admin can create a team for another captain.",
      });
    }

    const data = validateBody(createTeamSchema, req, res);
    if (!data) return;
    try {
      const db = await getDb();
      const captain = await findUserById(db, data.captainId);
      if (!captain) {
        return res.status(400).json({
          code: "CAPTAIN_NOT_FOUND",
          message: "captainId does not match an existing user.",
        });
      }
      const duplicate = await findTeamByName(db, data.name);
      if (duplicate) {
        return res.status(409).json({
          code: "TEAM_NAME_TAKEN",
          message: "A team with this name already exists.",
        });
      }
      const now = new Date();
      const doc = {
        name: data.name,
        logoUrl: nullIfEmpty(data.logoUrl),
        description: data.description ?? null,
        captainId: String(captain._id),
        status: data.status,
        origin: "admin",
        createdBy: req.user.userId,
        createdAt: now,
        updatedAt: now,
      };
      const result = await db.collection("teams").insertOne(doc);
      const created = { ...doc, _id: result.insertedId };
      await logActivity(db, req, {
        action: "team_created",
        targetType: "team",
        targetId: created._id,
        details: {
          name: doc.name,
          captainId: doc.captainId,
          status: doc.status,
        },
      });
      return res.status(201).json({ team: await shapeTeam(db, created) });
    } catch (error) {
      console.error("[team create] failed:", error);
      return res
        .status(500)
        .json({ code: "SERVER_ERROR", message: "Could not create team." });
    }
  },
);

/**
 * PATCH /teams/:id — admin OR the team's captain. Field-level rule:
 * a captain may patch ONLY description and logoUrl; sending any other
 * field is a 403 FORBIDDEN_FIELD (never silently ignored). An admin
 * may patch name (unique), description, logoUrl and captainId.
 */
app.patch(
  "/teams/:id",
  verifyJWT,
  requireRole("admin", "captain"),
  async (req, res) => {
    try {
      const db = await getDb();
      const team = await findDocById(db.collection("teams"), req.params.id);
      if (!team) return res.status(404).json({ code: "NOT_FOUND" });
      if (!userOwnsTeam(freshActor(req), team)) {
        return res.status(403).json({
          code: "FORBIDDEN",
          message: "You can only edit your own team.",
        });
      }

      let updates = {};
      if (isAdmin(req)) {
        const data = validateBody(adminPatchTeamSchema, req, res);
        if (!data) return;
        if (data.name !== undefined) {
          const duplicate = await findTeamByName(db, data.name);
          if (duplicate && !sameId(duplicate._id, team._id)) {
            return res.status(409).json({
              code: "TEAM_NAME_TAKEN",
              message: "A team with this name already exists.",
            });
          }
          updates.name = data.name;
        }
        if (data.description !== undefined)
          updates.description = data.description;
        if (data.logoUrl !== undefined)
          updates.logoUrl = nullIfEmpty(data.logoUrl);
        if (data.captainId !== undefined) {
          const captain = await findUserById(db, data.captainId);
          if (!captain) {
            return res.status(400).json({
              code: "CAPTAIN_NOT_FOUND",
              message: "captainId does not match an existing user.",
            });
          }
          updates.captainId = String(captain._id);
        }
      } else {
        const sentFields = Object.keys(req.body ?? {});
        const forbidden = sentFields.filter(
          (field) => !["description", "logoUrl"].includes(field),
        );
        if (forbidden.length) {
          return res.status(403).json({
            code: "FORBIDDEN_FIELD",
            message:
              "Captains may only edit description and logoUrl on their team.",
            fields: forbidden,
          });
        }
        const data = validateBody(captainPatchTeamSchema, req, res);
        if (!data) return;
        if (data.description !== undefined)
          updates.description = data.description;
        if (data.logoUrl !== undefined)
          updates.logoUrl = nullIfEmpty(data.logoUrl);
      }

      updates.updatedAt = new Date();
      await db
        .collection("teams")
        .updateOne({ _id: team._id }, { $set: updates });
      const updated = await findDocById(db.collection("teams"), team._id);
      await logActivity(db, req, {
        action: "team_updated",
        targetType: "team",
        targetId: team._id,
        details: {
          fields: Object.keys(updates).filter((f) => f !== "updatedAt"),
        },
      });
      return res.status(200).json({ team: await shapeTeam(db, updated) });
    } catch (error) {
      console.error("[team update] failed:", error);
      return res
        .status(500)
        .json({ code: "SERVER_ERROR", message: "Could not update team." });
    }
  },
);

/** PATCH /teams/:id/status — admin only. */
app.patch(
  "/teams/:id/status",
  verifyJWT,
  requireRole("admin"),
  async (req, res) => {
    const data = validateBody(teamStatusSchema, req, res);
    if (!data) return;
    try {
      const db = await getDb();
      const team = await findDocById(db.collection("teams"), req.params.id);
      if (!team) return res.status(404).json({ code: "NOT_FOUND" });
      const from = team.status ?? null;
      await db
        .collection("teams")
        .updateOne(
          { _id: team._id },
          { $set: { status: data.status, updatedAt: new Date() } },
        );
      const updated = await findDocById(db.collection("teams"), team._id);
      await logActivity(db, req, {
        action: "team_status_changed",
        targetType: "team",
        targetId: team._id,
        details: { from, to: data.status },
      });
      // Modification Round 2: the captain who created this team
      // hears the admin's decision (pending -> approved/rejected).
      if (
        team.origin === "captain" &&
        from === "pending" &&
        ["approved", "rejected"].includes(data.status) &&
        team.captainId &&
        !sameId(team.captainId, req.user.userId)
      ) {
        await createNotification(
          db,
          team.captainId,
          "team_decision",
          {
            teamId: idOf(team),
            teamName: team.name ?? null,
            decision: data.status,
          },
          "/captain/team",
          { relatedType: "team", relatedId: idOf(team) },
        );
      }
      return res.status(200).json({ team: await shapeTeam(db, updated) });
    } catch (error) {
      console.error("[team status] failed:", error);
      return res.status(500).json({
        code: "SERVER_ERROR",
        message: "Could not change team status.",
      });
    }
  },
);

/**
 * POST /teams/:id/players — add a player to a team (ADMIN ONLY since
 * Modification Round 2; captains use squad requests instead and get
 * 403 SQUAD_APPROVAL_REQUIRED here). THE CORE RULE: only a FREE
 * player can simply be added; if the player is in another team, the
 * admin performs a SWITCH instead (old membership closed with reason
 * "switched", then the player is added here).
 */
app.post(
  "/teams/:id/players",
  verifyJWT,
  requireRole("admin", "captain"),
  async (req, res) => {
    const data = validateBody(addPlayerSchema, req, res);
    if (!data) return;
    try {
      const db = await getDb();
      const team = await findDocById(db.collection("teams"), req.params.id);
      if (!team) return res.status(404).json({ code: "NOT_FOUND" });
      if (!userOwnsTeam(freshActor(req), team)) {
        return res.status(403).json({
          code: "FORBIDDEN",
          message: "You can only manage your own team's squad.",
        });
      }
      // Modification Round 2: direct adds are ADMIN-ONLY now. A
      // captain adds players through squad requests (POST
      // /teams/:id/squad-requests) and an admin approves each one —
      // this endpoint must not be a bypass around that approval.
      if (!isAdmin(req)) {
        return res.status(403).json({
          code: "SQUAD_APPROVAL_REQUIRED",
          message:
            "Captains add players through squad requests — an admin approves each addition.",
        });
      }
      const teamId = idOf(team);

      const player = await findUserById(db, data.playerId);
      if (!player) return res.status(404).json({ code: "NOT_FOUND" });
      if ((player.status ?? "active") !== "active") {
        return res.status(409).json({
          code: "PLAYER_NOT_ACTIVE",
          message: "Only an active player can be added to a team.",
        });
      }
      const playerTeamId = player.teamId ?? null;
      if (playerTeamId != null && sameId(playerTeamId, teamId)) {
        return res.status(409).json({
          code: "ALREADY_IN_TEAM",
          message: "This player is already in this team.",
        });
      }

      const now = new Date();
      let switchedFromTeamId = null;
      if (playerTeamId != null) {
        if (!isAdmin(req)) {
          return res.status(409).json({
            code: "PLAYER_IN_OTHER_TEAM",
            message:
              "This player is already in another team. Only an admin can switch them.",
            currentTeamId: String(playerTeamId),
          });
        }
        // Admin switch: the shared mechanics close the open membership
        // in the old team with reason "switched" before adding here.
        switchedFromTeamId = String(playerTeamId);
      }

      await movePlayerToTeam(db, player, teamId, {
        removedBy: req.user.userId,
        now,
      });
      await logActivity(db, req, {
        action: switchedFromTeamId ? "player_switched" : "player_added",
        targetType: "team",
        targetId: teamId,
        details: {
          playerId: String(player._id),
          playerName: player.name ?? null,
          ...(switchedFromTeamId ? { fromTeamId: switchedFromTeamId } : {}),
        },
      });

      // Phase 11: the player hears they joined (or were switched to)
      // this team.
      if (!sameId(player._id, req.user.userId)) {
        await createNotification(
          db,
          player._id,
          switchedFromTeamId ? "team_switched" : "team_joined",
          { teamName: team.name ?? null },
          "/player/team",
          { relatedType: "team", relatedId: teamId },
        );
      }
      const updatedPlayer = { ...player, teamId };
      return res.status(200).json({
        player: shapeSquadUser(updatedPlayer, {
          includeContact: isAdmin(req),
        }),
        teamId,
      });
    } catch (error) {
      console.error("[team add player] failed:", error);
      return res.status(500).json({
        code: "SERVER_ERROR",
        message: "Could not add player to team.",
      });
    }
  },
);

/**
 * DELETE /teams/:id/players/:playerId — remove a player from a team
 * (admin OR owning captain). The membership history is closed, never
 * deleted.
 */
app.delete(
  "/teams/:id/players/:playerId",
  verifyJWT,
  requireRole("admin", "captain"),
  async (req, res) => {
    try {
      const db = await getDb();
      const team = await findDocById(db.collection("teams"), req.params.id);
      if (!team) return res.status(404).json({ code: "NOT_FOUND" });
      if (!userOwnsTeam(freshActor(req), team)) {
        return res.status(403).json({
          code: "FORBIDDEN",
          message: "You can only manage your own team's squad.",
        });
      }
      const teamId = idOf(team);

      const player = await findUserById(db, req.params.playerId);
      if (!player) return res.status(404).json({ code: "NOT_FOUND" });
      if (!sameId(player.teamId, teamId)) {
        return res.status(409).json({
          code: "NOT_IN_TEAM",
          message: "This player is not currently in this team.",
        });
      }

      const now = new Date();
      await db
        .collection("user")
        .updateOne({ _id: player._id }, { $set: { teamId: null } });
      await closeOpenMembership(db, player._id, teamId, {
        removedBy: req.user.userId,
        reason: "removed",
        now,
      });
      await logActivity(db, req, {
        action: "player_removed",
        targetType: "team",
        targetId: teamId,
        details: {
          playerId: String(player._id),
          playerName: player.name ?? null,
        },
      });
      // Phase 11: the removed player hears they left the team.
      if (!sameId(player._id, req.user.userId)) {
        await createNotification(
          db,
          player._id,
          "team_removed",
          { teamName: team.name ?? null },
          "/player/team",
          { relatedType: "team", relatedId: teamId },
        );
      }
      return res.status(200).json({ ok: true });
    } catch (error) {
      console.error("[team remove player] failed:", error);
      return res.status(500).json({
        code: "SERVER_ERROR",
        message: "Could not remove player from team.",
      });
    }
  },
);

/** GET /teams/:id/memberships — full membership history (admin OR owning captain), newest first. */
app.get(
  "/teams/:id/memberships",
  verifyJWT,
  requireRole("admin", "captain"),
  async (req, res) => {
    try {
      const db = await getDb();
      const team = await findDocById(db.collection("teams"), req.params.id);
      if (!team) return res.status(404).json({ code: "NOT_FOUND" });
      if (!userOwnsTeam(freshActor(req), team)) {
        return res.status(403).json({
          code: "FORBIDDEN",
          message: "You can only view your own team's membership history.",
        });
      }
      const teamId = idOf(team);
      const docs = await db
        .collection("team_memberships")
        .find({ teamId: { $in: idCandidates(teamId) } })
        .toArray();
      docs.sort((a, b) =>
        String(b.joinedAt ?? "").localeCompare(String(a.joinedAt ?? "")),
      );
      const memberships = [];
      for (const doc of docs) {
        const player = doc.playerId
          ? await findUserById(db, doc.playerId)
          : null;
        memberships.push({
          id: idOf(doc),
          playerId: doc.playerId != null ? String(doc.playerId) : null,
          playerName: player?.name ?? null,
          teamId,
          joinedAt: doc.joinedAt ?? null,
          leftAt: doc.leftAt ?? null,
          removedBy: doc.removedBy ?? null,
          reason: doc.reason ?? null,
        });
      }
      return res.status(200).json({ memberships });
    } catch (error) {
      console.error("[team memberships] failed:", error);
      return res.status(500).json({
        code: "SERVER_ERROR",
        message: "Could not load membership history.",
      });
    }
  },
);

// --- Squad requests (Modification Round 2) ------------------------------------
//
// The captain -> admin approval flow for squad additions. A captain
// REQUESTS a free player for his approved/active team; the request
// sits in `squad_requests` as "pending" (the player shows DISABLED
// in the captain's list and is NOT a member yet). An admin approves
// or rejects from the review queue; approving performs the actual
// membership add through the SAME shared mechanics as the direct
// admin add (movePlayerToTeam: team_memberships row + user.teamId),
// and the player gets the existing "team_joined" notification.
// Cancelling a pending request hard-deletes it (decided requests
// are kept forever as the audit trail).

const squadRequestDecisionSchema = z.object({
  decision: z.enum(["approved", "rejected"]),
});

async function shapeSquadRequest(
  db,
  doc,
  { includeContact = false, includeTeam = false } = {},
) {
  const player = doc.playerId ? await findUserById(db, doc.playerId) : null;
  const shaped = {
    id: idOf(doc),
    teamId: doc.teamId != null ? String(doc.teamId) : null,
    playerId: doc.playerId != null ? String(doc.playerId) : null,
    player: player ? shapeSquadUser(player, { includeContact }) : null,
    status: doc.status ?? "pending",
    requestedBy: doc.requestedBy != null ? String(doc.requestedBy) : null,
    decidedBy: doc.decidedBy != null ? String(doc.decidedBy) : null,
    decidedAt: doc.decidedAt ?? null,
    createdAt: doc.createdAt ?? null,
  };
  if (includeTeam) {
    const team = doc.teamId
      ? await findDocById(db.collection("teams"), doc.teamId)
      : null;
    shaped.teamName = team?.name ?? null;
    shaped.captainId = team?.captainId != null ? String(team.captainId) : null;
    shaped.captainName = team ? await publicUserName(db, team.captainId) : null;
  }
  return shaped;
}

// --- Squad category rules (Category Pick) ----------------------------------
//
// Players may carry a `category` (a single letter "A"–"J", assigned
// by an admin; null/missing = uncategorized). A captain may hold at
// most `categoryPickLimit` players from any ONE category — the limit
// is an admin setting stored as one doc in `app_settings`
// ({ key: "squad_rules", categoryPickLimit: 1 | 2 }, default 2 when
// the doc is missing). The quota is PER TEAM: one captain filling a
// category never blocks another captain. Enforcement rides on the
// squad-request flow (request create + admin approval); an admin's
// direct add/switch stays an override and is never blocked.

const CATEGORY_PATTERN = /^[A-J]$/;

/** A stored category value → "A"–"J" or null (anything else = none). */
function normalizePlayerCategory(value) {
  if (value == null) return null;
  const c = String(value).trim().toUpperCase();
  return CATEGORY_PATTERN.test(c) ? c : null;
}

/** The configured per-category pick limit (default 2). */
async function loadCategoryPickLimit(db) {
  const doc = await db
    .collection("app_settings")
    .findOne({ key: "squad_rules" });
  return doc?.categoryPickLimit === 1 ? 1 : 2;
}

/**
 * How many of a team's picks already sit in `category`: current
 * members (user.teamId) plus — when includePending — the players of
 * the team's PENDING squad requests.
 */
async function countTeamCategoryPicks(
  db,
  teamId,
  category,
  { includePending = false } = {},
) {
  const members = await db
    .collection("user")
    .find({ teamId: { $in: idCandidates(teamId) } })
    .toArray();
  let count = members.filter(
    (u) => normalizePlayerCategory(u.category) === category,
  ).length;
  if (includePending) {
    const pending = await db
      .collection("squad_requests")
      .find({
        teamId: { $in: idCandidates(teamId) },
        status: "pending",
      })
      .toArray();
    for (const request of pending) {
      const pendingPlayer = await findUserById(db, request.playerId);
      if (
        pendingPlayer &&
        normalizePlayerCategory(pendingPlayer.category) === category
      ) {
        count += 1;
      }
    }
  }
  return count;
}

/** GET /squad-rules — the category pick limit, for any signed-in role
 *  (the captain's squad page needs it to render quotas). */
app.get(
  "/squad-rules",
  verifyJWT,
  requireRole(...ALL_ROLES),
  async (req, res) => {
    try {
      const db = await getDb();
      return res
        .status(200)
        .json({ categoryPickLimit: await loadCategoryPickLimit(db) });
    } catch (error) {
      console.error("[squad rules read] failed:", error);
      return res.status(500).json({
        code: "SERVER_ERROR",
        message: "Could not load the squad rules.",
      });
    }
  },
);

/** GET /admin/squad-rules — the admin view of the same setting. */
app.get(
  "/admin/squad-rules",
  verifyJWT,
  requireRole("admin"),
  async (req, res) => {
    try {
      const db = await getDb();
      return res
        .status(200)
        .json({ categoryPickLimit: await loadCategoryPickLimit(db) });
    } catch (error) {
      console.error("[admin squad rules read] failed:", error);
      return res.status(500).json({
        code: "SERVER_ERROR",
        message: "Could not load the squad rules.",
      });
    }
  },
);

const patchSquadRulesSchema = z.object({
  categoryPickLimit: z.union([z.literal(1), z.literal(2)]),
});

/** PATCH /admin/squad-rules — set how many players a captain may
 *  take from one category (1 or 2). Upserts the app_settings doc. */
app.patch(
  "/admin/squad-rules",
  verifyJWT,
  requireRole("admin"),
  async (req, res) => {
    const data = validateBody(patchSquadRulesSchema, req, res);
    if (!data) return;
    try {
      const db = await getDb();
      await db.collection("app_settings").updateOne(
        { key: "squad_rules" },
        {
          $set: {
            key: "squad_rules",
            categoryPickLimit: data.categoryPickLimit,
            updatedAt: new Date(),
          },
        },
        { upsert: true },
      );
      await logActivity(db, req, {
        action: "squad_rules_updated",
        targetType: "settings",
        targetId: "squad_rules",
        details: { categoryPickLimit: data.categoryPickLimit },
      });
      return res
        .status(200)
        .json({ categoryPickLimit: data.categoryPickLimit });
    } catch (error) {
      console.error("[admin squad rules update] failed:", error);
      return res.status(500).json({
        code: "SERVER_ERROR",
        message: "Could not save the squad rules.",
      });
    }
  },
);

/**
 * POST /teams/:id/squad-requests — the team's captain requests a
 * player. The player must be FREE (the same core rule as the old
 * direct add) and may have only ONE pending request anywhere.
 */
app.post(
  "/teams/:id/squad-requests",
  verifyJWT,
  requireRole("captain"),
  async (req, res) => {
    const data = validateBody(addPlayerSchema, req, res);
    if (!data) return;
    try {
      const db = await getDb();
      const team = await findDocById(db.collection("teams"), req.params.id);
      if (!team) return res.status(404).json({ code: "NOT_FOUND" });
      if (!userOwnsTeam(freshActor(req), team)) {
        return res.status(403).json({
          code: "FORBIDDEN",
          message: "You can only manage your own team's squad.",
        });
      }
      const teamId = idOf(team);
      if (!["approved", "active"].includes(team.status ?? "")) {
        return res.status(409).json({
          code: "TEAM_NOT_APPROVED",
          message:
            "Only an approved/active team can request players — this team is still awaiting an admin decision.",
        });
      }

      const player = await findUserById(db, data.playerId);
      if (!player) return res.status(404).json({ code: "NOT_FOUND" });
      if ((player.status ?? "active") !== "active") {
        return res.status(409).json({
          code: "PLAYER_NOT_ACTIVE",
          message: "Only an active player can be requested for a team.",
        });
      }
      const playerTeamId = player.teamId ?? null;
      if (playerTeamId != null && sameId(playerTeamId, teamId)) {
        return res.status(409).json({
          code: "ALREADY_IN_TEAM",
          message: "This player is already in this team.",
        });
      }
      if (playerTeamId != null) {
        return res.status(409).json({
          code: "PLAYER_IN_OTHER_TEAM",
          message:
            "This player is already in another team. Only an admin can switch them.",
          currentTeamId: String(playerTeamId),
        });
      }

      const pendingForPlayer = await db
        .collection("squad_requests")
        .find({ playerId: String(player._id), status: "pending" })
        .toArray();
      if (pendingForPlayer.some((r) => sameId(r.teamId, teamId))) {
        return res.status(409).json({
          code: "ALREADY_REQUESTED",
          message: "Your request for this player is already pending.",
        });
      }
      if (pendingForPlayer.length > 0) {
        return res.status(409).json({
          code: "PLAYER_REQUEST_PENDING",
          message:
            "Another team already has a pending request for this player.",
        });
      }

      // Category Pick quota: members + this team's pending requests
      // in the player's category may not reach the configured limit.
      // Uncategorized players are never limited.
      const playerCategory = normalizePlayerCategory(player.category);
      if (playerCategory) {
        const limit = await loadCategoryPickLimit(db);
        const used = await countTeamCategoryPicks(db, teamId, playerCategory, {
          includePending: true,
        });
        if (used >= limit) {
          return res.status(409).json({
            code: "CATEGORY_LIMIT_REACHED",
            message: `Your team already has ${limit} player(s) from category ${playerCategory} — the per-category limit set by the admin.`,
            category: playerCategory,
            limit,
          });
        }
      }

      const now = new Date();
      const doc = {
        teamId,
        playerId: String(player._id),
        requestedBy: req.user.userId,
        status: "pending",
        decidedBy: null,
        decidedAt: null,
        createdAt: now,
        updatedAt: now,
      };
      const result = await db.collection("squad_requests").insertOne(doc);
      const created = { ...doc, _id: result.insertedId };
      await logActivity(db, req, {
        action: "squad_request_submitted",
        targetType: "team",
        targetId: teamId,
        details: {
          requestId: idOf(created),
          playerId: String(player._id),
          playerName: player.name ?? null,
        },
      });
      await notifyAdmins(
        db,
        "squad_request_submitted",
        {
          teamId,
          teamName: team.name ?? null,
          playerId: String(player._id),
          playerName: player.name ?? null,
        },
        "/admin/approvals",
        { relatedType: "team", relatedId: teamId },
      );
      return res
        .status(201)
        .json({ request: await shapeSquadRequest(db, created) });
    } catch (error) {
      console.error("[squad request create] failed:", error);
      return res.status(500).json({
        code: "SERVER_ERROR",
        message: "Could not create the squad request.",
      });
    }
  },
);

/** GET /teams/:id/squad-requests — the team's requests (captain owner OR admin), newest first. */
app.get(
  "/teams/:id/squad-requests",
  verifyJWT,
  requireRole("admin", "captain"),
  async (req, res) => {
    try {
      const db = await getDb();
      const team = await findDocById(db.collection("teams"), req.params.id);
      if (!team) return res.status(404).json({ code: "NOT_FOUND" });
      if (!userOwnsTeam(freshActor(req), team)) {
        return res.status(403).json({
          code: "FORBIDDEN",
          message: "You can only view your own team's squad requests.",
        });
      }
      const teamId = idOf(team);
      const docs = sortNewestFirst(
        await db
          .collection("squad_requests")
          .find({ teamId: { $in: idCandidates(teamId) } })
          .toArray(),
        "createdAt",
      );
      const requests = [];
      for (const doc of docs) {
        requests.push(
          await shapeSquadRequest(db, doc, {
            includeContact: isAdmin(req),
          }),
        );
      }
      return res.status(200).json({ requests });
    } catch (error) {
      console.error("[squad request list] failed:", error);
      return res.status(500).json({
        code: "SERVER_ERROR",
        message: "Could not load squad requests.",
      });
    }
  },
);

/**
 * DELETE /teams/:id/squad-requests/:requestId — the captain cancels
 * his own PENDING request (hard delete; decided requests are the
 * audit trail and cannot be cancelled).
 */
app.delete(
  "/teams/:id/squad-requests/:requestId",
  verifyJWT,
  requireRole("captain"),
  async (req, res) => {
    try {
      const db = await getDb();
      const team = await findDocById(db.collection("teams"), req.params.id);
      if (!team) return res.status(404).json({ code: "NOT_FOUND" });
      if (!userOwnsTeam(freshActor(req), team)) {
        return res.status(403).json({
          code: "FORBIDDEN",
          message: "You can only manage your own team's squad.",
        });
      }
      const teamId = idOf(team);
      const request = await findDocById(
        db.collection("squad_requests"),
        req.params.requestId,
      );
      if (!request || !sameId(request.teamId, teamId)) {
        return res.status(404).json({ code: "NOT_FOUND" });
      }
      if (request.status !== "pending") {
        return res.status(409).json({
          code: "REQUEST_NOT_PENDING",
          message: "Only a pending request can be cancelled.",
        });
      }
      await db.collection("squad_requests").deleteOne({ _id: request._id });
      await logActivity(db, req, {
        action: "squad_request_cancelled",
        targetType: "team",
        targetId: teamId,
        details: {
          requestId: idOf(request),
          playerId: request.playerId ?? null,
        },
      });
      return res.status(200).json({ ok: true });
    } catch (error) {
      console.error("[squad request cancel] failed:", error);
      return res.status(500).json({
        code: "SERVER_ERROR",
        message: "Could not cancel the squad request.",
      });
    }
  },
);

/** GET /admin/squad-requests — the admin review queue (?status= filter), newest first. */
app.get(
  "/admin/squad-requests",
  verifyJWT,
  requireRole("admin"),
  async (req, res) => {
    try {
      const db = await getDb();
      let docs = await db.collection("squad_requests").find({}).toArray();
      const { status } = req.query;
      if (status) docs = docs.filter((d) => d.status === status);
      docs = sortNewestFirst(docs, "createdAt");
      const requests = [];
      for (const doc of docs) {
        requests.push(
          await shapeSquadRequest(db, doc, {
            includeContact: true,
            includeTeam: true,
          }),
        );
      }
      return res.status(200).json({ requests });
    } catch (error) {
      console.error("[admin squad requests] failed:", error);
      return res.status(500).json({
        code: "SERVER_ERROR",
        message: "Could not load squad requests.",
      });
    }
  },
);

/**
 * PATCH /admin/squad-requests/:id/decision — admin approves or
 * rejects a pending request. Approving RE-CHECKS that the player is
 * still teamless: if he joined another team meanwhile, the answer
 * is 409 PLAYER_IN_OTHER_TEAM and the request STAYS pending (the
 * admin can then reject it). A successful approval runs the shared
 * membership mechanics, notifies the captain of the decision and
 * the player with the existing "team_joined" notification.
 */
app.patch(
  "/admin/squad-requests/:id/decision",
  verifyJWT,
  requireRole("admin"),
  async (req, res) => {
    const data = validateBody(squadRequestDecisionSchema, req, res);
    if (!data) return;
    try {
      const db = await getDb();
      const request = await findDocById(
        db.collection("squad_requests"),
        req.params.id,
      );
      if (!request) return res.status(404).json({ code: "NOT_FOUND" });
      if (request.status !== "pending") {
        return res.status(409).json({
          code: "ALREADY_DECIDED",
          message: "This squad request has already been decided.",
        });
      }
      const team = await findDocById(db.collection("teams"), request.teamId);
      if (!team) return res.status(404).json({ code: "NOT_FOUND" });
      const player = await findUserById(db, request.playerId);
      if (!player) return res.status(404).json({ code: "NOT_FOUND" });
      const teamId = idOf(team);
      const now = new Date();

      if (data.decision === "approved") {
        const playerTeamId = player.teamId ?? null;
        if (playerTeamId != null && !sameId(playerTeamId, teamId)) {
          return res.status(409).json({
            code: "PLAYER_IN_OTHER_TEAM",
            message:
              "This player has joined another team since the request — the request stays pending; reject it or switch the player from the team page.",
            currentTeamId: String(playerTeamId),
          });
        }
        const alreadyMember = playerTeamId != null;
        // Category Pick quota, re-checked at decision time against
        // APPROVED members only (pending requests of other players
        // do not block an approval). On a full category the answer
        // is 409 and the request STAYS pending, mirroring the
        // PLAYER_IN_OTHER_TEAM re-check above.
        const playerCategory = normalizePlayerCategory(player.category);
        if (playerCategory && !alreadyMember) {
          const limit = await loadCategoryPickLimit(db);
          const memberCount = await countTeamCategoryPicks(
            db,
            teamId,
            playerCategory,
            { includePending: false },
          );
          if (memberCount >= limit) {
            return res.status(409).json({
              code: "CATEGORY_LIMIT_REACHED",
              message: `This team already has ${limit} player(s) from category ${playerCategory} — the request stays pending; reject it or raise the category limit.`,
              category: playerCategory,
              limit,
            });
          }
        }
        if (!alreadyMember) {
          await movePlayerToTeam(db, player, teamId, {
            removedBy: req.user.userId,
            now,
          });
        }
        await db.collection("squad_requests").updateOne(
          { _id: request._id },
          {
            $set: {
              status: "approved",
              decidedBy: req.user.userId,
              decidedAt: now,
              updatedAt: now,
            },
          },
        );
        await logActivity(db, req, {
          action: "player_added",
          targetType: "team",
          targetId: teamId,
          details: {
            playerId: String(player._id),
            playerName: player.name ?? null,
            viaSquadRequest: idOf(request),
          },
        });
        if (team.captainId && !sameId(team.captainId, req.user.userId)) {
          await createNotification(
            db,
            team.captainId,
            "squad_request_decision",
            {
              teamId,
              teamName: team.name ?? null,
              playerName: player.name ?? null,
              decision: "approved",
            },
            "/captain/squad",
            { relatedType: "team", relatedId: teamId },
          );
        }
        if (!alreadyMember && !sameId(player._id, team.captainId)) {
          await createNotification(
            db,
            player._id,
            "team_joined",
            { teamName: team.name ?? null },
            "/player/team",
            { relatedType: "team", relatedId: teamId },
          );
        }
      } else {
        await db.collection("squad_requests").updateOne(
          { _id: request._id },
          {
            $set: {
              status: "rejected",
              decidedBy: req.user.userId,
              decidedAt: now,
              updatedAt: now,
            },
          },
        );
        await logActivity(db, req, {
          action: "squad_request_rejected",
          targetType: "team",
          targetId: teamId,
          details: {
            requestId: idOf(request),
            playerId: String(player._id),
            playerName: player.name ?? null,
          },
        });
        if (team.captainId && !sameId(team.captainId, req.user.userId)) {
          await createNotification(
            db,
            team.captainId,
            "squad_request_decision",
            {
              teamId,
              teamName: team.name ?? null,
              playerName: player.name ?? null,
              decision: "rejected",
            },
            "/captain/squad",
            { relatedType: "team", relatedId: teamId },
          );
        }
      }

      const updated = await findDocById(
        db.collection("squad_requests"),
        request._id,
      );
      return res.status(200).json({
        request: await shapeSquadRequest(db, updated, {
          includeContact: true,
          includeTeam: true,
        }),
      });
    } catch (error) {
      console.error("[squad request decision] failed:", error);
      return res.status(500).json({
        code: "SERVER_ERROR",
        message: "Could not decide the squad request.",
      });
    }
  },
);

// --- Players -----------------------------------------------------------------

function shapePlayer(user, teamMap, { includeEmail = false } = {}) {
  const team = user.teamId != null ? teamMap.get(String(user.teamId)) : null;
  const shaped = {
    id: String(user._id),
    name: user.name ?? null,
    image: user.image ?? null,
    position: user.position ?? null,
    nickname: user.nickname ?? null,
    battingStyle: user.battingStyle ?? null,
    bowlingStyle: user.bowlingStyle ?? null,
    jerseyNumber: user.jerseyNumber ?? null,
    category: user.category ?? null,
    roles: user.roles ?? ["player"],
    teamId: user.teamId ?? null,
    teamName: team?.name ?? null,
    status: user.status ?? "active",
  };
  // Email is exposed ONLY to admin requesters; phoneNumber is NEVER
  // included in Phase 6 player responses.
  if (includeEmail) shaped.email = user.email ?? null;
  return shaped;
}

/**
 * GET /players — any authenticated active user. Filters: ?q= (name),
 * ?teamId=, ?freeOnly=true (teamId null), ?status=. Sorted by name.
 */
app.get("/players", verifyJWT, requireRole(...ALL_ROLES), async (req, res) => {
  try {
    const db = await getDb();
    const teamMap = await loadTeamMap(db);
    let users = await db.collection("user").find({}).toArray();
    const { q, teamId, freeOnly, status } = req.query;
    if (q) {
      const needle = String(q).toLowerCase();
      users = users.filter((u) =>
        String(u.name ?? "")
          .toLowerCase()
          .includes(needle),
      );
    }
    if (teamId) users = users.filter((u) => sameId(u.teamId, teamId));
    if (freeOnly === "true") users = users.filter((u) => u.teamId == null);
    if (status) users = users.filter((u) => (u.status ?? "active") === status);
    users.sort((a, b) =>
      String(a.name ?? "").localeCompare(String(b.name ?? "")),
    );
    const includeEmail = isAdmin(req);
    return res.status(200).json({
      players: users.map((u) => shapePlayer(u, teamMap, { includeEmail })),
    });
  } catch (error) {
    console.error("[players list] failed:", error);
    return res.status(500).json({
      code: "SERVER_ERROR",
      message: "Could not list players.",
    });
  }
});

/** GET /players/:id — player + current team basic info. */
app.get(
  "/players/:id",
  verifyJWT,
  requireRole(...ALL_ROLES),
  async (req, res) => {
    try {
      const db = await getDb();
      const user = await findUserById(db, req.params.id);
      if (!user) return res.status(404).json({ code: "NOT_FOUND" });
      const teamMap = await loadTeamMap(db);
      const teamDoc =
        user.teamId != null
          ? await findDocById(db.collection("teams"), user.teamId)
          : null;
      return res.status(200).json({
        player: {
          ...shapePlayer(user, teamMap, { includeEmail: isAdmin(req) }),
          team: teamDoc
            ? {
                id: idOf(teamDoc),
                name: teamDoc.name ?? null,
                logoUrl: teamDoc.logoUrl ?? null,
                status: teamDoc.status ?? null,
              }
            : null,
        },
      });
    } catch (error) {
      console.error("[player details] failed:", error);
      return res.status(500).json({
        code: "SERVER_ERROR",
        message: "Could not load player.",
      });
    }
  },
);

// --- Tournaments ---------------------------------------------------------------

function shapeAuthTournament(t) {
  return {
    ...publicTournament(t),
    rules: t.rules ?? null,
    entryRequirements: t.entryRequirements ?? null,
    createdAt: t.createdAt ?? null,
    updatedAt: t.updatedAt ?? null,
  };
}

const isoDateSchema = z
  .string()
  .refine((value) => !Number.isNaN(Date.parse(value)), {
    message: "Must be an ISO date string.",
  });

/** Cross-field date consistency for tournament create/patch. Returns
 *  a list of issues in the VALIDATION_ERROR shape (empty = valid). */
function checkTournamentDates(data) {
  const issues = [];
  if (
    data.startDate &&
    data.endDate &&
    Date.parse(data.endDate) < Date.parse(data.startDate)
  ) {
    issues.push({
      path: ["endDate"],
      message: "endDate must be on or after startDate.",
    });
  }
  if (
    data.registrationStart &&
    data.registrationDeadline &&
    Date.parse(data.registrationDeadline) < Date.parse(data.registrationStart)
  ) {
    issues.push({
      path: ["registrationDeadline"],
      message: "registrationDeadline must be on or after registrationStart.",
    });
  }
  return issues;
}

const createTournamentSchema = z.object({
  name: z.string().trim().min(1),
  bannerUrl: urlOrEmptySchema.optional(),
  category: z.string().trim().min(1),
  description: z.string().trim().optional(),
  startDate: isoDateSchema,
  endDate: isoDateSchema,
  registrationStart: isoDateSchema.optional(),
  registrationDeadline: isoDateSchema.optional(),
  maxTeams: z.number().int().positive(),
  format: z.string().trim().optional(),
  entryRequirements: z.string().trim().optional(),
  rules: z.string().trim().optional(),
  status: z.enum(["draft", "published"]).default("draft"),
  applicationsOpen: z.boolean().optional(),
});

const patchTournamentSchema = z
  .object({
    name: z.string().trim().min(1).optional(),
    bannerUrl: urlOrEmptySchema.optional(),
    category: z.string().trim().min(1).optional(),
    description: z.string().trim().optional(),
    startDate: isoDateSchema.optional(),
    endDate: isoDateSchema.optional(),
    registrationStart: isoDateSchema.optional(),
    registrationDeadline: isoDateSchema.optional(),
    maxTeams: z.number().int().positive().optional(),
    format: z.string().trim().optional(),
    entryRequirements: z.string().trim().optional(),
    rules: z.string().trim().optional(),
    applicationsOpen: z.boolean().optional(),
  })
  .refine((data) => Object.keys(data).length > 0, {
    message: "At least one field is required.",
  });

const tournamentStatusSchema = z.object({
  status: z.enum([
    "published",
    "unpublished",
    "registration_open",
    "registration_closed",
    "cancelled",
    "completed",
  ]),
});

// The tournament status machine (approved plan): which targets are
// reachable from each current status. completed/cancelled are terminal.
const TOURNAMENT_TRANSITIONS = {
  draft: ["published", "cancelled"],
  published: ["unpublished", "registration_open", "cancelled"],
  unpublished: ["published", "cancelled"],
  registration_open: ["registration_closed", "cancelled"],
  registration_closed: ["registration_open", "completed", "cancelled"],
  completed: [],
  cancelled: [],
};

/** GET /tournaments — admin sees all statuses; others only the public-visible set. */
app.get(
  "/tournaments",
  verifyJWT,
  requireRole(...ALL_ROLES),
  async (req, res) => {
    try {
      const db = await getDb();
      let tournaments = await db.collection("tournaments").find({}).toArray();
      if (!isAdmin(req)) {
        tournaments = tournaments.filter((t) =>
          VISIBLE_TOURNAMENT_STATUSES.includes(t.status),
        );
      }
      const { status, category, q } = req.query;
      if (status) tournaments = tournaments.filter((t) => t.status === status);
      if (category)
        tournaments = tournaments.filter((t) => t.category === category);
      if (q) {
        const needle = String(q).toLowerCase();
        tournaments = tournaments.filter((t) =>
          String(t.name ?? "")
            .toLowerCase()
            .includes(needle),
        );
      }
      tournaments.sort((a, b) =>
        String(a.startDate ?? "").localeCompare(String(b.startDate ?? "")),
      );
      return res.status(200).json({
        tournaments: tournaments.map(shapeAuthTournament),
      });
    } catch (error) {
      console.error("[tournaments list] failed:", error);
      return res.status(500).json({
        code: "SERVER_ERROR",
        message: "Could not list tournaments.",
      });
    }
  },
);

/** GET /tournaments/:id — non-admins get a 404 for non-visible tournaments. */
app.get(
  "/tournaments/:id",
  verifyJWT,
  requireRole(...ALL_ROLES),
  async (req, res) => {
    try {
      const db = await getDb();
      const tournament = await findDocById(
        db.collection("tournaments"),
        req.params.id,
      );
      if (!tournament) return res.status(404).json({ code: "NOT_FOUND" });
      if (
        !isAdmin(req) &&
        !VISIBLE_TOURNAMENT_STATUSES.includes(tournament.status)
      ) {
        // Do not leak the existence of draft/unpublished tournaments.
        return res.status(404).json({ code: "NOT_FOUND" });
      }
      const tournamentId = idOf(tournament);
      const registrations = await db
        .collection("registrations")
        .find({ tournamentId: { $in: idCandidates(tournamentId) } })
        .toArray();
      const matchesCount = await db.collection("matches").countDocuments({
        tournamentId: { $in: idCandidates(tournamentId) },
      });
      return res.status(200).json({
        tournament: {
          ...shapeAuthTournament(tournament),
          approvedTeamsCount: registrations.filter(
            (r) => r.status === "approved",
          ).length,
          matchesCount,
        },
      });
    } catch (error) {
      console.error("[tournament details] failed:", error);
      return res.status(500).json({
        code: "SERVER_ERROR",
        message: "Could not load tournament.",
      });
    }
  },
);

/** POST /tournaments — admin only. */
app.post("/tournaments", verifyJWT, requireRole("admin"), async (req, res) => {
  const data = validateBody(createTournamentSchema, req, res);
  if (!data) return;
  const dateIssues = checkTournamentDates(data);
  if (dateIssues.length) {
    return res
      .status(400)
      .json({ code: "VALIDATION_ERROR", issues: dateIssues });
  }
  try {
    const db = await getDb();
    const now = new Date();
    const doc = {
      name: data.name,
      bannerUrl: nullIfEmpty(data.bannerUrl),
      category: data.category,
      description: data.description ?? null,
      startDate: data.startDate,
      endDate: data.endDate,
      registrationStart: data.registrationStart ?? null,
      registrationDeadline: data.registrationDeadline ?? null,
      maxTeams: data.maxTeams,
      format: data.format ?? null,
      entryRequirements: data.entryRequirements ?? null,
      rules: data.rules ?? null,
      status: data.status,
      applicationsOpen: data.applicationsOpen ?? false,
      createdBy: req.user.userId,
      createdAt: now,
      updatedAt: now,
    };
    const result = await db.collection("tournaments").insertOne(doc);
    const created = { ...doc, _id: result.insertedId };
    await logActivity(db, req, {
      action: "tournament_created",
      targetType: "tournament",
      targetId: created._id,
      details: { name: doc.name, category: doc.category, status: doc.status },
    });
    return res.status(201).json({ tournament: shapeAuthTournament(created) });
  } catch (error) {
    console.error("[tournament create] failed:", error);
    return res.status(500).json({
      code: "SERVER_ERROR",
      message: "Could not create tournament.",
    });
  }
});

/** PATCH /tournaments/:id — admin only, partial update. */
app.patch(
  "/tournaments/:id",
  verifyJWT,
  requireRole("admin"),
  async (req, res) => {
    const data = validateBody(patchTournamentSchema, req, res);
    if (!data) return;
    try {
      const db = await getDb();
      const tournament = await findDocById(
        db.collection("tournaments"),
        req.params.id,
      );
      if (!tournament) return res.status(404).json({ code: "NOT_FOUND" });
      // Date consistency is checked against the MERGED document, so a
      // patch that only moves startDate past the stored endDate fails.
      const merged = { ...tournament, ...data };
      const dateIssues = checkTournamentDates(merged);
      if (dateIssues.length) {
        return res
          .status(400)
          .json({ code: "VALIDATION_ERROR", issues: dateIssues });
      }
      const updates = { ...data };
      if (updates.bannerUrl !== undefined)
        updates.bannerUrl = nullIfEmpty(updates.bannerUrl);
      updates.updatedAt = new Date();
      await db
        .collection("tournaments")
        .updateOne({ _id: tournament._id }, { $set: updates });
      const updated = await findDocById(
        db.collection("tournaments"),
        tournament._id,
      );
      await logActivity(db, req, {
        action: "tournament_updated",
        targetType: "tournament",
        targetId: tournament._id,
        details: {
          fields: Object.keys(updates).filter((f) => f !== "updatedAt"),
        },
      });
      return res.status(200).json({ tournament: shapeAuthTournament(updated) });
    } catch (error) {
      console.error("[tournament update] failed:", error);
      return res.status(500).json({
        code: "SERVER_ERROR",
        message: "Could not update tournament.",
      });
    }
  },
);

/** PATCH /tournaments/:id/status — admin only, transitions enforced. */
app.patch(
  "/tournaments/:id/status",
  verifyJWT,
  requireRole("admin"),
  async (req, res) => {
    const data = validateBody(tournamentStatusSchema, req, res);
    if (!data) return;
    try {
      const db = await getDb();
      const tournament = await findDocById(
        db.collection("tournaments"),
        req.params.id,
      );
      if (!tournament) return res.status(404).json({ code: "NOT_FOUND" });
      const from = tournament.status ?? "draft";
      const allowed = TOURNAMENT_TRANSITIONS[from] ?? [];
      if (!allowed.includes(data.status)) {
        return res.status(409).json({
          code: "INVALID_TRANSITION",
          message: `A tournament in status "${from}" cannot move to "${data.status}".`,
          from,
          to: data.status,
        });
      }
      await db
        .collection("tournaments")
        .updateOne(
          { _id: tournament._id },
          { $set: { status: data.status, updatedAt: new Date() } },
        );
      const updated = await findDocById(
        db.collection("tournaments"),
        tournament._id,
      );
      await logActivity(db, req, {
        action: "tournament_status_changed",
        targetType: "tournament",
        targetId: tournament._id,
        details: { from, to: data.status },
      });
      return res.status(200).json({ tournament: shapeAuthTournament(updated) });
    } catch (error) {
      console.error("[tournament status] failed:", error);
      return res.status(500).json({
        code: "SERVER_ERROR",
        message: "Could not change tournament status.",
      });
    }
  },
);

/**
 * DELETE /tournaments/:id — admin only. Hard delete is allowed ONLY
 * when no applications and no matches reference the tournament, so
 * history can never be orphaned (409 TOURNAMENT_IN_USE otherwise).
 */
app.delete(
  "/tournaments/:id",
  verifyJWT,
  requireRole("admin"),
  async (req, res) => {
    try {
      const db = await getDb();
      const tournament = await findDocById(
        db.collection("tournaments"),
        req.params.id,
      );
      if (!tournament) return res.status(404).json({ code: "NOT_FOUND" });
      const tournamentId = idOf(tournament);
      const registrationsCount = await db
        .collection("registrations")
        .countDocuments({
          tournamentId: { $in: idCandidates(tournamentId) },
        });
      const matchesCount = await db.collection("matches").countDocuments({
        tournamentId: { $in: idCandidates(tournamentId) },
      });
      if (registrationsCount > 0 || matchesCount > 0) {
        return res.status(409).json({
          code: "TOURNAMENT_IN_USE",
          message:
            "This tournament has applications or matches and cannot be deleted.",
          registrations: registrationsCount,
          matches: matchesCount,
        });
      }
      // Log BEFORE deleting — after deletion the document (and its
      // name) is gone, but the audit entry must survive.
      await logActivity(db, req, {
        action: "tournament_deleted",
        targetType: "tournament",
        targetId: tournamentId,
        details: { name: tournament.name ?? null },
      });
      await db.collection("tournaments").deleteOne({ _id: tournament._id });
      return res.status(200).json({ ok: true });
    } catch (error) {
      console.error("[tournament delete] failed:", error);
      return res.status(500).json({
        code: "SERVER_ERROR",
        message: "Could not delete tournament.",
      });
    }
  },
);

// ---------------------------------------------------------------------------
// 8d. Phase 7 — Tournament APPLICATIONS (Modification Round 3) +
// dashboard aggregates for Captain and Player.
//
// Round 3 replaced the heavy Phase 7/8 REGISTRATION machinery
// (submit-with-note, deadline + capacity gates, cancel, correction
// requests, three-way decisions) with a light APPLY flow, because
// tournaments run only 2-3 times a year:
//   - a captain clicks Apply on a tournament whose admin has opened
//     applications (tournament.applicationsOpen) -> one pending row;
//   - an admin approves or rejects it (PATCH /admin/applications/:id/
//     decision); approval tells the captain to wait for fixtures;
//   - a REJECTED application never blocks re-applying: re-applying
//     creates a fresh pending row and the history is kept.
// The MongoDB collection is STILL named `registrations` — existing
// documents fit the new shape ({ teamId, tournamentId, captainId,
// status }), so no data migration was needed; the rename lives at
// the API/UI level. Legacy rows written by the old flow may carry
// status "correction_requested": everywhere an application is READ,
// that status is normalized to "pending" (see
// normalizeApplicationStatus) and the admin simply decides it like
// any other pending application.
//
// Dashboards: read-only aggregates over the existing collections.
// Matches/results collections may be empty — the aggregates then
// return empty arrays, never fake data.
// ---------------------------------------------------------------------------

/**
 * Legacy-status read shim (Modification Round 3): rows written by
 * the removed correction flow carry status "correction_requested".
 * Everywhere an application is read it is presented — and treated —
 * as "pending".
 */
function normalizeApplicationStatus(status) {
  return status === "correction_requested" ? "pending" : (status ?? null);
}

/** Raw statuses that block a fresh application for the same team
 *  (the legacy correction status is a pending row under the shim). */
const ACTIVE_APPLICATION_STATUSES = [
  "pending",
  "approved",
  "correction_requested",
];

/**
 * Tournament statuses in which applying is allowed — pre-start,
 * publicly visible states. Combined with the admin-controlled
 * applicationsOpen flag on the tournament (both must hold).
 */
const APPLYABLE_TOURNAMENT_STATUSES = ["published", "registration_open"];

function shapeApplication(reg, { teamMap, tournamentMap }) {
  const createdAt = reg.createdAt ?? reg.submittedAt ?? null;
  return {
    id: idOf(reg),
    tournamentId: reg.tournamentId != null ? String(reg.tournamentId) : null,
    tournamentName:
      reg.tournamentId != null
        ? (tournamentMap.get(String(reg.tournamentId))?.name ?? null)
        : null,
    teamId: reg.teamId != null ? String(reg.teamId) : null,
    teamName:
      reg.teamId != null
        ? (teamMap.get(String(reg.teamId))?.name ?? null)
        : null,
    captainId: reg.captainId != null ? String(reg.captainId) : null,
    status: normalizeApplicationStatus(reg.status),
    createdAt,
    // Legacy alias: pre-Round-3 rows (and admin views built on them)
    // call the creation time submittedAt.
    submittedAt: createdAt,
    decidedBy: reg.decidedBy != null ? String(reg.decidedBy) : null,
    decidedAt: reg.decidedAt ?? null,
    decisionReason: reg.decisionReason ?? null,
  };
}

async function loadApplications(db) {
  return db.collection("registrations").find({}).toArray();
}

async function shapeApplications(db, regs) {
  const teamMap = await loadTeamMap(db);
  const tournamentMap = await loadTournamentMap(db);
  return regs.map((reg) => shapeApplication(reg, { teamMap, tournamentMap }));
}

/** Newest first, by creation time (tolerates Date or ISO-string storage). */
function sortApplicationsNewestFirst(regs) {
  return [...regs].sort(
    (a, b) =>
      (new Date(b.createdAt ?? b.submittedAt ?? 0).getTime() || 0) -
      (new Date(a.createdAt ?? a.submittedAt ?? 0).getTime() || 0),
  );
}

/** All teams whose captainId is this user (usually zero or one). */
async function findCaptainTeams(db, userId) {
  const teams = await db.collection("teams").find({}).toArray();
  return teams.filter((team) => sameId(team.captainId, userId));
}

/**
 * Resolve the team a captain acts for: their only captained team, or
 * the one named by teamId when they captain several. Returns
 * { team } or { error: { status, body } } — the same resolution the
 * old registration submit used.
 */
async function resolveCaptainTeam(db, userId, teamId) {
  const captainTeams = await findCaptainTeams(db, userId);
  if (!captainTeams.length) {
    return {
      error: {
        status: 403,
        body: {
          code: "NO_TEAM",
          message: "You are not the captain of any team yet.",
        },
      },
    };
  }
  if (teamId) {
    const team = captainTeams.find((t) => sameId(t._id, teamId)) ?? null;
    if (!team) {
      const exists = await findDocById(db.collection("teams"), teamId);
      if (!exists) {
        return { error: { status: 404, body: { code: "NOT_FOUND" } } };
      }
      return {
        error: {
          status: 403,
          body: {
            code: "FORBIDDEN",
            message: "You are not the captain of that team.",
          },
        },
      };
    }
    return { team };
  }
  if (captainTeams.length === 1) return { team: captainTeams[0] };
  return {
    error: {
      status: 400,
      body: {
        code: "TEAM_REQUIRED",
        message: "You captain more than one team — specify teamId.",
      },
    },
  };
}

const applySchema = z.object({
  teamId: z.string().trim().min(1).optional(),
});

/**
 * POST /tournaments/:id/apply — captain only (Modification Round 3).
 * One click: the captain applies his OWN team to a tournament whose
 * admin has opened applications. Check order: tournament exists
 * (404) -> applications open (applicationsOpen AND a pre-start
 * status, else 409 APPLICATIONS_CLOSED) -> team resolved from the
 * caller -> team approved/active (409 TEAM_NOT_APPROVED) -> no
 * active application for the same team (409 ALREADY_APPLIED; a
 * rejected or cancelled row does NOT block — re-applying creates a
 * fresh pending row). No note, no deadline, no capacity gate.
 */
app.post(
  "/tournaments/:id/apply",
  verifyJWT,
  requireRole("captain"),
  async (req, res) => {
    const data = validateBody(applySchema, req, res);
    if (!data) return;
    try {
      const db = await getDb();
      const tournament = await findDocById(
        db.collection("tournaments"),
        req.params.id,
      );
      if (!tournament) return res.status(404).json({ code: "NOT_FOUND" });
      const tournamentId = idOf(tournament);

      if (
        tournament.applicationsOpen !== true ||
        !APPLYABLE_TOURNAMENT_STATUSES.includes(tournament.status ?? "")
      ) {
        return res.status(409).json({
          code: "APPLICATIONS_CLOSED",
          message: "Applications are not open for this tournament.",
        });
      }

      const resolved = await resolveCaptainTeam(
        db,
        req.user.userId,
        data.teamId,
      );
      if (resolved.error) {
        return res.status(resolved.error.status).json(resolved.error.body);
      }
      const team = resolved.team;
      const teamId = idOf(team);

      if (!PUBLIC_TEAM_STATUSES.includes(team.status ?? "")) {
        return res.status(409).json({
          code: "TEAM_NOT_APPROVED",
          message: "Only an approved/active team can apply.",
        });
      }

      const applications = await loadApplications(db);
      const duplicate = applications.find(
        (reg) =>
          sameId(reg.tournamentId, tournamentId) &&
          sameId(reg.teamId, teamId) &&
          ACTIVE_APPLICATION_STATUSES.includes(reg.status),
      );
      if (duplicate) {
        return res.status(409).json({
          code: "ALREADY_APPLIED",
          message: "This team already has an active application here.",
        });
      }

      const now = new Date();
      const doc = {
        tournamentId,
        teamId,
        captainId: String(req.user.userId),
        status: "pending",
        createdAt: now,
        updatedAt: now,
        decidedBy: null,
        decidedAt: null,
      };
      const inserted = await db.collection("registrations").insertOne(doc);
      doc._id = inserted.insertedId;
      await logActivity(db, req, {
        action: "application_submitted",
        targetType: "application",
        targetId: idOf(doc),
        details: { tournamentId, teamId },
      });
      // Round 3: admins hear about every new application; the link
      // lands on the tournament's Applications tab.
      await notifyAdmins(
        db,
        "application_submitted",
        {
          tournamentId,
          teamName: team.name ?? null,
          tournamentName: tournament.name ?? null,
        },
        `/admin/tournaments/${tournamentId}`,
        { relatedType: "application", relatedId: idOf(doc) },
        { excludeId: req.user.userId },
      );
      const [shaped] = await shapeApplications(db, [doc]);
      return res.status(201).json({ application: shaped });
    } catch (error) {
      console.error("[application apply] failed:", error);
      return res.status(500).json({
        code: "SERVER_ERROR",
        message: "Could not submit the application.",
      });
    }
  },
);

/**
 * GET /tournaments/:id/my-application — captain only. The captain's
 * team's LATEST application for this tournament (any status), or
 * null when the team has never applied. A captain with no team gets
 * { application: null } (the UI then simply shows no status).
 */
app.get(
  "/tournaments/:id/my-application",
  verifyJWT,
  requireRole("captain"),
  async (req, res) => {
    try {
      const db = await getDb();
      const tournament = await findDocById(
        db.collection("tournaments"),
        req.params.id,
      );
      if (!tournament) return res.status(404).json({ code: "NOT_FOUND" });
      const tournamentId = idOf(tournament);
      const captainTeams = await findCaptainTeams(db, req.user.userId);
      if (!captainTeams.length) {
        return res.status(200).json({ application: null });
      }
      const teamIds = new Set(captainTeams.map((t) => String(t._id)));
      const mine = sortApplicationsNewestFirst(
        (await loadApplications(db)).filter(
          (reg) =>
            sameId(reg.tournamentId, tournamentId) &&
            teamIds.has(String(reg.teamId)),
        ),
      );
      if (!mine.length) return res.status(200).json({ application: null });
      const [shaped] = await shapeApplications(db, [mine[0]]);
      return res.status(200).json({ application: shaped });
    } catch (error) {
      console.error("[my application] failed:", error);
      return res.status(500).json({
        code: "SERVER_ERROR",
        message: "Could not load your application.",
      });
    }
  },
);

/**
 * GET /tournaments/:id/approved-applicants — admin OR moderator.
 * The teams fixtures may be built from for this tournament: those
 * holding an APPROVED application. (The full application list, with
 * captain names, is the admin-only /admin/tournaments/:id/
 * applications below.)
 */
app.get(
  "/tournaments/:id/approved-applicants",
  verifyJWT,
  requireRole("admin", "moderator"),
  async (req, res) => {
    try {
      const db = await getDb();
      const tournament = await findDocById(
        db.collection("tournaments"),
        req.params.id,
      );
      if (!tournament) return res.status(404).json({ code: "NOT_FOUND" });
      const tournamentId = idOf(tournament);
      const teamMap = await loadTeamMap(db);
      const seen = new Map();
      for (const reg of await loadApplications(db)) {
        if (
          sameId(reg.tournamentId, tournamentId) &&
          reg.status === "approved" &&
          reg.teamId != null &&
          !seen.has(String(reg.teamId))
        ) {
          const team = teamMap.get(String(reg.teamId));
          seen.set(String(reg.teamId), {
            teamId: String(reg.teamId),
            teamName: team?.name ?? null,
            logoUrl: team?.logoUrl ?? null,
          });
        }
      }
      return res.status(200).json({ teams: [...seen.values()] });
    } catch (error) {
      console.error("[approved applicants] failed:", error);
      return res.status(500).json({
        code: "SERVER_ERROR",
        message: "Could not load approved applicants.",
      });
    }
  },
);

/**
 * GET /admin/tournaments/:id/applications — admin only. Every
 * application for one tournament, newest first, shaped with team +
 * tournament names and the captain's display name (the Applications
 * tab of the admin tournament page).
 */
app.get(
  "/admin/tournaments/:id/applications",
  verifyJWT,
  requireRole("admin"),
  async (req, res) => {
    try {
      const db = await getDb();
      const tournament = await findDocById(
        db.collection("tournaments"),
        req.params.id,
      );
      if (!tournament) return res.status(404).json({ code: "NOT_FOUND" });
      const tournamentId = idOf(tournament);
      const apps = sortApplicationsNewestFirst(
        (await loadApplications(db)).filter((reg) =>
          sameId(reg.tournamentId, tournamentId),
        ),
      );
      const shaped = await shapeApplications(db, apps);
      for (const app of shaped) {
        app.captainName = await publicUserName(db, app.captainId);
      }
      return res.status(200).json({ applications: shaped });
    } catch (error) {
      console.error("[admin tournament applications] failed:", error);
      return res.status(500).json({
        code: "SERVER_ERROR",
        message: "Could not list applications.",
      });
    }
  },
);

/**
 * GET /admin/applications — admin only. The same applications across
 * tournaments, with ?tournamentId= ?teamId= ?status= filters (the
 * status filter compares the NORMALIZED status, so legacy
 * "correction_requested" rows match ?status=pending).
 */
app.get(
  "/admin/applications",
  verifyJWT,
  requireRole("admin"),
  async (req, res) => {
    try {
      const db = await getDb();
      let apps = await loadApplications(db);
      const { status, tournamentId, teamId } = req.query;
      if (status)
        apps = apps.filter(
          (reg) => normalizeApplicationStatus(reg.status) === status,
        );
      if (tournamentId)
        apps = apps.filter((reg) => sameId(reg.tournamentId, tournamentId));
      if (teamId) apps = apps.filter((reg) => sameId(reg.teamId, teamId));
      const shaped = await shapeApplications(
        db,
        sortApplicationsNewestFirst(apps),
      );
      for (const app of shaped) {
        app.captainName = await publicUserName(db, app.captainId);
      }
      return res.status(200).json({ applications: shaped });
    } catch (error) {
      console.error("[admin applications] failed:", error);
      return res.status(500).json({
        code: "SERVER_ERROR",
        message: "Could not list applications.",
      });
    }
  },
);

// --- Dashboard aggregates ----------------------------------------------------

/** All matches (any status) where the team plays on either side. */
async function loadTeamMatches(db, teamId) {
  const all = await db.collection("matches").find({}).toArray();
  return all.filter(
    (m) => sameId(m.teamAId, teamId) || sameId(m.teamBId, teamId),
  );
}

/** Next scheduled/live matches of a team, public match shape. */
async function upcomingMatchesForTeam(db, teamId, limit = 5) {
  const today = new Date();
  today.setHours(0, 0, 0, 0);
  const matches = (await loadTeamMatches(db, teamId)).filter((m) => {
    if (!["scheduled", "live"].includes(m.status)) return false;
    if (m.status === "live" || !m.date) return true;
    const date = new Date(m.date);
    return Number.isNaN(date.getTime()) || date >= today;
  });
  matches.sort((a, b) =>
    String(a.date ?? "").localeCompare(String(b.date ?? "")),
  );
  return shapeMatches(db, matches.slice(0, limit));
}

/** Latest VERIFIED results of a team's matches, public result shape. */
async function recentResultsForTeam(db, teamId, limit = 5) {
  const matches = await loadTeamMatches(db, teamId);
  const teamMap = await loadTeamMap(db);
  const tournamentMap = await loadTournamentMap(db);
  const resultsByMatch = await getVerifiedResultsByMatch(
    db,
    matches.map((m) => m._id),
  );
  const rows = [];
  for (const m of matches) {
    const result = resultsByMatch.get(String(m._id));
    if (!result) continue;
    rows.push({
      matchId: idOf(m),
      teamA: teamBrief(
        m.teamAId != null ? teamMap.get(String(m.teamAId)) : null,
      ),
      teamB: teamBrief(
        m.teamBId != null ? teamMap.get(String(m.teamBId)) : null,
      ),
      tournamentName:
        m.tournamentId != null
          ? (tournamentMap.get(String(m.tournamentId))?.name ?? null)
          : null,
      date: m.date ?? null,
      verifiedResult: publicVerifiedResult(result),
    });
  }
  rows.sort((a, b) => String(b.date ?? "").localeCompare(String(a.date ?? "")));
  return rows.slice(0, limit);
}

/**
 * Visible tournaments this team is APPROVED into, most recent first
 * (by startDate). Shared by both dashboard aggregates.
 */
async function approvedTournamentsForTeam(db, teamId) {
  const regs = (await loadApplications(db)).filter(
    (reg) => sameId(reg.teamId, teamId) && reg.status === "approved",
  );
  if (!regs.length) return [];
  const visible = await getVisibleTournaments(db);
  const byId = new Map(visible.map((t) => [String(t._id), t]));
  const tournaments = regs
    .map((reg) => byId.get(String(reg.tournamentId)))
    .filter(Boolean);
  tournaments.sort((a, b) =>
    String(b.startDate ?? "").localeCompare(String(a.startDate ?? "")),
  );
  return tournaments;
}

/** The team's own standings row in its most recent approved tournament. */
async function teamStandingForTeam(db, teamId) {
  const [tournament] = await approvedTournamentsForTeam(db, teamId);
  if (!tournament) return null;
  const standings = await computeStandings(db, idOf(tournament));
  const row =
    standings.find((r) => r.team && sameId(r.team.id, teamId)) ?? null;
  if (!row) return null;
  return {
    tournamentId: idOf(tournament),
    tournamentName: tournament.name ?? null,
    row,
  };
}

/**
 * GET /captain/dashboard — everything the captain home page needs in
 * one call. A captain with no team yet gets 200 with team: null (the
 * UI shows the "no team assigned yet" state; an admin assigns teams).
 */
app.get(
  "/captain/dashboard",
  verifyJWT,
  requireRole("captain"),
  async (req, res) => {
    try {
      const db = await getDb();
      const announcements = await getPublishedAnnouncements(db, 3);
      const captainTeams = await findCaptainTeams(db, req.user.userId);
      // Modification Round 2: a REJECTED team must not shadow the
      // captain's current team (he may have created a new one after
      // a rejection) — prefer any non-rejected team; if only
      // rejected teams exist, surface the most recent one so the UI
      // can show the rejected state + "create a new team".
      const liveTeams = captainTeams.filter(
        (t) => (t.status ?? "") !== "rejected",
      );
      const teamDoc =
        liveTeams[0] ?? captainTeams[captainTeams.length - 1] ?? null;
      if (!teamDoc) {
        return res.status(200).json({
          team: null,
          squadCount: 0,
          upcomingMatches: [],
          applications: [],
          recentResults: [],
          announcements,
          teamStanding: null,
        });
      }
      const teamId = idOf(teamDoc);
      const team = await shapeTeam(db, teamDoc);
      // Round 3: the captain's dashboard shows ALL of the team's
      // tournament applications (any status, newest first) instead
      // of the old pending-registrations list.
      const teamApplications = sortApplicationsNewestFirst(
        (await loadApplications(db)).filter((reg) =>
          sameId(reg.teamId, teamId),
        ),
      );
      return res.status(200).json({
        team,
        squadCount: team.playerCount,
        upcomingMatches: await upcomingMatchesForTeam(db, teamId),
        applications: await shapeApplications(db, teamApplications),
        recentResults: await recentResultsForTeam(db, teamId),
        announcements,
        teamStanding: await teamStandingForTeam(db, teamId),
      });
    } catch (error) {
      console.error("[captain dashboard] failed:", error);
      return res.status(500).json({
        code: "SERVER_ERROR",
        message: "Could not load the captain dashboard.",
      });
    }
  },
);

/**
 * GET /player/dashboard — the player home page aggregate. Every user
 * holds the player role, so this is the default signed-in dashboard.
 */
app.get(
  "/player/dashboard",
  verifyJWT,
  requireRole("player"),
  async (req, res) => {
    try {
      const db = await getDb();
      const user = await findUserById(db, req.user.userId);
      if (!user) return res.status(401).json({ code: "UNAUTHORIZED" });
      const teamMap = await loadTeamMap(db);
      const player = shapePlayer(user, teamMap, { includeEmail: true });
      const announcements = await getPublishedAnnouncements(db, 3);
      const teamDoc =
        user.teamId != null
          ? await findDocById(db.collection("teams"), user.teamId)
          : null;
      if (!teamDoc) {
        return res.status(200).json({
          player,
          team: null,
          upcomingMatches: [],
          recentResults: [],
          currentTournament: null,
          teamStanding: null,
          announcements,
        });
      }
      const teamId = idOf(teamDoc);
      const [current] = await approvedTournamentsForTeam(db, teamId);
      return res.status(200).json({
        player,
        team: await shapeTeam(db, teamDoc),
        upcomingMatches: await upcomingMatchesForTeam(db, teamId),
        recentResults: await recentResultsForTeam(db, teamId),
        currentTournament: current ? publicTournament(current) : null,
        teamStanding: await teamStandingForTeam(db, teamId),
        announcements,
      });
    } catch (error) {
      console.error("[player dashboard] failed:", error);
      return res.status(500).json({
        code: "SERVER_ERROR",
        message: "Could not load the player dashboard.",
      });
    }
  },
);

// ---------------------------------------------------------------------------
// 8e. Phase 8 — Admin panel API.
//
// Every endpoint here is verifyJWT -> requireRole("admin"): the fresh
// user is re-read from the database on each call, so a demoted or
// blocked admin loses access on the very next request. Every mutation
// writes an activity_logs entry. Two rules from the approved plan are
// enforced server-side, never just in the UI:
//   - roles are composed as ["player", ...extraRoles] — "player" is
//     the permanent base role and can never be removed;
//   - the LAST active admin can neither lose the admin role
//     (guardLastAdmin, 409 LAST_ADMIN) nor be blocked/suspended, and
//     an admin can never block/suspend THEMSELVES
//     (409 CANNOT_MODIFY_SELF).
// The admin user shaping below is the ONLY place in the whole API
// where a user's phoneNumber is exposed — the admin is the highest
// authority and needs it for account support; every other endpoint
// (public, player, squad views) keeps withholding it.
// ---------------------------------------------------------------------------

/** Extra roles an admin may grant, in canonical composition order. */
const EXTRA_ROLES = ["admin", "captain", "moderator"];

/** Admin user shape — INCLUDES email AND phoneNumber (see header). */
function shapeAdminUser(user, teamMap) {
  const team = user.teamId != null ? teamMap.get(String(user.teamId)) : null;
  return {
    id: String(user._id),
    name: user.name ?? null,
    email: user.email ?? null,
    phoneNumber: user.phoneNumber ?? null,
    image: user.image ?? null,
    position: user.position ?? null,
    nickname: user.nickname ?? null,
    battingStyle: user.battingStyle ?? null,
    bowlingStyle: user.bowlingStyle ?? null,
    jerseyNumber: user.jerseyNumber ?? null,
    category: user.category ?? null,
    roles: user.roles ?? ["player"],
    // Admin-only surface: lets the UI warn before anyone even tries
    // to remove a fixed admin (server still enforces it). The flag
    // itself is set by Coder directly in MongoDB — no UI sets it.
    isFixedAdmin: isFixedAdmin(user),
    status: user.status ?? "active",
    teamId: user.teamId != null ? String(user.teamId) : null,
    teamName: team?.name ?? null,
    createdAt: user.createdAt ?? null,
  };
}

/** Activity-log shape. Details are returned exactly as stored — the
 *  writers in this codebase never put emails/phones in details. */
function shapeActivityLog(log, { includeDetails = true, names = null } = {}) {
  const shaped = {
    id: idOf(log),
    actorId: log.actorId != null ? String(log.actorId) : null,
    actorName: names?.actorName ?? null,
    actorRole: log.actorRole ?? null,
    action: log.action ?? null,
    targetType: log.targetType ?? null,
    targetId: log.targetId != null ? String(log.targetId) : null,
    targetName: names?.targetName ?? null,
    createdAt: log.createdAt ?? null,
  };
  if (includeDetails) shaped.details = log.details ?? {};
  return shaped;
}

const ACTIVITY_TARGET_COLLECTIONS = {
  user: "user",
  team: "teams",
  tournament: "tournaments",
  announcement: "announcements",
  match: "matches",
  application: "registrations",
  result: "results",
  report: "reports",
};

function activityDocName(doc, targetType) {
  if (!doc) return null;
  if (targetType === "match") {
    const a = doc.teamAName ?? doc.teamA?.name ?? null;
    const b = doc.teamBName ?? doc.teamB?.name ?? null;
    if (a && b) return `${a} vs ${b}`;
  }
  return (
    doc.name ??
    doc.title ??
    doc.teamName ??
    doc.tournamentName ??
    doc.playerName ??
    null
  );
}

/**
 * Shape activity logs with human-readable actor/target names.
 * Lookups are batched per collection; deleted targets fall back to
 * a name snapshot in details when the writer stored one.
 */
async function shapeActivityLogs(db, logs, options = {}) {
  const actorIds = [
    ...new Set(logs.map((log) => log.actorId).filter((id) => id != null).map(String)),
  ];
  const actorDocs = actorIds.length
    ? await db
        .collection("user")
        .find({ _id: { $in: actorIds.flatMap((id) => idCandidates(id)) } })
        .project({ name: 1 })
        .toArray()
    : [];
  const actorNames = new Map(actorDocs.map((doc) => [String(doc._id), doc.name ?? null]));

  const targetIdsByType = new Map();
  for (const log of logs) {
    if (log.targetId == null || !ACTIVITY_TARGET_COLLECTIONS[log.targetType]) continue;
    const ids = targetIdsByType.get(log.targetType) ?? new Set();
    ids.add(String(log.targetId));
    targetIdsByType.set(log.targetType, ids);
  }
  const targetNames = new Map();
  await Promise.all(
    [...targetIdsByType.entries()].map(async ([targetType, ids]) => {
      const docs = await db
        .collection(ACTIVITY_TARGET_COLLECTIONS[targetType])
        .find({ _id: { $in: [...ids].flatMap((id) => idCandidates(id)) } })
        .toArray();
      for (const doc of docs) {
        targetNames.set(`${targetType}:${String(doc._id)}`, activityDocName(doc, targetType));
      }
    }),
  );

  return logs.map((log) => {
    const details = log.details ?? {};
    const detailName =
      details.name ??
      details.title ??
      details.teamName ??
      details.tournamentName ??
      details.playerName ??
      null;
    return shapeActivityLog(log, {
      ...options,
      names: {
        actorName:
          log.actorId != null ? (actorNames.get(String(log.actorId)) ?? null) : null,
        targetName:
          (log.targetId != null
            ? targetNames.get(`${log.targetType}:${String(log.targetId)}`)
            : null) ?? detailName,
      },
    });
  });
}

/** ?page= (default 1) / ?limit= (default 20, max 100) parsing. */
function parsePagination(req) {
  const page = Math.max(1, Number.parseInt(req.query.page, 10) || 1);
  const rawLimit = Number.parseInt(req.query.limit, 10) || 20;
  const limit = Math.min(100, Math.max(1, rawLimit));
  return { page, limit, skip: (page - 1) * limit };
}

/** Copy of docs sorted newest first by a date-ish field. */
function sortNewestFirst(docs, field) {
  return [...docs].sort(
    (a, b) =>
      (new Date(b[field] ?? 0).getTime() || 0) -
      (new Date(a[field] ?? 0).getTime() || 0),
  );
}

// --- Admin dashboard stats ---------------------------------------------------

/**
 * GET /admin/stats — totals for the stat cards, the "needs attention"
 * counts, the next scheduled/live matches and the latest activity.
 */
app.get("/admin/stats", verifyJWT, requireRole("admin"), async (req, res) => {
  try {
    const db = await getDb();
    const [players, captains, teams, tournaments, matches] = await Promise.all([
      db.collection("user").countDocuments({}),
      db.collection("user").countDocuments({ roles: "captain" }),
      db.collection("teams").countDocuments({}),
      db.collection("tournaments").countDocuments({}),
      db.collection("matches").countDocuments({}),
    ]);
    const [
      pendingApplications,
      pendingResults,
      openReports,
      pendingTeams,
      pendingSquadRequests,
    ] = await Promise.all([
      // Modification Round 3: pending tournament applications
      // (legacy "correction_requested" rows count as pending).
      db.collection("registrations").countDocuments({
        status: { $in: ["pending", "correction_requested"] },
      }),
      db.collection("results").countDocuments({ status: "pending" }),
      db
        .collection("reports")
        .countDocuments({ status: { $in: ["pending", "in_review"] } }),
      // Modification Round 2: captain-created teams awaiting a
      // decision + pending squad-add requests.
      db.collection("teams").countDocuments({ status: "pending" }),
      db.collection("squad_requests").countDocuments({ status: "pending" }),
    ]);
    const upcoming = (
      await db
        .collection("matches")
        .find({ status: { $in: ["scheduled", "live"] } })
        .toArray()
    )
      .sort((a, b) => String(a.date ?? "").localeCompare(String(b.date ?? "")))
      .slice(0, 5);
    const recentDocs = sortNewestFirst(
      await db.collection("activity_logs").find({}).toArray(),
      "createdAt",
    ).slice(0, 10);
    return res.status(200).json({
      totals: { players, captains, teams, tournaments, matches },
      attention: {
        pendingApplications,
        pendingResults,
        openReports,
        pendingTeams,
        pendingSquadRequests,
      },
      upcomingMatches: await shapeMatches(db, upcoming),
      recentActivities: await shapeActivityLogs(db, recentDocs, {
        includeDetails: false,
      }),
    });
  } catch (error) {
    console.error("[admin stats] failed:", error);
    return res.status(500).json({
      code: "SERVER_ERROR",
      message: "Could not load admin stats.",
    });
  }
});

// --- Admin user management ---------------------------------------------------

/**
 * GET /admin/users — every user, admin-shaped (email + phone included).
 * Filters: ?q= (name OR email substring), ?role= (roles array
 * contains), ?status=. Sorted by name; paginated.
 */
app.get("/admin/users", verifyJWT, requireRole("admin"), async (req, res) => {
  try {
    const db = await getDb();
    const teamMap = await loadTeamMap(db);
    let users = await db.collection("user").find({}).toArray();
    const { q, role, status } = req.query;
    if (q) {
      const needle = String(q).toLowerCase();
      users = users.filter(
        (u) =>
          String(u.name ?? "")
            .toLowerCase()
            .includes(needle) ||
          String(u.email ?? "")
            .toLowerCase()
            .includes(needle),
      );
    }
    if (role)
      users = users.filter((u) =>
        (u.roles ?? ["player"]).includes(String(role)),
      );
    if (status) users = users.filter((u) => (u.status ?? "active") === status);
    users.sort((a, b) =>
      String(a.name ?? "").localeCompare(String(b.name ?? "")),
    );
    const total = users.length;
    const { page, limit, skip } = parsePagination(req);
    return res.status(200).json({
      users: users
        .slice(skip, skip + limit)
        .map((u) => shapeAdminUser(u, teamMap)),
      total,
      page,
      limit,
    });
  } catch (error) {
    console.error("[admin users] failed:", error);
    return res.status(500).json({
      code: "SERVER_ERROR",
      message: "Could not list users.",
    });
  }
});

/**
 * GET /admin/users/:id — admin-shaped user + the approved tournament
 * participation of the user's CURRENT team + recent activity where
 * the user is the actor OR the target.
 */
app.get(
  "/admin/users/:id",
  verifyJWT,
  requireRole("admin"),
  async (req, res) => {
    try {
      const db = await getDb();
      const user = await findUserById(db, req.params.id);
      if (!user) return res.status(404).json({ code: "NOT_FOUND" });
      const teamMap = await loadTeamMap(db);

      let participation = [];
      if (user.teamId != null) {
        const regs = sortApplicationsNewestFirst(
          (await loadApplications(db)).filter(
            (reg) =>
              sameId(reg.teamId, user.teamId) && reg.status === "approved",
          ),
        );
        participation = (await shapeApplications(db, regs)).map((reg) => ({
          id: reg.id,
          tournamentId: reg.tournamentId,
          tournamentName: reg.tournamentName,
          status: reg.status,
          submittedAt: reg.submittedAt,
        }));
      }

      const uid = String(user._id);
      const recentActivity = sortNewestFirst(
        (await db.collection("activity_logs").find({}).toArray()).filter(
          (log) =>
            String(log.actorId ?? "") === uid ||
            String(log.targetId ?? "") === uid,
        ),
        "createdAt",
      )
        .slice(0, 10);
      const shapedRecentActivity = await shapeActivityLogs(db, recentActivity);

      return res.status(200).json({
        user: shapeAdminUser(user, teamMap),
        participation,
        recentActivity: shapedRecentActivity,
      });
    } catch (error) {
      console.error("[admin user details] failed:", error);
      return res.status(500).json({
        code: "SERVER_ERROR",
        message: "Could not load the user.",
      });
    }
  },
);

const changeRolesSchema = z.object({
  extraRoles: z.array(z.enum(["admin", "captain", "moderator"])),
});

/**
 * PATCH /admin/users/:id/roles — set the user's EXTRA roles. The
 * server composes the final roles as ["player", ...extras in the
 * canonical order admin, captain, moderator]: "player" is permanent
 * and is never taken from the client. Removing the admin role from
 * the last active admin is blocked (409 LAST_ADMIN).
 */
app.patch(
  "/admin/users/:id/roles",
  verifyJWT,
  requireRole("admin"),
  async (req, res) => {
    const data = validateBody(changeRolesSchema, req, res);
    if (!data) return;
    try {
      const db = await getDb();
      const target = await findUserById(db, req.params.id);
      if (!target) return res.status(404).json({ code: "NOT_FOUND" });
      const finalRoles = [
        "player",
        ...EXTRA_ROLES.filter((role) => data.extraRoles.includes(role)),
      ];
      const from = target.roles ?? ["player"];
      if (from.includes("admin") && !finalRoles.includes("admin")) {
        // A fixed admin (isFixedAdmin in MongoDB) can never lose the
        // admin role — not to another admin, not even by their own hand.
        if (isFixedAdmin(target)) {
          return res.status(403).json(FIXED_ADMIN_PROTECTED_BODY);
        }
        const guard = await guardLastAdmin(String(target._id), {
          removingAdminRole: true,
        });
        if (guard.blocked) {
          return res.status(409).json({
            code: "LAST_ADMIN",
            message: "The last active admin cannot lose the admin role.",
          });
        }
      }
      await db
        .collection("user")
        .updateOne({ _id: target._id }, { $set: { roles: finalRoles } });
      await logActivity(db, req, {
        action: "user_roles_changed",
        targetType: "user",
        targetId: target._id,
        details: { from, to: finalRoles },
      });
      // Phase 11: the user hears their roles changed.
      if (!sameId(target._id, req.user.userId)) {
        await createNotification(
          db,
          target._id,
          "role_changed",
          { roles: finalRoles.join(", ") },
          null,
          { relatedType: "user", relatedId: String(target._id) },
        );
      }
      const updated = await findUserById(db, target._id);
      const teamMap = await loadTeamMap(db);
      return res.status(200).json({
        user: shapeAdminUser(updated, teamMap),
      });
    } catch (error) {
      console.error("[admin user roles] failed:", error);
      return res.status(500).json({
        code: "SERVER_ERROR",
        message: "Could not change the user's roles.",
      });
    }
  },
);

const changeUserStatusSchema = z.object({
  status: z.enum(["active", "blocked", "suspended"]),
});

/**
 * PATCH /admin/users/:id/status — activate / block / suspend a user.
 * Blocking or suspending the last active admin is blocked
 * (409 LAST_ADMIN via guardLastAdmin); an admin can never block or
 * suspend THEMSELVES (409 CANNOT_MODIFY_SELF — added safety: a self
 * lockout mid-session would strand the account with no way back in
 * through the UI).
 */
app.patch(
  "/admin/users/:id/status",
  verifyJWT,
  requireRole("admin"),
  async (req, res) => {
    const data = validateBody(changeUserStatusSchema, req, res);
    if (!data) return;
    try {
      const db = await getDb();
      const target = await findUserById(db, req.params.id);
      if (!target) return res.status(404).json({ code: "NOT_FOUND" });
      const to = data.status;
      if (to !== "active" && isFixedAdmin(target)) {
        return res.status(403).json(FIXED_ADMIN_PROTECTED_BODY);
      }
      if (to !== "active" && String(target._id) === String(req.user.userId)) {
        return res.status(409).json({
          code: "CANNOT_MODIFY_SELF",
          message: "You cannot block or suspend your own account.",
        });
      }
      if (to !== "active") {
        const guard = await guardLastAdmin(String(target._id), {
          deactivating: true,
        });
        if (guard.blocked) {
          return res.status(409).json({
            code: "LAST_ADMIN",
            message: "The last active admin cannot be blocked or suspended.",
          });
        }
      }
      const from = target.status ?? "active";
      await db
        .collection("user")
        .updateOne({ _id: target._id }, { $set: { status: to } });
      await logActivity(db, req, {
        action: "user_status_changed",
        targetType: "user",
        targetId: target._id,
        details: { from, to },
      });
      const updated = await findUserById(db, target._id);
      const teamMap = await loadTeamMap(db);
      return res.status(200).json({
        user: shapeAdminUser(updated, teamMap),
      });
    } catch (error) {
      console.error("[admin user status] failed:", error);
      return res.status(500).json({
        code: "SERVER_ERROR",
        message: "Could not change the user's status.",
      });
    }
  },
);

const adminPatchUserSchema = z
  .object({
    name: z.string().trim().min(1).optional(),
    position: z.string().trim().optional(),
    image: urlOrEmptySchema.optional(),
    // Category Pick: a letter "A"–"J", or null/"" to clear. The raw
    // value is validated in the handler so a bad letter answers
    // 400 INVALID_CATEGORY rather than a generic validation error.
    category: z.union([z.string(), z.null()]).optional(),
  })
  .refine((data) => Object.keys(data).length > 0, {
    message: "At least one field is required.",
  });

/** PATCH /admin/users/:id — edit the permitted profile fields. */
app.patch(
  "/admin/users/:id",
  verifyJWT,
  requireRole("admin"),
  async (req, res) => {
    const data = validateBody(adminPatchUserSchema, req, res);
    if (!data) return;
    try {
      const db = await getDb();
      const target = await findUserById(db, req.params.id);
      if (!target) return res.status(404).json({ code: "NOT_FOUND" });
      const updates = { ...data };
      if (updates.image !== undefined)
        updates.image = nullIfEmpty(updates.image);
      if (updates.category !== undefined) {
        if (
          updates.category !== null &&
          String(updates.category).trim() !== ""
        ) {
          const normalized = normalizePlayerCategory(updates.category);
          if (!normalized) {
            return res.status(400).json({
              code: "INVALID_CATEGORY",
              message: "Category must be a single letter from A to J.",
            });
          }
          updates.category = normalized;
        } else {
          updates.category = null;
        }
      }
      await db
        .collection("user")
        .updateOne({ _id: target._id }, { $set: updates });
      await logActivity(db, req, {
        action: "user_updated",
        targetType: "user",
        targetId: target._id,
        details: { fields: Object.keys(updates) },
      });
      const updated = await findUserById(db, target._id);
      const teamMap = await loadTeamMap(db);
      return res.status(200).json({
        user: shapeAdminUser(updated, teamMap),
      });
    } catch (error) {
      console.error("[admin user update] failed:", error);
      return res.status(500).json({
        code: "SERVER_ERROR",
        message: "Could not update the user.",
      });
    }
  },
);

const setUserTeamSchema = z.object({
  teamId: z.string().trim().min(1).nullable(),
});

/**
 * PATCH /admin/users/:id/team — assign / switch / remove a user's
 * team, using the SAME membership mechanics as the Phase 6 squad
 * endpoints: removing closes the open membership with reason
 * "removed" (log player_removed); switching closes it with reason
 * "switched" (log player_switched); adding a free player logs
 * player_added. Assigning the team the user is already in is a
 * no-op 200 (idempotent PATCH semantics).
 */
app.patch(
  "/admin/users/:id/team",
  verifyJWT,
  requireRole("admin"),
  async (req, res) => {
    const data = validateBody(setUserTeamSchema, req, res);
    if (!data) return;
    try {
      const db = await getDb();
      const target = await findUserById(db, req.params.id);
      if (!target) return res.status(404).json({ code: "NOT_FOUND" });
      const teamMap = await loadTeamMap(db);
      const now = new Date();

      if (data.teamId === null) {
        const { fromTeamId } = await removePlayerFromCurrentTeam(db, target, {
          removedBy: req.user.userId,
          now,
        });
        if (fromTeamId != null) {
          await logActivity(db, req, {
            action: "player_removed",
            targetType: "team",
            targetId: fromTeamId,
            details: {
              playerId: String(target._id),
              playerName: target.name ?? null,
            },
          });
        }
        // Phase 11: the player hears they were removed from the team.
        if (fromTeamId != null && !sameId(target._id, req.user.userId)) {
          await createNotification(
            db,
            target._id,
            "team_removed",
            { teamName: teamMap.get(String(fromTeamId))?.name ?? null },
            "/player/team",
            { relatedType: "team", relatedId: String(fromTeamId) },
          );
        }
        const updated = await findUserById(db, target._id);
        return res.status(200).json({
          user: shapeAdminUser(updated, teamMap),
          team: null,
        });
      }

      const team = await findDocById(db.collection("teams"), data.teamId);
      if (!team) return res.status(404).json({ code: "NOT_FOUND" });
      const teamId = idOf(team);
      const teamInfo = {
        id: teamId,
        name: team.name ?? null,
        logoUrl: team.logoUrl ?? null,
        status: team.status ?? null,
      };
      if (target.teamId != null && sameId(target.teamId, teamId)) {
        return res.status(200).json({
          user: shapeAdminUser(target, teamMap),
          team: teamInfo,
        });
      }
      if ((target.status ?? "active") !== "active") {
        return res.status(409).json({
          code: "PLAYER_NOT_ACTIVE",
          message: "Only an active player can be added to a team.",
        });
      }
      const { fromTeamId } = await movePlayerToTeam(db, target, teamId, {
        removedBy: req.user.userId,
        now,
      });
      await logActivity(db, req, {
        action: fromTeamId ? "player_switched" : "player_added",
        targetType: "team",
        targetId: teamId,
        details: {
          playerId: String(target._id),
          playerName: target.name ?? null,
          ...(fromTeamId ? { fromTeamId } : {}),
        },
      });
      // Phase 11: the player hears they joined (or were switched to)
      // this team.
      if (!sameId(target._id, req.user.userId)) {
        await createNotification(
          db,
          target._id,
          fromTeamId ? "team_switched" : "team_joined",
          { teamName: team.name ?? null },
          "/player/team",
          { relatedType: "team", relatedId: teamId },
        );
      }
      const updated = await findUserById(db, target._id);
      return res.status(200).json({
        user: shapeAdminUser(updated, teamMap),
        team: teamInfo,
      });
    } catch (error) {
      console.error("[admin user team] failed:", error);
      return res.status(500).json({
        code: "SERVER_ERROR",
        message: "Could not change the user's team.",
      });
    }
  },
);

// --- Application decisions (Modification Round 3) -----------------------------

const applicationDecisionSchema = z.object({
  decision: z.enum(["approved", "rejected"]),
  reason: z.string().trim().max(1000).optional(),
});

/**
 * PATCH /admin/applications/:id/decision — admin only. Only a
 * "pending" application can be decided (409 ALREADY_DECIDED
 * otherwise; a legacy "correction_requested" row counts as pending
 * under the Round 3 read shim). The decision, the deciding admin
 * and the optional reason are recorded on the application itself,
 * and the applying captain is notified (application_decision — the
 * approved template tells him to wait for fixtures).
 */
app.patch(
  "/admin/applications/:id/decision",
  verifyJWT,
  requireRole("admin"),
  async (req, res) => {
    const data = validateBody(applicationDecisionSchema, req, res);
    if (!data) return;
    try {
      const db = await getDb();
      const reg = await findDocById(
        db.collection("registrations"),
        req.params.id,
      );
      if (!reg) return res.status(404).json({ code: "NOT_FOUND" });
      if (normalizeApplicationStatus(reg.status) !== "pending") {
        return res.status(409).json({
          code: "ALREADY_DECIDED",
          message: "Only a pending application can be decided.",
        });
      }
      const patch = {
        status: data.decision,
        decidedBy: String(req.user.userId),
        decidedAt: new Date(),
        decisionReason: data.reason ?? null,
        updatedAt: new Date(),
      };
      await db
        .collection("registrations")
        .updateOne({ _id: reg._id }, { $set: patch });
      await logActivity(db, req, {
        action: "application_decided",
        targetType: "application",
        targetId: idOf(reg),
        details: { decision: data.decision },
      });
      const [shaped] = await shapeApplications(db, [{ ...reg, ...patch }]);
      // Round 3: the applying captain hears the decision.
      if (reg.captainId != null) {
        await createNotification(
          db,
          reg.captainId,
          "application_decision",
          {
            tournamentId:
              reg.tournamentId != null ? String(reg.tournamentId) : null,
            tournamentName: shaped.tournamentName ?? null,
            decision: data.decision,
          },
          "/captain/tournaments",
          { relatedType: "application", relatedId: idOf(reg) },
        );
      }
      return res.status(200).json({ application: shaped });
    } catch (error) {
      console.error("[application decision] failed:", error);
      return res.status(500).json({
        code: "SERVER_ERROR",
        message: "Could not record the decision.",
      });
    }
  },
);

// --- Announcements (admin management) -----------------------------------------
//
// The public contract is unchanged: /public/announcements only ever
// shows rows whose status is "published" (Phase 5). The endpoints
// below are the admin's full view and write side.

function shapeAdminAnnouncement(a) {
  return {
    id: idOf(a),
    title: a.title ?? null,
    content: a.content ?? null,
    category: a.category ?? null,
    tournamentId: a.tournamentId != null ? String(a.tournamentId) : null,
    publishDate: a.publishDate ?? null,
    visibility: a.visibility ?? "public",
    status: a.status ?? null,
    createdAt: a.createdAt ?? null,
    updatedAt: a.updatedAt ?? null,
  };
}

const createAnnouncementSchema = z.object({
  title: z.string().trim().min(1),
  content: z.string().trim().min(1),
  category: z.string().trim().min(1).optional(),
  tournamentId: z.string().trim().min(1).optional(),
  publishDate: isoDateSchema.optional(),
  visibility: z.enum(["public", "all"]).default("public"),
  status: z.enum(["draft", "published"]).default("draft"),
});

const patchAnnouncementSchema = z
  .object({
    title: z.string().trim().min(1).optional(),
    content: z.string().trim().min(1).optional(),
    category: z.string().trim().min(1).optional(),
    tournamentId: z.string().trim().min(1).nullable().optional(),
    publishDate: isoDateSchema.nullable().optional(),
    visibility: z.enum(["public", "all"]).optional(),
  })
  .refine((data) => Object.keys(data).length > 0, {
    message: "At least one field is required.",
  });

const announcementStatusSchema = z.object({
  status: z.enum(["published", "unpublished", "draft"]),
});

/** A given tournamentId must reference a real tournament (400). */
async function announcementTournamentExists(db, tournamentId) {
  if (tournamentId == null) return true;
  const tournament = await findDocById(
    db.collection("tournaments"),
    tournamentId,
  );
  return tournament != null;
}

/** GET /announcements — admin list, ALL statuses, newest first. */
app.get("/announcements", verifyJWT, requireRole("admin"), async (req, res) => {
  try {
    const db = await getDb();
    let announcements = await db.collection("announcements").find({}).toArray();
    const { status, category } = req.query;
    if (status)
      announcements = announcements.filter((a) => a.status === status);
    if (category)
      announcements = announcements.filter((a) => a.category === category);
    announcements = sortNewestFirst(announcements, "createdAt");
    return res.status(200).json({
      announcements: announcements.map(shapeAdminAnnouncement),
    });
  } catch (error) {
    console.error("[admin announcements] failed:", error);
    return res.status(500).json({
      code: "SERVER_ERROR",
      message: "Could not list announcements.",
    });
  }
});

/** POST /announcements — create (draft by default). */
app.post(
  "/announcements",
  verifyJWT,
  requireRole("admin"),
  async (req, res) => {
    const data = validateBody(createAnnouncementSchema, req, res);
    if (!data) return;
    try {
      const db = await getDb();
      if (
        !(await announcementTournamentExists(db, data.tournamentId ?? null))
      ) {
        return res.status(400).json({
          code: "TOURNAMENT_NOT_FOUND",
          message: "tournamentId does not match an existing tournament.",
        });
      }
      const now = new Date();
      const doc = {
        title: data.title,
        content: data.content,
        category: data.category ?? "general",
        tournamentId: data.tournamentId ?? null,
        publishDate: data.publishDate ?? null,
        visibility: data.visibility,
        status: data.status,
        createdAt: now,
        updatedAt: now,
      };
      const result = await db.collection("announcements").insertOne(doc);
      const created = { ...doc, _id: result.insertedId };
      await logActivity(db, req, {
        action: "announcement_created",
        targetType: "announcement",
        targetId: created._id,
        details: { title: doc.title, status: doc.status },
      });
      // Phase 11: an announcement born published notifies every
      // active user (per-user fan-out; fine at this scale).
      if (doc.status === "published") {
        await notifyAllActiveUsers(
          db,
          "announcement",
          { title: doc.title },
          "/announcements",
          { relatedType: "announcement", relatedId: idOf(created) },
          { excludeId: req.user.userId },
        );
      }
      return res
        .status(201)
        .json({ announcement: shapeAdminAnnouncement(created) });
    } catch (error) {
      console.error("[announcement create] failed:", error);
      return res.status(500).json({
        code: "SERVER_ERROR",
        message: "Could not create the announcement.",
      });
    }
  },
);

/** PATCH /announcements/:id — partial update of the same fields. */
app.patch(
  "/announcements/:id",
  verifyJWT,
  requireRole("admin"),
  async (req, res) => {
    const data = validateBody(patchAnnouncementSchema, req, res);
    if (!data) return;
    try {
      const db = await getDb();
      const announcement = await findDocById(
        db.collection("announcements"),
        req.params.id,
      );
      if (!announcement) return res.status(404).json({ code: "NOT_FOUND" });
      if (
        data.tournamentId !== undefined &&
        !(await announcementTournamentExists(db, data.tournamentId))
      ) {
        return res.status(400).json({
          code: "TOURNAMENT_NOT_FOUND",
          message: "tournamentId does not match an existing tournament.",
        });
      }
      const updates = { ...data, updatedAt: new Date() };
      await db
        .collection("announcements")
        .updateOne({ _id: announcement._id }, { $set: updates });
      const updated = await findDocById(
        db.collection("announcements"),
        announcement._id,
      );
      await logActivity(db, req, {
        action: "announcement_updated",
        targetType: "announcement",
        targetId: announcement._id,
        details: {
          fields: Object.keys(updates).filter((f) => f !== "updatedAt"),
        },
      });
      return res
        .status(200)
        .json({ announcement: shapeAdminAnnouncement(updated) });
    } catch (error) {
      console.error("[announcement update] failed:", error);
      return res.status(500).json({
        code: "SERVER_ERROR",
        message: "Could not update the announcement.",
      });
    }
  },
);

/** PATCH /announcements/:id/status — publish / unpublish / back to draft. */
app.patch(
  "/announcements/:id/status",
  verifyJWT,
  requireRole("admin"),
  async (req, res) => {
    const data = validateBody(announcementStatusSchema, req, res);
    if (!data) return;
    try {
      const db = await getDb();
      const announcement = await findDocById(
        db.collection("announcements"),
        req.params.id,
      );
      if (!announcement) return res.status(404).json({ code: "NOT_FOUND" });
      const from = announcement.status ?? null;
      await db
        .collection("announcements")
        .updateOne(
          { _id: announcement._id },
          { $set: { status: data.status, updatedAt: new Date() } },
        );
      const updated = await findDocById(
        db.collection("announcements"),
        announcement._id,
      );
      await logActivity(db, req, {
        action: "announcement_status_changed",
        targetType: "announcement",
        targetId: announcement._id,
        details: { from, to: data.status },
      });
      // Phase 11: only the transition INTO published notifies — a
      // re-save of an already-published announcement stays quiet.
      if (from !== "published" && data.status === "published") {
        await notifyAllActiveUsers(
          db,
          "announcement",
          { title: announcement.title ?? null },
          "/announcements",
          { relatedType: "announcement", relatedId: idOf(announcement) },
          { excludeId: req.user.userId },
        );
      }
      return res
        .status(200)
        .json({ announcement: shapeAdminAnnouncement(updated) });
    } catch (error) {
      console.error("[announcement status] failed:", error);
      return res.status(500).json({
        code: "SERVER_ERROR",
        message: "Could not change the announcement status.",
      });
    }
  },
);

/** DELETE /announcements/:id — hard delete (logged first, like tournaments). */
app.delete(
  "/announcements/:id",
  verifyJWT,
  requireRole("admin"),
  async (req, res) => {
    try {
      const db = await getDb();
      const announcement = await findDocById(
        db.collection("announcements"),
        req.params.id,
      );
      if (!announcement) return res.status(404).json({ code: "NOT_FOUND" });
      await logActivity(db, req, {
        action: "announcement_deleted",
        targetType: "announcement",
        targetId: announcement._id,
        details: { title: announcement.title ?? null },
      });
      await db.collection("announcements").deleteOne({ _id: announcement._id });
      return res.status(200).json({ ok: true });
    } catch (error) {
      console.error("[announcement delete] failed:", error);
      return res.status(500).json({
        code: "SERVER_ERROR",
        message: "Could not delete the announcement.",
      });
    }
  },
);

// --- Activity logs (admin read) ------------------------------------------------

/**
 * GET /admin/activity-logs — newest first, paginated. Filters:
 * ?q= (action OR targetType substring), ?action= (exact),
 * ?actorId= (exact), ?userId= (actorId OR targetId equals).
 */
app.get(
  "/admin/activity-logs",
  verifyJWT,
  requireRole("admin"),
  async (req, res) => {
    try {
      const db = await getDb();
      let logs = await db.collection("activity_logs").find({}).toArray();
      const { q, action, actorId, userId } = req.query;
      if (q) {
        const needle = String(q).toLowerCase();
        logs = logs.filter(
          (log) =>
            String(log.action ?? "")
              .toLowerCase()
              .includes(needle) ||
            String(log.targetType ?? "")
              .toLowerCase()
              .includes(needle),
        );
      }
      if (action) logs = logs.filter((log) => log.action === action);
      if (actorId)
        logs = logs.filter(
          (log) => String(log.actorId ?? "") === String(actorId),
        );
      if (userId)
        logs = logs.filter(
          (log) =>
            String(log.actorId ?? "") === String(userId) ||
            String(log.targetId ?? "") === String(userId),
        );
      logs = sortNewestFirst(logs, "createdAt");
      const total = logs.length;
      const { page, limit, skip } = parsePagination(req);
      return res.status(200).json({
        logs: await shapeActivityLogs(db, logs.slice(skip, skip + limit)),
        total,
        page,
        limit,
      });
    } catch (error) {
      console.error("[admin activity logs] failed:", error);
      return res.status(500).json({
        code: "SERVER_ERROR",
        message: "Could not list activity logs.",
      });
    }
  },
);

// --- Admin system settings -------------------------------------------------------
//
// One document in the `settings` collection with key "app", holding
// the five plan sections. PATCH merges each provided section
// shallowly into the stored one. These are STORED preferences: this
// phase does not rewire other subsystems to consume them (standings
// points, registration defaults etc. keep their Phase 5/6 behavior);
// the README's Phase 8 section states exactly which fields exist and
// that they are stored-only for now.

const SETTINGS_SECTIONS = [
  "general",
  "tournament",
  "registration",
  "notification",
  "security",
];

const settingsSectionSchema = z.record(z.string(), z.unknown());

const patchAdminSettingsSchema = z
  .object({
    general: settingsSectionSchema.optional(),
    tournament: settingsSectionSchema.optional(),
    registration: settingsSectionSchema.optional(),
    notification: settingsSectionSchema.optional(),
    security: settingsSectionSchema.optional(),
  })
  .refine((data) => Object.keys(data).length > 0, {
    message: "At least one section is required.",
  });

/** The stored settings doc's sections, defaulting each to {}. */
async function loadAdminSettings(db) {
  const doc = await db.collection("settings").findOne({ key: "app" });
  const settings = {};
  for (const section of SETTINGS_SECTIONS) {
    const value = doc?.[section];
    settings[section] =
      value != null && typeof value === "object" && !Array.isArray(value)
        ? value
        : {};
  }
  return settings;
}

/** GET /admin/settings — the single app settings document (or defaults). */
app.get(
  "/admin/settings",
  verifyJWT,
  requireRole("admin"),
  async (req, res) => {
    try {
      const db = await getDb();
      return res.status(200).json({ settings: await loadAdminSettings(db) });
    } catch (error) {
      console.error("[admin settings read] failed:", error);
      return res.status(500).json({
        code: "SERVER_ERROR",
        message: "Could not load settings.",
      });
    }
  },
);

/** PATCH /admin/settings — shallow-merge the provided sections. */
app.patch(
  "/admin/settings",
  verifyJWT,
  requireRole("admin"),
  async (req, res) => {
    const data = validateBody(patchAdminSettingsSchema, req, res);
    if (!data) return;
    // A section must be a plain object — reject arrays explicitly
    // (a JSON array is never a valid settings section).
    for (const section of SETTINGS_SECTIONS) {
      if (data[section] !== undefined && Array.isArray(data[section])) {
        return res.status(400).json({
          code: "VALIDATION_ERROR",
          issues: [
            {
              path: [section],
              message: "Section must be an object.",
            },
          ],
        });
      }
    }
    try {
      const db = await getDb();
      const current = await loadAdminSettings(db);
      const merged = {};
      for (const section of SETTINGS_SECTIONS) {
        merged[section] = {
          ...current[section],
          ...(data[section] ?? {}),
        };
      }
      await db.collection("settings").updateOne(
        { key: "app" },
        {
          $set: {
            ...merged,
            updatedAt: new Date(),
            updatedBy: String(req.user.userId),
          },
          $setOnInsert: { key: "app" },
        },
        { upsert: true },
      );
      await logActivity(db, req, {
        action: "settings_updated",
        targetType: "settings",
        targetId: "app",
        details: { sections: Object.keys(data) },
      });
      return res.status(200).json({ settings: merged });
    } catch (error) {
      console.error("[admin settings update] failed:", error);
      return res.status(500).json({
        code: "SERVER_ERROR",
        message: "Could not save settings.",
      });
    }
  },
);

// ---------------------------------------------------------------------------
// 8e. Phase 9 — Matches, Live Scoring (single-scorer lock) & Results.
//
// MATCHES: tournament fixtures may only be created between two teams
// that hold an APPROVED application for the tournament (Round 3);
// standalone NORMAL matches (no tournament) need only approved teams.
// Admins manage everything;
// a moderator may create fixtures and reschedule (date/time/venue)
// only matches assigned to them. Status changes are restricted:
// -> live happens ONLY via POST /matches/:id/start (by the scorer),
// -> completed happens ONLY via result verification.
//
// SCORER LOCK (the user's core rule — only ONE moderator enters runs
// at a time): the lock lives on the match document itself
// (scorerId / scorerName / scorerLockedAt / scorerHeartbeatAt). The
// holder must heartbeat; a heartbeat older than LOCK_STALE_MS (60s)
// makes the lock stale and claimable by another moderator/admin. Only
// the lock holder may start the match, PATCH the score or (as a
// moderator) submit the result. Every score save is broadcast over
// Socket.io to the public room `match:<matchId>`.
//
// RESULTS: submitted from a LIVE match -> "pending"; an admin verifies
// (match -> completed, standings take effect — computeStandings()
// prefers stored `standings` rows, so verification DELETES the
// tournament's stored rows and the table is recomputed from verified
// results) or rejects with a reason (match.resultStatus -> "none",
// the match stays live and a corrected result can be submitted; the
// rejected doc is kept for audit and never blocks resubmission).
// ---------------------------------------------------------------------------

const LOCK_STALE_MS = 60_000;

const MATCH_STATUSES = [
  "scheduled",
  "live",
  "completed",
  "postponed",
  "cancelled",
];

/** Status changes allowed through PATCH /matches/:id/status (admin).
 *  -> live and -> completed are deliberately absent: they happen only
 *  via the scorer start and via result verification. */
const MATCH_STATUS_TRANSITIONS = {
  scheduled: ["postponed", "cancelled"],
  postponed: ["scheduled"],
  live: ["postponed", "cancelled"],
  completed: [],
  cancelled: [],
};

/** The fresh lock holder of a match, or null when the lock is free or
 *  stale (heartbeat older than LOCK_STALE_MS). */
function activeScorer(match) {
  if (!match?.scorerId || !match.scorerHeartbeatAt) return null;
  const heartbeat = new Date(match.scorerHeartbeatAt).getTime();
  if (Number.isNaN(heartbeat) || Date.now() - heartbeat > LOCK_STALE_MS) {
    return null;
  }
  return {
    scorerId: String(match.scorerId),
    scorerName: match.scorerName ?? null,
    lockedAt: match.scorerLockedAt ?? null,
    heartbeatAt: match.scorerHeartbeatAt ?? null,
  };
}

function isLockStale(match) {
  if (!match?.scorerId) return false;
  return activeScorer(match) === null;
}

/** Overs are stored as overs.balls (one decimal, balls digit 0..5). */
function isValidOvers(overs) {
  if (typeof overs !== "number" || !Number.isFinite(overs) || overs < 0) {
    return false;
  }
  const tenths = Math.round(overs * 10);
  if (Math.abs(overs * 10 - tenths) > 1e-9) return false;
  return tenths % 10 <= 5;
}

const teamScoreSchema = z.object({
  runs: z.number().int().min(0).max(999),
  wickets: z.number().int().min(0).max(10),
  overs: z.number().refine(isValidOvers, {
    message:
      "Overs must be >= 0 with at most one decimal and a balls digit of 0-5 (e.g. 12.3).",
  }),
});

// One scorecard innings — validated LOOSELY (passthrough) so the
// scorer client can evolve its entry shapes without a server deploy.
const scorecardInningsSchema = z
  .object({
    inningsNo: z.number().int().min(1).optional(),
    battingTeamId: z.string().min(1).optional(),
    maxOvers: z.number().nonnegative().optional(),
    batting: z.array(z.object({}).passthrough()).optional(),
    bowling: z.array(z.object({}).passthrough()).optional(),
    extras: z.object({}).passthrough().optional(),
  })
  .passthrough();

const liveScoreSchema = z.object({
  teamA: teamScoreSchema,
  teamB: teamScoreSchema,
  currentInnings: z.union([z.literal(1), z.literal(2)]),
  battingTeamId: z.string().min(1),
  note: z.string().max(200).optional(),
  // Optional full scorecard + who is at the crease / bowling now.
  scorecard: z.array(scorecardInningsSchema).optional(),
  strikerId: z.string().nullable().optional(),
  nonStrikerId: z.string().nullable().optional(),
  bowlerId: z.string().nullable().optional(),
});

/** The authenticated match shape: the public shape plus management
 *  fields. The scorer block exposes only a FRESH lock (a stale lock is
 *  reported as no scorer, with scorerStale flagging that a stale
 *  record exists). scorerId appears here — authenticated surface only,
 *  never in the public shape. */
function authMatch(
  m,
  { teamMap, tournamentMap, verifiedResult, moderatorName },
) {
  const lock = activeScorer(m);
  return {
    ...publicMatch(m, { teamMap, tournamentMap, verifiedResult }),
    matchNumber: m.matchNumber ?? null,
    assignedModeratorId:
      m.assignedModeratorId != null ? String(m.assignedModeratorId) : null,
    assignedModeratorName: moderatorName ?? null,
    resultStatus: m.resultStatus ?? "none",
    scorer: lock
      ? {
          scorerId: lock.scorerId,
          scorerName: lock.scorerName,
          lockedAt: lock.lockedAt,
          heartbeatAt: lock.heartbeatAt,
        }
      : null,
    scorerStale: isLockStale(m),
    createdAt: m.createdAt ?? null,
    updatedAt: m.updatedAt ?? null,
  };
}

async function shapeAuthMatches(db, matches) {
  const teamMap = await loadTeamMap(db);
  const tournamentMap = await loadTournamentMap(db);
  const resultsByMatch = await getVerifiedResultsByMatch(
    db,
    matches.map((m) => m._id),
  );
  const shaped = [];
  for (const m of matches) {
    shaped.push(
      authMatch(m, {
        teamMap,
        tournamentMap,
        verifiedResult: resultsByMatch.get(String(m._id)) ?? null,
        moderatorName:
          m.assignedModeratorId != null
            ? await publicUserName(db, m.assignedModeratorId)
            : null,
      }),
    );
  }
  return shaped;
}

function sortMatches(matches) {
  return [...matches].sort(
    (a, b) =>
      String(a.date ?? "").localeCompare(String(b.date ?? "")) ||
      String(a.time ?? "").localeCompare(String(b.time ?? "")) ||
      (a.matchNumber ?? 0) - (b.matchNumber ?? 0),
  );
}

async function loadMatchById(db, id) {
  return findDocById(db.collection("matches"), id);
}

/** True when the team holds an APPROVED application for the tournament
 *  (Modification Round 3 — this replaces the old approved-registration
 *  check; the underlying collection is still `registrations`). */
async function hasApprovedApplication(db, tournamentId, teamId) {
  const registrations = await db
    .collection("registrations")
    .find({ status: "approved" })
    .toArray();
  return registrations.some(
    (r) => sameId(r.tournamentId, tournamentId) && sameId(r.teamId, teamId),
  );
}

/**
 * Fixture clash probe (Modification Round 3): true when either team
 * already has a NON-CANCELLED match on the same calendar date with
 * the same start-time string. Deliberately this simple (same date +
 * same time string); callers surface it as a WARNING, never a block.
 */
async function findScheduleClash(
  db,
  { teamAId, teamBId, date, time, excludeMatchId },
) {
  if (!date || time == null || time === "") return false;
  const matches = await db.collection("matches").find({}).toArray();
  return matches.some((m) => {
    if (excludeMatchId != null && sameId(m._id, excludeMatchId)) return false;
    if ((m.status ?? "") === "cancelled") return false;
    if (m.date !== date || (m.time ?? null) !== time) return false;
    return (
      sameId(m.teamAId, teamAId) ||
      sameId(m.teamBId, teamAId) ||
      sameId(m.teamAId, teamBId) ||
      sameId(m.teamBId, teamBId)
    );
  });
}

/** Validate an assignedModeratorId: must be an existing user holding
 *  the moderator role. Returns { user } or { error: {status, body} }. */
async function validateModeratorId(db, moderatorId) {
  const user = await findUserById(db, moderatorId);
  if (!user || !(user.roles ?? []).includes("moderator")) {
    return {
      error: {
        status: 400,
        body: {
          code: "INVALID_MODERATOR",
          message:
            "assignedModeratorId must be a user with the moderator role.",
        },
      },
    };
  }
  return { user };
}

/** Broadcast the match's public shape to its live room. */
async function emitMatchUpdated(db, match, events = ["match-updated"]) {
  try {
    const [shaped] = await shapeMatches(db, [match]);
    for (const event of events) {
      io.to(`match:${idOf(match)}`).emit(event, shaped);
    }
    return shaped;
  } catch (error) {
    console.error("[socket] match broadcast failed:", error);
    return null;
  }
}

const ANY_ROLE = ["admin", "captain", "moderator", "player"];

// --- Matches: create / read ---------------------------------------------------

const createMatchSchema = z.object({
  // Modification Round 3: optional — absent/null creates a NORMAL
  // (standalone) match; present creates a TOURNAMENT match.
  tournamentId: z.string().min(1).nullable().optional(),
  teamAId: z.string().min(1),
  teamBId: z.string().min(1),
  date: z.string().min(1),
  time: z.string().optional(),
  venue: z.string().optional(),
  round: z.string().optional(),
  matchNumber: z.number().int().nonnegative().optional(),
  format: z.string().optional(),
  assignedModeratorId: z.string().min(1).nullable().optional(),
});

/**
 * POST /matches — admin OR moderator (Modification Round 3: the
 * tournament is OPTIONAL). With a tournamentId the match is a
 * TOURNAMENT match and both teams must hold an APPROVED application
 * for it (409 TEAM_NOT_APPROVED_FOR_TOURNAMENT) — fixtures are only
 * ever created from approved applicants. Without one it is a NORMAL
 * match and the teams only need to exist and be approved/active
 * teams (409 TEAM_NOT_APPROVED). The stored `kind` is explicit.
 * A same-date + same-time fixture for either team is reported back
 * as warnings: ["TEAM_SCHEDULE_CLASH"] — a warning, never a block.
 */
app.post(
  "/matches",
  verifyJWT,
  requireRole("admin", "moderator"),
  async (req, res) => {
    const data = validateBody(createMatchSchema, req, res);
    if (!data) return;
    try {
      const db = await getDb();
      let tournament = null;
      if (data.tournamentId != null) {
        tournament = await findDocById(
          db.collection("tournaments"),
          data.tournamentId,
        );
        if (!tournament) {
          return res.status(404).json({
            code: "NOT_FOUND",
            message: "Tournament not found.",
          });
        }
      }
      const teamA = await findDocById(db.collection("teams"), data.teamAId);
      if (!teamA) {
        return res
          .status(404)
          .json({ code: "NOT_FOUND", message: "teamAId team not found." });
      }
      const teamB = await findDocById(db.collection("teams"), data.teamBId);
      if (!teamB) {
        return res
          .status(404)
          .json({ code: "NOT_FOUND", message: "teamBId team not found." });
      }
      if (sameId(teamA._id, teamB._id)) {
        return res.status(400).json({
          code: "SAME_TEAM",
          message: "teamAId and teamBId must be two different teams.",
        });
      }
      if (tournament) {
        for (const team of [teamA, teamB]) {
          if (!(await hasApprovedApplication(db, tournament._id, team._id))) {
            return res.status(409).json({
              code: "TEAM_NOT_APPROVED_FOR_TOURNAMENT",
              message:
                "Both teams must hold an approved application for this tournament.",
              teamId: idOf(team),
            });
          }
        }
      } else {
        for (const team of [teamA, teamB]) {
          if (!PUBLIC_TEAM_STATUSES.includes(team.status ?? "")) {
            return res.status(409).json({
              code: "TEAM_NOT_APPROVED",
              message: "Both teams must be approved/active teams.",
              teamId: idOf(team),
            });
          }
        }
      }
      let assignedModeratorId = null;
      if (data.assignedModeratorId != null) {
        const check = await validateModeratorId(db, data.assignedModeratorId);
        if (check.error) {
          return res.status(check.error.status).json(check.error.body);
        }
        assignedModeratorId = String(check.user._id);
      }

      const now = new Date();
      const doc = {
        tournamentId: tournament ? idOf(tournament) : null,
        kind: tournament ? "tournament" : "normal",
        teamAId: idOf(teamA),
        teamBId: idOf(teamB),
        // Name/logo snapshots: if a team is later deleted, old
        // fixtures still display who played instead of "—".
        teamAName: teamA.name ?? null,
        teamBName: teamB.name ?? null,
        teamALogoUrl: teamA.logoUrl ?? null,
        teamBLogoUrl: teamB.logoUrl ?? null,
        date: data.date,
        time: data.time ?? null,
        venue: data.venue ?? null,
        round: data.round ?? null,
        matchNumber: data.matchNumber ?? null,
        format: data.format ?? tournament?.format ?? null,
        status: "scheduled",
        assignedModeratorId,
        liveScore: null,
        scorerId: null,
        scorerName: null,
        scorerLockedAt: null,
        scorerHeartbeatAt: null,
        resultStatus: "none",
        createdBy: req.user.userId,
        createdAt: now,
        updatedAt: now,
      };
      const result = await db.collection("matches").insertOne(doc);
      const created = { ...doc, _id: result.insertedId };
      await logActivity(db, req, {
        action: "match_created",
        targetType: "match",
        targetId: created._id,
        details: {
          tournamentId: doc.tournamentId,
          teamAId: doc.teamAId,
          teamBId: doc.teamBId,
          date: doc.date,
        },
      });
      // Phase 11: both squads (players + captains) hear the fixture.
      await notifyUsers(
        db,
        await matchTeamMemberIds(db, created),
        "match_scheduled",
        {
          teamAName: teamA.name ?? null,
          teamBName: teamB.name ?? null,
          date: doc.date ?? null,
        },
        `/matches/${idOf(created)}`,
        { relatedType: "match", relatedId: idOf(created) },
        { excludeId: req.user.userId },
      );
      const [shaped] = await shapeAuthMatches(db, [created]);
      // Round 3: fixture clash is a warning in the success response.
      const warnings = (await findScheduleClash(db, {
        teamAId: doc.teamAId,
        teamBId: doc.teamBId,
        date: doc.date,
        time: doc.time,
        excludeMatchId: created._id,
      }))
        ? ["TEAM_SCHEDULE_CLASH"]
        : [];
      return res.status(201).json({ match: shaped, warnings });
    } catch (error) {
      console.error("[match create] failed:", error);
      return res
        .status(500)
        .json({ code: "SERVER_ERROR", message: "Could not create match." });
    }
  },
);

/** GET /matches — any authenticated role; ?tournamentId= ?teamId= ?status= ?date= ?kind= */
app.get("/matches", verifyJWT, requireRole(...ANY_ROLE), async (req, res) => {
  try {
    const db = await getDb();
    let matches = await db.collection("matches").find({}).toArray();
    const { tournamentId, teamId, status, date, kind } = req.query;
    if (kind === "tournament" || kind === "normal")
      matches = matches.filter((m) => matchKindOf(m) === kind);
    if (tournamentId)
      matches = matches.filter((m) => sameId(m.tournamentId, tournamentId));
    if (teamId)
      matches = matches.filter(
        (m) => sameId(m.teamAId, teamId) || sameId(m.teamBId, teamId),
      );
    if (status) matches = matches.filter((m) => m.status === status);
    if (date) matches = matches.filter((m) => m.date === date);
    return res
      .status(200)
      .json({ matches: await shapeAuthMatches(db, sortMatches(matches)) });
  } catch (error) {
    console.error("[matches list] failed:", error);
    return res
      .status(500)
      .json({ code: "SERVER_ERROR", message: "Could not load matches." });
  }
});

/** GET /matches/:id — any authenticated role. */
app.get(
  "/matches/:id",
  verifyJWT,
  requireRole(...ANY_ROLE),
  async (req, res) => {
    try {
      const db = await getDb();
      const match = await loadMatchById(db, req.params.id);
      if (!match) return res.status(404).json({ code: "NOT_FOUND" });
      const [shaped] = await shapeAuthMatches(db, [match]);
      return res.status(200).json({ match: shaped });
    } catch (error) {
      console.error("[match details] failed:", error);
      return res
        .status(500)
        .json({ code: "SERVER_ERROR", message: "Could not load match." });
    }
  },
);

// --- Matches: edit / status / delete ------------------------------------------

const adminPatchMatchSchema = z.object({
  // Round 3: nullable — setting null turns the match into a NORMAL
  // match; setting an id turns it into a TOURNAMENT match.
  tournamentId: z.string().min(1).nullable().optional(),
  teamAId: z.string().min(1).optional(),
  teamBId: z.string().min(1).optional(),
  date: z.string().min(1).optional(),
  time: z.string().nullable().optional(),
  venue: z.string().nullable().optional(),
  round: z.string().nullable().optional(),
  matchNumber: z.number().int().nonnegative().nullable().optional(),
  format: z.string().nullable().optional(),
  assignedModeratorId: z.string().min(1).nullable().optional(),
});

const moderatorPatchMatchSchema = z.object({
  date: z.string().min(1).optional(),
  time: z.string().nullable().optional(),
  venue: z.string().nullable().optional(),
});

/**
 * PATCH /matches/:id — admin: any field (fixtures of a live/completed
 * match are frozen: 409 MATCH_ALREADY_STARTED). Moderator: only a
 * match assigned to them, and only date/time/venue (any other field
 * is a 403 FORBIDDEN_FIELD, Phase 6 pattern). Status never changes
 * here — see the /status endpoint and the scorer flow.
 */
app.patch(
  "/matches/:id",
  verifyJWT,
  requireRole("admin", "moderator"),
  async (req, res) => {
    try {
      const db = await getDb();
      const match = await loadMatchById(db, req.params.id);
      if (!match) return res.status(404).json({ code: "NOT_FOUND" });

      let updates = {};
      if (isAdmin(req)) {
        const data = validateBody(adminPatchMatchSchema, req, res);
        if (!data) return;

        const tournamentChanging =
          data.tournamentId !== undefined &&
          (data.tournamentId == null
            ? match.tournamentId != null
            : !sameId(data.tournamentId, match.tournamentId));
        const teamsChanging =
          (data.teamAId !== undefined &&
            !sameId(data.teamAId, match.teamAId)) ||
          (data.teamBId !== undefined &&
            !sameId(data.teamBId, match.teamBId)) ||
          tournamentChanging;
        if (
          teamsChanging &&
          (match.status === "live" || match.status === "completed")
        ) {
          return res.status(409).json({
            code: "MATCH_ALREADY_STARTED",
            message:
              "Teams/tournament of a live or completed match cannot be changed.",
          });
        }

        let tournament = null;
        if (data.tournamentId !== undefined) {
          if (data.tournamentId === null) {
            // Round 3: detaching the tournament makes it a NORMAL match.
            updates.tournamentId = null;
            updates.kind = "normal";
          } else {
            tournament = await findDocById(
              db.collection("tournaments"),
              data.tournamentId,
            );
            if (!tournament) {
              return res.status(404).json({
                code: "NOT_FOUND",
                message: "Tournament not found.",
              });
            }
            updates.tournamentId = idOf(tournament);
            updates.kind = "tournament";
          }
        }
        const nextTeamAId = data.teamAId ?? match.teamAId;
        const nextTeamBId = data.teamBId ?? match.teamBId;
        if (data.teamAId !== undefined || data.teamBId !== undefined) {
          const teamA = await findDocById(db.collection("teams"), nextTeamAId);
          if (!teamA) {
            return res.status(404).json({
              code: "NOT_FOUND",
              message: "teamAId team not found.",
            });
          }
          const teamB = await findDocById(db.collection("teams"), nextTeamBId);
          if (!teamB) {
            return res.status(404).json({
              code: "NOT_FOUND",
              message: "teamBId team not found.",
            });
          }
          if (sameId(teamA._id, teamB._id)) {
            return res.status(400).json({
              code: "SAME_TEAM",
              message: "teamAId and teamBId must be two different teams.",
            });
          }
          updates.teamAId = idOf(teamA);
          updates.teamBId = idOf(teamB);
          updates.teamAName = teamA.name ?? null;
          updates.teamBName = teamB.name ?? null;
          updates.teamALogoUrl = teamA.logoUrl ?? null;
          updates.teamBLogoUrl = teamB.logoUrl ?? null;
        }
        if (teamsChanging) {
          const effectiveTournamentId =
            updates.tournamentId !== undefined
              ? updates.tournamentId
              : match.tournamentId;
          const effectiveA = updates.teamAId ?? match.teamAId;
          const effectiveB = updates.teamBId ?? match.teamBId;
          if (effectiveTournamentId != null) {
            // Tournament match: approved applications required.
            for (const teamId of [effectiveA, effectiveB]) {
              if (
                !(await hasApprovedApplication(
                  db,
                  effectiveTournamentId,
                  teamId,
                ))
              ) {
                return res.status(409).json({
                  code: "TEAM_NOT_APPROVED_FOR_TOURNAMENT",
                  message:
                    "Both teams must hold an approved application for this tournament.",
                  teamId: String(teamId),
                });
              }
            }
          } else {
            // Normal match: teams only need to be approved/active.
            for (const teamId of [effectiveA, effectiveB]) {
              const team = await findDocById(db.collection("teams"), teamId);
              if (!team) {
                return res.status(404).json({
                  code: "NOT_FOUND",
                  message: "Team not found.",
                });
              }
              if (!PUBLIC_TEAM_STATUSES.includes(team.status ?? "")) {
                return res.status(409).json({
                  code: "TEAM_NOT_APPROVED",
                  message: "Both teams must be approved/active teams.",
                  teamId: String(teamId),
                });
              }
            }
          }
        }
        if (data.assignedModeratorId !== undefined) {
          if (data.assignedModeratorId === null) {
            updates.assignedModeratorId = null;
          } else {
            const check = await validateModeratorId(
              db,
              data.assignedModeratorId,
            );
            if (check.error) {
              return res.status(check.error.status).json(check.error.body);
            }
            updates.assignedModeratorId = String(check.user._id);
          }
        }
        for (const field of [
          "date",
          "time",
          "venue",
          "round",
          "matchNumber",
          "format",
        ]) {
          if (data[field] !== undefined) updates[field] = data[field];
        }
      } else {
        // Moderator: own assigned matches only, schedule fields only.
        if (!sameId(match.assignedModeratorId, req.user.userId)) {
          return res.status(403).json({
            code: "FORBIDDEN",
            message: "Moderators may only edit matches assigned to them.",
          });
        }
        const sentFields = Object.keys(req.body ?? {});
        const forbidden = sentFields.filter(
          (field) => !["date", "time", "venue"].includes(field),
        );
        if (forbidden.length) {
          return res.status(403).json({
            code: "FORBIDDEN_FIELD",
            message: "Moderators may only edit date, time and venue.",
            fields: forbidden,
          });
        }
        const data = validateBody(moderatorPatchMatchSchema, req, res);
        if (!data) return;
        for (const field of ["date", "time", "venue"]) {
          if (data[field] !== undefined) updates[field] = data[field];
        }
      }

      updates.updatedAt = new Date();
      await db
        .collection("matches")
        .updateOne({ _id: match._id }, { $set: updates });
      const updated = await loadMatchById(db, match._id);
      await logActivity(db, req, {
        action: "match_updated",
        targetType: "match",
        targetId: match._id,
        details: {
          fields: Object.keys(updates).filter((f) => f !== "updatedAt"),
        },
      });
      await emitMatchUpdated(db, updated);
      const [shaped] = await shapeAuthMatches(db, [updated]);
      // Round 3: when the schedule or the teams changed, a fixture
      // clash comes back as a warning (never a block).
      const scheduleTouched =
        updates.date !== undefined ||
        updates.time !== undefined ||
        updates.teamAId !== undefined ||
        updates.teamBId !== undefined ||
        updates.tournamentId !== undefined;
      const warnings =
        scheduleTouched &&
        (await findScheduleClash(db, {
          teamAId: updated.teamAId,
          teamBId: updated.teamBId,
          date: updated.date,
          time: updated.time ?? null,
          excludeMatchId: updated._id,
        }))
          ? ["TEAM_SCHEDULE_CLASH"]
          : [];
      return res.status(200).json({ match: shaped, warnings });
    } catch (error) {
      console.error("[match update] failed:", error);
      return res
        .status(500)
        .json({ code: "SERVER_ERROR", message: "Could not update match." });
    }
  },
);

const matchStatusSchema = z.object({
  status: z.enum(MATCH_STATUSES),
});

/**
 * PATCH /matches/:id/status — admin only, restricted transitions.
 * -> live only via POST /matches/:id/start; -> completed only via
 * result verification. Leaving live/scheduled for postponed/cancelled
 * clears any scorer lock.
 */
app.patch(
  "/matches/:id/status",
  verifyJWT,
  requireRole("admin"),
  async (req, res) => {
    const data = validateBody(matchStatusSchema, req, res);
    if (!data) return;
    try {
      const db = await getDb();
      const match = await loadMatchById(db, req.params.id);
      if (!match) return res.status(404).json({ code: "NOT_FOUND" });
      const from = match.status ?? "scheduled";
      const allowed = MATCH_STATUS_TRANSITIONS[from] ?? [];
      if (!allowed.includes(data.status)) {
        return res.status(409).json({
          code: "INVALID_TRANSITION",
          message: `A ${from} match cannot become ${data.status} here. Going live happens via the scorer start; completion happens via result verification.`,
          allowed,
        });
      }
      const updates = { status: data.status, updatedAt: new Date() };
      if (match.scorerId) {
        updates.scorerId = null;
        updates.scorerName = null;
        updates.scorerLockedAt = null;
        updates.scorerHeartbeatAt = null;
      }
      await db
        .collection("matches")
        .updateOne({ _id: match._id }, { $set: updates });
      const updated = await loadMatchById(db, match._id);
      await logActivity(db, req, {
        action: "match_status_changed",
        targetType: "match",
        targetId: match._id,
        details: { from, to: data.status },
      });
      await emitMatchUpdated(db, updated);
      const [shaped] = await shapeAuthMatches(db, [updated]);
      return res.status(200).json({ match: shaped });
    } catch (error) {
      console.error("[match status] failed:", error);
      return res.status(500).json({
        code: "SERVER_ERROR",
        message: "Could not change match status.",
      });
    }
  },
);

/** DELETE /matches/:id — admin only; blocked once any result exists. */
app.delete(
  "/matches/:id",
  verifyJWT,
  requireRole("admin"),
  async (req, res) => {
    try {
      const db = await getDb();
      const match = await loadMatchById(db, req.params.id);
      if (!match) return res.status(404).json({ code: "NOT_FOUND" });
      const allResults = await db.collection("results").find({}).toArray();
      const hasResult = allResults.some((r) => sameId(r.matchId, match._id));
      if (hasResult) {
        return res.status(409).json({
          code: "MATCH_HAS_RESULT",
          message: "A match with a result cannot be deleted.",
        });
      }
      await db.collection("matches").deleteOne({ _id: match._id });
      await logActivity(db, req, {
        action: "match_deleted",
        targetType: "match",
        targetId: match._id,
        details: { tournamentId: match.tournamentId ?? null },
      });
      return res.status(200).json({ ok: true });
    } catch (error) {
      console.error("[match delete] failed:", error);
      return res
        .status(500)
        .json({ code: "SERVER_ERROR", message: "Could not delete match." });
    }
  },
);

// --- Scorer lock + live score ---------------------------------------------------

/**
 * POST /matches/:id/scorer/claim — moderator OR admin. Takes the lock
 * when it is free, stale, or already the requester's; a FRESH lock
 * held by someone else is a 409 SCORER_LOCKED.
 */
app.post(
  "/matches/:id/scorer/claim",
  verifyJWT,
  requireRole("moderator", "admin"),
  async (req, res) => {
    try {
      const db = await getDb();
      const match = await loadMatchById(db, req.params.id);
      if (!match) return res.status(404).json({ code: "NOT_FOUND" });
      if (match.status !== "scheduled" && match.status !== "live") {
        return res.status(409).json({
          code: "MATCH_NOT_SCORABLE",
          message: "Only a scheduled or live match can be scored.",
        });
      }
      const lock = activeScorer(match);
      if (lock && lock.scorerId !== String(req.user.userId)) {
        return res.status(409).json({
          code: "SCORER_LOCKED",
          message: "Another scorer is already entering runs for this match.",
          lockedBy: lock.scorerName,
          lockedAt: lock.lockedAt,
        });
      }
      const me = await loadFreshUser(req);
      const now = new Date();
      const previousScorerId =
        match.scorerId != null ? String(match.scorerId) : null;
      const isMine = previousScorerId === String(req.user.userId);
      const tookOverStale =
        previousScorerId !== null && !isMine && lock === null;
      const updates = {
        scorerId: String(req.user.userId),
        scorerName: me?.name ?? null,
        scorerLockedAt:
          isMine && match.scorerLockedAt ? match.scorerLockedAt : now,
        scorerHeartbeatAt: now,
        updatedAt: now,
      };
      await db
        .collection("matches")
        .updateOne({ _id: match._id }, { $set: updates });
      if (tookOverStale) {
        await logActivity(db, req, {
          action: "scorer_lock_taken_over",
          targetType: "match",
          targetId: match._id,
          details: { previousScorerId },
        });
      } else if (!isMine) {
        await logActivity(db, req, {
          action: "scorer_claimed",
          targetType: "match",
          targetId: match._id,
          details: {},
        });
      }
      return res.status(200).json({
        scorerId: updates.scorerId,
        scorerName: updates.scorerName,
        isScorer: true,
        liveScore: match.liveScore ?? null,
        scorecard: match.scorecard ?? null,
        currentBatters: match.currentBatters ?? null,
        status: match.status,
      });
    } catch (error) {
      console.error("[scorer claim] failed:", error);
      return res.status(500).json({
        code: "SERVER_ERROR",
        message: "Could not claim the scorer lock.",
      });
    }
  },
);

/** POST /matches/:id/scorer/heartbeat — lock holder only; keeps the lock fresh. */
app.post(
  "/matches/:id/scorer/heartbeat",
  verifyJWT,
  requireRole("moderator", "admin"),
  async (req, res) => {
    try {
      const db = await getDb();
      const match = await loadMatchById(db, req.params.id);
      if (!match) return res.status(404).json({ code: "NOT_FOUND" });
      if (!sameId(match.scorerId, req.user.userId)) {
        return res.status(403).json({
          code: "NOT_SCORER",
          message: "Only the current scorer can heartbeat this lock.",
        });
      }
      const now = new Date();
      await db
        .collection("matches")
        .updateOne(
          { _id: match._id },
          { $set: { scorerHeartbeatAt: now, updatedAt: now } },
        );
      return res.status(200).json({ ok: true, heartbeatAt: now });
    } catch (error) {
      console.error("[scorer heartbeat] failed:", error);
      return res.status(500).json({
        code: "SERVER_ERROR",
        message: "Could not heartbeat the scorer lock.",
      });
    }
  },
);

/** POST /matches/:id/scorer/release — lock holder or admin. */
app.post(
  "/matches/:id/scorer/release",
  verifyJWT,
  requireRole("moderator", "admin"),
  async (req, res) => {
    try {
      const db = await getDb();
      const match = await loadMatchById(db, req.params.id);
      if (!match) return res.status(404).json({ code: "NOT_FOUND" });
      if (!isAdmin(req) && !sameId(match.scorerId, req.user.userId)) {
        return res.status(403).json({
          code: "NOT_SCORER",
          message:
            "Only the current scorer (or an admin) can release this lock.",
        });
      }
      await db.collection("matches").updateOne(
        { _id: match._id },
        {
          $set: {
            scorerId: null,
            scorerName: null,
            scorerLockedAt: null,
            scorerHeartbeatAt: null,
            updatedAt: new Date(),
          },
        },
      );
      await logActivity(db, req, {
        action: "scorer_released",
        targetType: "match",
        targetId: match._id,
        details: { releasedScorerId: match.scorerId ?? null },
      });
      return res.status(200).json({ ok: true });
    } catch (error) {
      console.error("[scorer release] failed:", error);
      return res.status(500).json({
        code: "SERVER_ERROR",
        message: "Could not release the scorer lock.",
      });
    }
  },
);

/** GET /matches/:id/scorer — who holds the lock (any authenticated role). */
app.get(
  "/matches/:id/scorer",
  verifyJWT,
  requireRole(...ANY_ROLE),
  async (req, res) => {
    try {
      const db = await getDb();
      const match = await loadMatchById(db, req.params.id);
      if (!match) return res.status(404).json({ code: "NOT_FOUND" });
      return res.status(200).json({
        scorerId: match.scorerId != null ? String(match.scorerId) : null,
        scorerName: match.scorerName ?? null,
        lockedAt: match.scorerLockedAt ?? null,
        heartbeatAt: match.scorerHeartbeatAt ?? null,
        isStale: isLockStale(match),
        isMine: sameId(match.scorerId, req.user.userId),
        liveScore: match.liveScore ?? null,
        scorecard: match.scorecard ?? null,
        currentBatters: match.currentBatters ?? null,
      });
    } catch (error) {
      console.error("[scorer state] failed:", error);
      return res.status(500).json({
        code: "SERVER_ERROR",
        message: "Could not load scorer state.",
      });
    }
  },
);

/**
 * POST /matches/:id/start — lock holder only. scheduled -> live and
 * initializes the live score. This is the ONLY way a match goes live.
 */
app.post(
  "/matches/:id/start",
  verifyJWT,
  requireRole("moderator", "admin"),
  async (req, res) => {
    try {
      const db = await getDb();
      const match = await loadMatchById(db, req.params.id);
      if (!match) return res.status(404).json({ code: "NOT_FOUND" });
      if (!sameId(match.scorerId, req.user.userId)) {
        return res.status(403).json({
          code: "NOT_SCORER",
          message: "Only the scorer holding the lock can start this match.",
        });
      }
      if (!activeScorer(match)) {
        return res.status(409).json({
          code: "LOCK_EXPIRED",
          message: "Your scorer lock has expired — claim it again.",
        });
      }
      if (match.status !== "scheduled") {
        return res.status(409).json({
          code: "INVALID_TRANSITION",
          message: `A ${match.status} match cannot be started.`,
          allowed: [],
        });
      }
      const now = new Date();
      const liveScore = match.liveScore ?? {
        teamA: { runs: 0, wickets: 0, overs: 0 },
        teamB: { runs: 0, wickets: 0, overs: 0 },
        currentInnings: 1,
        battingTeamId: String(match.teamAId),
        note: "",
        updatedAt: now.toISOString(),
        updatedBy: String(req.user.userId),
      };
      await db
        .collection("matches")
        .updateOne(
          { _id: match._id },
          { $set: { status: "live", liveScore, updatedAt: now } },
        );
      const updated = await loadMatchById(db, match._id);
      await logActivity(db, req, {
        action: "match_started",
        targetType: "match",
        targetId: match._id,
        details: {},
      });
      await emitMatchUpdated(db, updated);
      // Phase 11: both squads hear the match is now live.
      await notifyUsers(
        db,
        await matchTeamMemberIds(db, updated),
        "match_live",
        await teamNamesForMatch(db, updated),
        `/matches/${idOf(updated)}`,
        { relatedType: "match", relatedId: idOf(updated) },
        { excludeId: req.user.userId },
      );
      const [shaped] = await shapeAuthMatches(db, [updated]);
      return res.status(200).json({ match: shaped });
    } catch (error) {
      console.error("[match start] failed:", error);
      return res
        .status(500)
        .json({ code: "SERVER_ERROR", message: "Could not start match." });
    }
  },
);

/**
 * PATCH /matches/:id/score — lock holder only, full liveScore snapshot.
 * The requester's own stale lock is a 409 LOCK_EXPIRED (re-claim);
 * anyone else is a 403 NOT_SCORER. Broadcasts "score-updated" with
 * the public match shape to room match:<id>.
 */
app.patch(
  "/matches/:id/score",
  verifyJWT,
  requireRole("moderator", "admin"),
  async (req, res) => {
    try {
      const db = await getDb();
      const match = await loadMatchById(db, req.params.id);
      if (!match) return res.status(404).json({ code: "NOT_FOUND" });
      if (!sameId(match.scorerId, req.user.userId)) {
        return res.status(403).json({
          code: "NOT_SCORER",
          message: "Only the scorer holding the lock can update the score.",
        });
      }
      if (!activeScorer(match)) {
        return res.status(409).json({
          code: "LOCK_EXPIRED",
          message: "Your scorer lock has expired — claim it again.",
        });
      }
      if (match.status !== "live") {
        return res.status(409).json({
          code: "MATCH_NOT_LIVE",
          message: "The score can only be updated while the match is live.",
        });
      }
      const data = validateBody(liveScoreSchema, req, res);
      if (!data) return;
      if (
        !sameId(data.battingTeamId, match.teamAId) &&
        !sameId(data.battingTeamId, match.teamBId)
      ) {
        return res.status(400).json({
          code: "VALIDATION_ERROR",
          message: "battingTeamId must be one of the two match teams.",
        });
      }
      const now = new Date();
      const liveScore = {
        teamA: data.teamA,
        teamB: data.teamB,
        currentInnings: data.currentInnings,
        battingTeamId: String(data.battingTeamId),
        note: data.note ?? "",
        updatedAt: now.toISOString(),
        updatedBy: String(req.user.userId),
      };
      // Optional scorecard / current-batters snapshot, stored
      // alongside liveScore only when the client sends it.
      const extraUpdates = {};
      if (data.scorecard !== undefined) extraUpdates.scorecard = data.scorecard;
      if (
        data.strikerId !== undefined ||
        data.nonStrikerId !== undefined ||
        data.bowlerId !== undefined
      ) {
        extraUpdates.currentBatters = {
          strikerId: data.strikerId ?? match.currentBatters?.strikerId ?? null,
          nonStrikerId:
            data.nonStrikerId ?? match.currentBatters?.nonStrikerId ?? null,
          bowlerId: data.bowlerId ?? match.currentBatters?.bowlerId ?? null,
        };
      }
      // A score save is itself proof of activity — refresh the heartbeat.
      await db.collection("matches").updateOne(
        { _id: match._id },
        {
          $set: {
            liveScore,
            ...extraUpdates,
            scorerHeartbeatAt: now,
            updatedAt: now,
          },
        },
      );
      const updated = await loadMatchById(db, match._id);
      await emitMatchUpdated(db, updated, ["score-updated"]);
      return res.status(200).json({
        liveScore,
        scorecard: updated?.scorecard ?? null,
        currentBatters: updated?.currentBatters ?? null,
      });
    } catch (error) {
      console.error("[score update] failed:", error);
      return res
        .status(500)
        .json({ code: "SERVER_ERROR", message: "Could not update score." });
    }
  },
);

// --- Results ----------------------------------------------------------------------

function shapeResult(r, { match, teamMap, tournamentMap, submittedByName }) {
  return {
    id: idOf(r),
    matchId: r.matchId != null ? String(r.matchId) : null,
    tournamentId: r.tournamentId != null ? String(r.tournamentId) : null,
    tournamentName:
      (r.tournamentId != null &&
        tournamentMap.get(String(r.tournamentId))?.name) ??
      null,
    teamA: teamBrief(
      match?.teamAId != null ? teamMap.get(String(match.teamAId)) : null,
    ),
    teamB: teamBrief(
      match?.teamBId != null ? teamMap.get(String(match.teamBId)) : null,
    ),
    matchDate: match?.date ?? null,
    matchStatus: match?.status ?? null,
    teamAScore: r.teamAScore ?? null,
    teamBScore: r.teamBScore ?? null,
    winnerTeamId: r.winnerTeamId != null ? String(r.winnerTeamId) : null,
    isTie: r.isTie ?? r.winnerTeamId == null,
    resultSummary: r.resultSummary ?? null,
    manOfTheMatch: r.manOfTheMatch ?? null,
    scorecard: r.scorecard ?? null,
    submittedBy: r.submittedBy != null ? String(r.submittedBy) : null,
    submittedByName: submittedByName ?? null,
    status: r.status ?? null,
    rejectionReason: r.rejectionReason ?? null,
    verifiedBy: r.verifiedBy != null ? String(r.verifiedBy) : null,
    verifiedAt: r.verifiedAt ?? null,
    createdAt: r.createdAt ?? null,
    updatedAt: r.updatedAt ?? null,
  };
}

async function shapeResults(db, results) {
  const teamMap = await loadTeamMap(db);
  const tournamentMap = await loadTournamentMap(db);
  const matchDocs = await db.collection("matches").find({}).toArray();
  const matchMap = new Map(matchDocs.map((m) => [String(m._id), m]));
  const shaped = [];
  for (const r of results) {
    shaped.push(
      shapeResult(r, {
        match: r.matchId != null ? matchMap.get(String(r.matchId)) : null,
        teamMap,
        tournamentMap,
        submittedByName:
          r.submittedBy != null
            ? await publicUserName(db, r.submittedBy)
            : null,
      }),
    );
  }
  return shaped;
}

const createResultSchema = z.object({
  matchId: z.string().min(1),
  teamAScore: teamScoreSchema,
  teamBScore: teamScoreSchema,
  winnerTeamId: z.string().min(1).nullable().optional(),
  resultSummary: z.string().trim().min(1),
  manOfTheMatch: z.string().trim().min(1).optional(),
});

const patchResultSchema = z.object({
  teamAScore: teamScoreSchema.optional(),
  teamBScore: teamScoreSchema.optional(),
  winnerTeamId: z.string().min(1).nullable().optional(),
  resultSummary: z.string().trim().min(1).optional(),
  manOfTheMatch: z.string().trim().min(1).nullable().optional(),
});

function winnerIsValid(match, winnerTeamId) {
  return (
    winnerTeamId == null ||
    sameId(winnerTeamId, match.teamAId) ||
    sameId(winnerTeamId, match.teamBId)
  );
}

/**
 * POST /results — moderator (must hold the scorer lock) OR admin.
 * The match must be LIVE. One pending/verified result per match; a
 * rejected result never blocks a corrected resubmission.
 */
app.post(
  "/results",
  verifyJWT,
  requireRole("moderator", "admin"),
  async (req, res) => {
    const data = validateBody(createResultSchema, req, res);
    if (!data) return;
    try {
      const db = await getDb();
      const match = await loadMatchById(db, data.matchId);
      if (!match) {
        return res
          .status(404)
          .json({ code: "NOT_FOUND", message: "Match not found." });
      }
      if (match.status !== "live") {
        return res.status(409).json({
          code: "MATCH_NOT_LIVE",
          message: "A result can only be submitted from a live match.",
        });
      }
      if (!isAdmin(req)) {
        const lock = activeScorer(match);
        if (!lock || lock.scorerId !== String(req.user.userId)) {
          return res.status(403).json({
            code: "NOT_SCORER",
            message:
              "Only the moderator holding the scorer lock can submit this result.",
          });
        }
      }
      if (!winnerIsValid(match, data.winnerTeamId ?? null)) {
        return res.status(400).json({
          code: "INVALID_WINNER_TEAM",
          message: "winnerTeamId must be one of the two match teams.",
        });
      }
      const existing = await db.collection("results").find({}).toArray();
      const blocking = existing.some(
        (r) =>
          sameId(r.matchId, match._id) &&
          (r.status === "pending" || r.status === "verified"),
      );
      if (blocking) {
        return res.status(409).json({
          code: "RESULT_EXISTS",
          message: "This match already has a pending or verified result.",
        });
      }
      const now = new Date();
      const winnerTeamId = data.winnerTeamId ?? null;
      const doc = {
        matchId: idOf(match),
        tournamentId: match.tournamentId ?? null,
        teamAScore: data.teamAScore,
        teamBScore: data.teamBScore,
        winnerTeamId,
        isTie: winnerTeamId == null,
        resultSummary: data.resultSummary,
        manOfTheMatch: data.manOfTheMatch ?? null,
        // Copy the match's final scorecard (if the scorer kept one)
        // so verified results can feed NRR and player stats forever,
        // even after the live match document moves on.
        scorecard: match.scorecard ?? null,
        submittedBy: String(req.user.userId),
        status: "pending",
        rejectionReason: null,
        verifiedBy: null,
        verifiedAt: null,
        createdAt: now,
        updatedAt: now,
      };
      const inserted = await db.collection("results").insertOne(doc);
      const created = { ...doc, _id: inserted.insertedId };
      await db
        .collection("matches")
        .updateOne(
          { _id: match._id },
          { $set: { resultStatus: "pending", updatedAt: now } },
        );
      await logActivity(db, req, {
        action: "result_submitted",
        targetType: "result",
        targetId: created._id,
        details: { matchId: doc.matchId, tournamentId: doc.tournamentId },
      });
      // Phase 11: admins hear a result is waiting for verification.
      await notifyAdmins(
        db,
        "result_submitted",
        await teamNamesForMatch(db, match),
        "/admin/results",
        { relatedType: "result", relatedId: idOf(created) },
        { excludeId: req.user.userId },
      );
      const [shaped] = await shapeResults(db, [created]);
      return res.status(201).json({ result: shaped });
    } catch (error) {
      console.error("[result create] failed:", error);
      return res
        .status(500)
        .json({ code: "SERVER_ERROR", message: "Could not submit result." });
    }
  },
);

/** GET /results — any authenticated role; ?tournamentId= ?status= ?teamId= */
app.get("/results", verifyJWT, requireRole(...ANY_ROLE), async (req, res) => {
  try {
    const db = await getDb();
    let results = await db.collection("results").find({}).toArray();
    const { tournamentId, status, teamId, submittedBy } = req.query;
    if (tournamentId)
      results = results.filter((r) => sameId(r.tournamentId, tournamentId));
    if (status) results = results.filter((r) => r.status === status);
    // Phase 10: ?submittedBy= — "me" always means the caller. A raw
    // user id is honored ONLY for admins; a non-admin asking for
    // someone else's results is silently scoped to their own (the
    // response must never become a way to enumerate another
    // moderator's submissions by guessing ids).
    if (submittedBy) {
      const targetId =
        submittedBy === "me" || !isAdmin(req) ? req.user.userId : submittedBy;
      results = results.filter((r) => sameId(r.submittedBy, targetId));
    }
    if (teamId) {
      const matchDocs = await db.collection("matches").find({}).toArray();
      const matchMap = new Map(matchDocs.map((m) => [String(m._id), m]));
      results = results.filter((r) => {
        const m = r.matchId != null ? matchMap.get(String(r.matchId)) : null;
        return m && (sameId(m.teamAId, teamId) || sameId(m.teamBId, teamId));
      });
    }
    results.sort((a, b) =>
      String(b.createdAt ?? "").localeCompare(String(a.createdAt ?? "")),
    );
    return res.status(200).json({ results: await shapeResults(db, results) });
  } catch (error) {
    console.error("[results list] failed:", error);
    return res
      .status(500)
      .json({ code: "SERVER_ERROR", message: "Could not load results." });
  }
});

/** GET /results/:id — any authenticated role. */
app.get(
  "/results/:id",
  verifyJWT,
  requireRole(...ANY_ROLE),
  async (req, res) => {
    try {
      const db = await getDb();
      const result = await findDocById(db.collection("results"), req.params.id);
      if (!result) return res.status(404).json({ code: "NOT_FOUND" });
      const [shaped] = await shapeResults(db, [result]);
      return res.status(200).json({ result: shaped });
    } catch (error) {
      console.error("[result details] failed:", error);
      return res
        .status(500)
        .json({ code: "SERVER_ERROR", message: "Could not load result." });
    }
  },
);

/** PATCH /results/:id — submitting moderator or admin, pending only. */
app.patch(
  "/results/:id",
  verifyJWT,
  requireRole("moderator", "admin"),
  async (req, res) => {
    const data = validateBody(patchResultSchema, req, res);
    if (!data) return;
    try {
      const db = await getDb();
      const result = await findDocById(db.collection("results"), req.params.id);
      if (!result) return res.status(404).json({ code: "NOT_FOUND" });
      if (!isAdmin(req) && !sameId(result.submittedBy, req.user.userId)) {
        return res.status(403).json({
          code: "FORBIDDEN",
          message: "Only the moderator who submitted this result can edit it.",
        });
      }
      if (result.status !== "pending") {
        return res.status(409).json({
          code: "RESULT_NOT_EDITABLE",
          message: "Only a pending result can be edited.",
        });
      }
      const updates = {};
      if (data.teamAScore !== undefined) updates.teamAScore = data.teamAScore;
      if (data.teamBScore !== undefined) updates.teamBScore = data.teamBScore;
      if (data.resultSummary !== undefined)
        updates.resultSummary = data.resultSummary;
      if (data.manOfTheMatch !== undefined)
        updates.manOfTheMatch = data.manOfTheMatch;
      if (data.winnerTeamId !== undefined) {
        const match = await loadMatchById(db, result.matchId);
        if (match && !winnerIsValid(match, data.winnerTeamId)) {
          return res.status(400).json({
            code: "INVALID_WINNER_TEAM",
            message: "winnerTeamId must be one of the two match teams.",
          });
        }
        updates.winnerTeamId = data.winnerTeamId;
        updates.isTie = data.winnerTeamId == null;
      }
      updates.updatedAt = new Date();
      await db
        .collection("results")
        .updateOne({ _id: result._id }, { $set: updates });
      const updated = await findDocById(db.collection("results"), result._id);
      await logActivity(db, req, {
        action: "result_updated",
        targetType: "result",
        targetId: result._id,
        details: {
          fields: Object.keys(updates).filter((f) => f !== "updatedAt"),
        },
      });
      const [shaped] = await shapeResults(db, [updated]);
      return res.status(200).json({ result: shaped });
    } catch (error) {
      console.error("[result update] failed:", error);
      return res
        .status(500)
        .json({ code: "SERVER_ERROR", message: "Could not update result." });
    }
  },
);

/**
 * POST /results/:id/verify — admin only, pending only. The match
 * becomes completed, its scorer lock is cleared, and the tournament's
 * STORED standings rows are deleted so computeStandings() recomputes
 * the table from verified results (stored rows otherwise win — see
 * the Phase 5 note in computeStandings).
 */
app.post(
  "/results/:id/verify",
  verifyJWT,
  requireRole("admin"),
  async (req, res) => {
    try {
      const db = await getDb();
      const result = await findDocById(db.collection("results"), req.params.id);
      if (!result) return res.status(404).json({ code: "NOT_FOUND" });
      if (result.status !== "pending") {
        return res.status(409).json({
          code: "ALREADY_DECIDED",
          message: "This result has already been decided.",
        });
      }
      const now = new Date();
      await db.collection("results").updateOne(
        { _id: result._id },
        {
          $set: {
            status: "verified",
            verifiedBy: String(req.user.userId),
            verifiedAt: now,
            updatedAt: now,
          },
        },
      );
      const match = await loadMatchById(db, result.matchId);
      if (match) {
        await db.collection("matches").updateOne(
          { _id: match._id },
          {
            $set: {
              status: "completed",
              resultStatus: "verified",
              scorerId: null,
              scorerName: null,
              scorerLockedAt: null,
              scorerHeartbeatAt: null,
              updatedAt: now,
            },
          },
        );
        // Invalidate stored standings for this tournament (both id
        // spellings) — the table is then computed from verified
        // results, which now include this one.
        const tournamentId = match.tournamentId ?? result.tournamentId;
        if (tournamentId != null) {
          const idFilters = [{ tournamentId: String(tournamentId) }];
          if (ObjectId.isValid(String(tournamentId))) {
            idFilters.push({
              tournamentId: new ObjectId(String(tournamentId)),
            });
          }
          await db.collection("standings").deleteMany({ $or: idFilters });
        }
        // Live video ends with the match (registry rows stay as history).
        await db.collection("match_streams").updateMany(
          { matchId: idOf(match), active: true },
          { $set: { active: false, endedAt: now } },
        );
        io.to(`match:${idOf(match)}`).emit("match-streams", { streams: [] });
        const updatedMatch = await loadMatchById(db, match._id);
        await emitMatchUpdated(db, updatedMatch, ["match-updated"]);
        if (tournamentId != null) {
          io.to(`tournament:${tournamentId}`).emit("standings-updated", {
            tournamentId: String(tournamentId),
          });
          io.to(`match:${idOf(updatedMatch)}`).emit("standings-updated", {
            tournamentId: String(tournamentId),
          });
        }
      }
      await logActivity(db, req, {
        action: "result_verified",
        targetType: "result",
        targetId: result._id,
        details: { matchId: result.matchId ?? null },
      });
      // Phase 11: both squads AND the submitting moderator hear the
      // result is official.
      if (match) {
        const recipients = await matchTeamMemberIds(db, match);
        if (result.submittedBy != null) {
          recipients.push(String(result.submittedBy));
        }
        await notifyUsers(
          db,
          recipients,
          "result_verified",
          {
            ...(await teamNamesForMatch(db, match)),
            summary: result.resultSummary ?? null,
          },
          `/matches/${idOf(match)}`,
          { relatedType: "result", relatedId: idOf(result) },
          { excludeId: req.user.userId },
        );
      }
      const updated = await findDocById(db.collection("results"), result._id);
      const [shaped] = await shapeResults(db, [updated]);
      return res.status(200).json({ result: shaped });
    } catch (error) {
      console.error("[result verify] failed:", error);
      return res
        .status(500)
        .json({ code: "SERVER_ERROR", message: "Could not verify result." });
    }
  },
);

const rejectResultSchema = z.object({
  reason: z.string().trim().min(1),
});

/**
 * POST /results/:id/reject — admin only, pending only, reason
 * required. The match stays live with resultStatus "none" so the
 * scorer can submit a corrected result.
 */
app.post(
  "/results/:id/reject",
  verifyJWT,
  requireRole("admin"),
  async (req, res) => {
    const data = validateBody(rejectResultSchema, req, res);
    if (!data) return;
    try {
      const db = await getDb();
      const result = await findDocById(db.collection("results"), req.params.id);
      if (!result) return res.status(404).json({ code: "NOT_FOUND" });
      if (result.status !== "pending") {
        return res.status(409).json({
          code: "ALREADY_DECIDED",
          message: "This result has already been decided.",
        });
      }
      const now = new Date();
      await db.collection("results").updateOne(
        { _id: result._id },
        {
          $set: {
            status: "rejected",
            rejectionReason: data.reason,
            updatedAt: now,
          },
        },
      );
      const match = await loadMatchById(db, result.matchId);
      if (match) {
        await db
          .collection("matches")
          .updateOne(
            { _id: match._id },
            { $set: { resultStatus: "none", updatedAt: now } },
          );
        const updatedMatch = await loadMatchById(db, match._id);
        await emitMatchUpdated(db, updatedMatch, ["match-updated"]);
      }
      await logActivity(db, req, {
        action: "result_rejected",
        targetType: "result",
        targetId: result._id,
        details: { matchId: result.matchId ?? null },
      });
      // Phase 11: the submitting moderator hears the result was
      // rejected, with the admin's reason.
      if (result.submittedBy != null) {
        await createNotification(
          db,
          result.submittedBy,
          "result_rejected",
          {
            ...(match
              ? await teamNamesForMatch(db, match)
              : { teamAName: null, teamBName: null }),
            reason: data.reason,
          },
          "/moderator/results",
          { relatedType: "result", relatedId: idOf(result) },
        );
      }
      const updated = await findDocById(db.collection("results"), result._id);
      const [shaped] = await shapeResults(db, [updated]);
      return res.status(200).json({ result: shaped });
    } catch (error) {
      console.error("[result reject] failed:", error);
      return res
        .status(500)
        .json({ code: "SERVER_ERROR", message: "Could not reject result." });
    }
  },
);

// ---------------------------------------------------------------------------
// 8i. Phase 10 — Moderator panel API: Reports (the shared submit +
//     admin review queue) and the moderator dashboard aggregate.
//
// Reports are the one write surface EVERY signed-in role shares:
// players, captains, moderators and admins all submit them the same
// way (POST /reports), each user reads/edits only their own, and the
// admin works the queue through PATCH /reports/:id/status — which is
// also what GET /admin/stats counts as openReports. A report's
// CONTENT is the submitter's own words: even an admin cannot edit
// it here; the admin's voice on a report is `adminNote` + status.
// ---------------------------------------------------------------------------

const REPORT_TYPES = [
  "match_issue",
  "player_misconduct",
  "team_issue",
  "result_dispute",
  "technical",
  "other",
];
const REPORT_PRIORITIES = ["low", "medium", "high"];
const REPORT_STATUSES = ["pending", "in_review", "resolved", "dismissed"];

const reportRelatedFields = {
  relatedMatchId: z.string().min(1).nullable().optional(),
  relatedTeamId: z.string().min(1).nullable().optional(),
  relatedPlayerId: z.string().min(1).nullable().optional(),
};

const createReportSchema = z.object({
  type: z.enum(REPORT_TYPES),
  title: z.string().trim().min(1).max(120),
  description: z.string().trim().min(1).max(2000),
  priority: z.enum(REPORT_PRIORITIES).optional(),
  ...reportRelatedFields,
});

const patchReportSchema = z.object({
  type: z.enum(REPORT_TYPES).optional(),
  title: z.string().trim().min(1).max(120).optional(),
  description: z.string().trim().min(1).max(2000).optional(),
  priority: z.enum(REPORT_PRIORITIES).optional(),
  ...reportRelatedFields,
});

const reportStatusSchema = z.object({
  status: z.enum(REPORT_STATUSES),
  adminNote: z.string().trim().max(2000).nullable().optional(),
});

/**
 * Every non-null related id in the body must point at a real entity.
 * Answers 400 { code: "RELATED_NOT_FOUND", field } and returns false
 * on the first miss.
 */
async function reportRelatedExist(db, data, res) {
  const checks = [
    ["relatedMatchId", "matches"],
    ["relatedTeamId", "teams"],
    ["relatedPlayerId", "user"],
  ];
  for (const [field, collection] of checks) {
    if (data[field] != null) {
      const doc = await findDocById(db.collection(collection), data[field]);
      if (!doc) {
        res.status(400).json({
          code: "RELATED_NOT_FOUND",
          field,
          message: `The ${field} does not match an existing record.`,
        });
        return false;
      }
    }
  }
  return true;
}

async function shapeReports(db, reports) {
  const teamMap = await loadTeamMap(db);
  const matchDocs = await db.collection("matches").find({}).toArray();
  const matchMap = new Map(matchDocs.map((m) => [String(m._id), m]));
  const shaped = [];
  for (const r of reports) {
    const match =
      r.relatedMatchId != null
        ? (matchMap.get(String(r.relatedMatchId)) ?? null)
        : null;
    const matchLabel = match
      ? `${teamMap.get(String(match.teamAId))?.name ?? "—"} vs ${
          teamMap.get(String(match.teamBId))?.name ?? "—"
        }`
      : null;
    shaped.push({
      id: idOf(r),
      type: r.type ?? "other",
      title: r.title ?? null,
      description: r.description ?? null,
      relatedMatchId:
        r.relatedMatchId != null ? String(r.relatedMatchId) : null,
      relatedMatchLabel: matchLabel,
      relatedMatchDate: match?.date ?? null,
      relatedTeamId: r.relatedTeamId != null ? String(r.relatedTeamId) : null,
      relatedTeamName:
        r.relatedTeamId != null
          ? (teamMap.get(String(r.relatedTeamId))?.name ?? null)
          : null,
      relatedPlayerId:
        r.relatedPlayerId != null ? String(r.relatedPlayerId) : null,
      relatedPlayerName:
        r.relatedPlayerId != null
          ? await publicUserName(db, r.relatedPlayerId)
          : null,
      priority: r.priority ?? "medium",
      status: r.status ?? "pending",
      submittedBy: r.submittedBy != null ? String(r.submittedBy) : null,
      submittedByName:
        r.submittedByName ??
        (r.submittedBy != null
          ? await publicUserName(db, r.submittedBy)
          : null),
      submittedByRole: r.submittedByRole ?? null,
      adminNote: r.adminNote ?? null,
      resolvedBy: r.resolvedBy != null ? String(r.resolvedBy) : null,
      resolvedByName:
        r.resolvedBy != null ? await publicUserName(db, r.resolvedBy) : null,
      resolvedAt: r.resolvedAt ?? null,
      createdAt: r.createdAt ?? null,
      updatedAt: r.updatedAt ?? null,
    });
  }
  return shaped;
}

/** POST /reports — any authenticated role. Starts life "pending". */
app.post("/reports", verifyJWT, requireRole(...ANY_ROLE), async (req, res) => {
  const data = validateBody(createReportSchema, req, res);
  if (!data) return;
  try {
    const db = await getDb();
    if (!(await reportRelatedExist(db, data, res))) return;
    const me = await findUserById(db, req.user.userId);
    const roles = req.user.roles ?? ["player"];
    const now = new Date();
    const doc = {
      type: data.type,
      title: data.title,
      description: data.description,
      relatedMatchId: data.relatedMatchId ?? null,
      relatedTeamId: data.relatedTeamId ?? null,
      relatedPlayerId: data.relatedPlayerId ?? null,
      priority: data.priority ?? "medium",
      status: "pending",
      submittedBy: req.user.userId,
      submittedByName: me?.name ?? null,
      submittedByRole:
        ["admin", "captain", "moderator", "player"].find((role) =>
          roles.includes(role),
        ) ?? "player",
      adminNote: null,
      resolvedBy: null,
      resolvedAt: null,
      createdAt: now,
      updatedAt: now,
    };
    const result = await db.collection("reports").insertOne(doc);
    const created = { ...doc, _id: result.insertedId };
    await logActivity(db, req, {
      action: "report_submitted",
      targetType: "report",
      targetId: created._id,
      details: { type: doc.type, priority: doc.priority },
    });
    const [shaped] = await shapeReports(db, [created]);
    return res.status(201).json({ report: shaped });
  } catch (error) {
    console.error("[report create] failed:", error);
    return res
      .status(500)
      .json({ code: "SERVER_ERROR", message: "Could not submit report." });
  }
});

/**
 * GET /reports — non-admins see ONLY their own submissions; admins
 * see the whole queue. ?status= ?type= ?priority= ?q= + pagination.
 */
app.get("/reports", verifyJWT, requireRole(...ANY_ROLE), async (req, res) => {
  try {
    const db = await getDb();
    let reports = await db.collection("reports").find({}).toArray();
    if (!isAdmin(req)) {
      reports = reports.filter((r) => sameId(r.submittedBy, req.user.userId));
    }
    const { status, type, priority, q } = req.query;
    if (status) reports = reports.filter((r) => r.status === status);
    if (type) reports = reports.filter((r) => r.type === type);
    if (priority) reports = reports.filter((r) => r.priority === priority);
    if (q) {
      const needle = String(q).toLowerCase();
      reports = reports.filter(
        (r) =>
          String(r.title ?? "")
            .toLowerCase()
            .includes(needle) ||
          String(r.description ?? "")
            .toLowerCase()
            .includes(needle),
      );
    }
    reports = sortNewestFirst(reports, "createdAt");
    const { page, limit } = parsePagination(req);
    const total = reports.length;
    const slice = reports.slice((page - 1) * limit, page * limit);
    return res.status(200).json({
      reports: await shapeReports(db, slice),
      total,
      page,
      limit,
    });
  } catch (error) {
    console.error("[reports list] failed:", error);
    return res
      .status(500)
      .json({ code: "SERVER_ERROR", message: "Could not load reports." });
  }
});

/** GET /reports/:id — owner or admin; anyone else gets a plain 404. */
app.get(
  "/reports/:id",
  verifyJWT,
  requireRole(...ANY_ROLE),
  async (req, res) => {
    try {
      const db = await getDb();
      const report = await findDocById(db.collection("reports"), req.params.id);
      if (!report) return res.status(404).json({ code: "NOT_FOUND" });
      if (!isAdmin(req) && !sameId(report.submittedBy, req.user.userId)) {
        return res.status(404).json({ code: "NOT_FOUND" });
      }
      const [shaped] = await shapeReports(db, [report]);
      return res.status(200).json({ report: shaped });
    } catch (error) {
      console.error("[report details] failed:", error);
      return res
        .status(500)
        .json({ code: "SERVER_ERROR", message: "Could not load report." });
    }
  },
);

/**
 * PATCH /reports/:id — the OWNER edits content, only while the
 * report is still "pending". Admins cannot rewrite a submitter's
 * words here (their channel is status + adminNote), so an admin who
 * is not the owner gets 403; a non-owner non-admin gets 404, the
 * same non-leaking answer as the read.
 */
app.patch(
  "/reports/:id",
  verifyJWT,
  requireRole(...ANY_ROLE),
  async (req, res) => {
    const data = validateBody(patchReportSchema, req, res);
    if (!data) return;
    try {
      const db = await getDb();
      const report = await findDocById(db.collection("reports"), req.params.id);
      if (!report) return res.status(404).json({ code: "NOT_FOUND" });
      if (!sameId(report.submittedBy, req.user.userId)) {
        if (isAdmin(req)) {
          return res.status(403).json({
            code: "FORBIDDEN",
            message:
              "Admins review reports via status and notes; the content belongs to the submitter.",
          });
        }
        return res.status(404).json({ code: "NOT_FOUND" });
      }
      if (report.status !== "pending") {
        return res.status(409).json({
          code: "REPORT_NOT_EDITABLE",
          message: "Only a pending report can be edited.",
        });
      }
      if (!(await reportRelatedExist(db, data, res))) return;
      const updates = { updatedAt: new Date() };
      for (const field of [
        "type",
        "title",
        "description",
        "priority",
        "relatedMatchId",
        "relatedTeamId",
        "relatedPlayerId",
      ]) {
        if (data[field] !== undefined) updates[field] = data[field];
      }
      await db
        .collection("reports")
        .updateOne({ _id: report._id }, { $set: updates });
      await logActivity(db, req, {
        action: "report_updated",
        targetType: "report",
        targetId: report._id,
        details: {
          fields: Object.keys(updates).filter((f) => f !== "updatedAt"),
        },
      });
      const updated = await findDocById(db.collection("reports"), report._id);
      const [shaped] = await shapeReports(db, [updated]);
      return res.status(200).json({ report: shaped });
    } catch (error) {
      console.error("[report update] failed:", error);
      return res
        .status(500)
        .json({ code: "SERVER_ERROR", message: "Could not update report." });
    }
  },
);

/**
 * PATCH /reports/:id/status — admin only, the review-queue action.
 * Any status change is allowed; re-selecting the CURRENT status is
 * a 400 STATUS_UNCHANGED (a no-op is a client bug, not a conflict).
 * Landing on resolved/dismissed stamps resolvedBy/resolvedAt;
 * moving back to pending/in_review clears them. adminNote, when
 * present in the body, replaces the stored note (null clears it).
 */
app.patch(
  "/reports/:id/status",
  verifyJWT,
  requireRole("admin"),
  async (req, res) => {
    const data = validateBody(reportStatusSchema, req, res);
    if (!data) return;
    try {
      const db = await getDb();
      const report = await findDocById(db.collection("reports"), req.params.id);
      if (!report) return res.status(404).json({ code: "NOT_FOUND" });
      if (report.status === data.status) {
        return res.status(400).json({
          code: "STATUS_UNCHANGED",
          message: "The report already has this status.",
        });
      }
      const now = new Date();
      const updates = { status: data.status, updatedAt: now };
      if (data.status === "resolved" || data.status === "dismissed") {
        updates.resolvedBy = req.user.userId;
        updates.resolvedAt = now;
      } else {
        updates.resolvedBy = null;
        updates.resolvedAt = null;
      }
      if (data.adminNote !== undefined) updates.adminNote = data.adminNote;
      await db
        .collection("reports")
        .updateOne({ _id: report._id }, { $set: updates });
      await logActivity(db, req, {
        action: "report_status_changed",
        targetType: "report",
        targetId: report._id,
        details: { from: report.status, to: data.status },
      });
      // Phase 11: the submitter hears their report moved. The link
      // follows the SUBMITTER's role: moderators and admins have
      // report queues; captains/players have no reports page, so
      // their link is null (the notification itself carries the news).
      if (
        report.submittedBy != null &&
        !sameId(report.submittedBy, req.user.userId)
      ) {
        const link =
          report.submittedByRole === "moderator"
            ? "/moderator/reports"
            : report.submittedByRole === "admin"
              ? "/admin/moderation"
              : null;
        await createNotification(
          db,
          report.submittedBy,
          "report_status",
          { title: report.title ?? null, status: data.status },
          link,
          { relatedType: "report", relatedId: idOf(report) },
        );
      }
      const updated = await findDocById(db.collection("reports"), report._id);
      const [shaped] = await shapeReports(db, [updated]);
      return res.status(200).json({ report: shaped });
    } catch (error) {
      console.error("[report status] failed:", error);
      return res.status(500).json({
        code: "SERVER_ERROR",
        message: "Could not change the report status.",
      });
    }
  },
);

/**
 * DELETE /reports/:id — the owner may delete while the report is
 * still pending; an admin may delete anytime. Non-owner non-admins
 * get the non-leaking 404.
 */
app.delete(
  "/reports/:id",
  verifyJWT,
  requireRole(...ANY_ROLE),
  async (req, res) => {
    try {
      const db = await getDb();
      const report = await findDocById(db.collection("reports"), req.params.id);
      if (!report) return res.status(404).json({ code: "NOT_FOUND" });
      const owner = sameId(report.submittedBy, req.user.userId);
      if (!owner && !isAdmin(req)) {
        return res.status(404).json({ code: "NOT_FOUND" });
      }
      if (owner && !isAdmin(req) && report.status !== "pending") {
        return res.status(409).json({
          code: "REPORT_NOT_DELETABLE",
          message: "Only a pending report can be deleted.",
        });
      }
      await logActivity(db, req, {
        action: "report_deleted",
        targetType: "report",
        targetId: report._id,
        details: { status: report.status },
      });
      await db.collection("reports").deleteOne({ _id: report._id });
      return res.status(200).json({ ok: true });
    } catch (error) {
      console.error("[report delete] failed:", error);
      return res
        .status(500)
        .json({ code: "SERVER_ERROR", message: "Could not delete report." });
    }
  },
);

/**
 * GET /moderator/dashboard — one aggregate for the moderator home:
 * matches assigned to me (still to play), every live match with its
 * scorer state, my result pipeline (pending/verified/rejected), my
 * open reports, and the latest published announcements. Sections
 * are simply empty when nothing exists yet.
 */
app.get(
  "/moderator/dashboard",
  verifyJWT,
  requireRole("moderator"),
  async (req, res) => {
    try {
      const db = await getDb();
      const me = req.user.userId;
      const allMatches = await db.collection("matches").find({}).toArray();
      const assignedAll = sortMatches(
        allMatches.filter(
          (m) =>
            sameId(m.assignedModeratorId, me) &&
            ["scheduled", "live"].includes(m.status),
        ),
      );
      const liveAll = sortMatches(
        allMatches.filter((m) => m.status === "live"),
      );
      const myResultDocs = sortNewestFirst(
        (await db.collection("results").find({}).toArray()).filter((r) =>
          sameId(r.submittedBy, me),
        ),
        "createdAt",
      );
      const countBy = (status) =>
        myResultDocs.filter((r) => r.status === status).length;
      const myReportDocs = sortNewestFirst(
        (await db.collection("reports").find({}).toArray()).filter((r) =>
          sameId(r.submittedBy, me),
        ),
        "createdAt",
      );
      return res.status(200).json({
        assignedMatches: await shapeAuthMatches(db, assignedAll.slice(0, 10)),
        liveMatches: await shapeAuthMatches(db, liveAll.slice(0, 10)),
        myResults: {
          pending: countBy("pending"),
          verified: countBy("verified"),
          rejected: countBy("rejected"),
          latest: await shapeResults(db, myResultDocs.slice(0, 5)),
        },
        myReports: {
          open: myReportDocs.filter((r) =>
            ["pending", "in_review"].includes(r.status),
          ).length,
          latest: await shapeReports(db, myReportDocs.slice(0, 3)),
        },
        announcements: await getPublishedAnnouncements(db, 3),
        counts: {
          assignedUpcoming: assignedAll.length,
          liveNow: liveAll.length,
        },
      });
    } catch (error) {
      console.error("[moderator dashboard] failed:", error);
      return res.status(500).json({
        code: "SERVER_ERROR",
        message: "Could not load the moderator dashboard.",
      });
    }
  },
);

// ---------------------------------------------------------------------------
// 8j. Phase 11 — Notifications (in-app only; Web Push / VAPID is OUT of
//     scope for this phase) and PWA support data.
//
// A notification doc stores STRUCTURED data, never a pre-rendered
// sentence: { userId, type, data: {...}, link, relatedType, relatedId,
// isRead, createdAt }. The client renders the text from bn/en
// dictionary templates keyed by `type`, substituting the values in
// `data` — so the same notification reads correctly in both languages
// and a language switch re-renders history correctly.
//
// Delivery is two-channel: the doc is the durable record (GET
// /notifications), and a Socket.io "notification" event with the same
// shaped doc is emitted to the recipient's personal room
// `user:<userId>` (Phase 3) so an open dashboard can badge it live.
//
// FAILURE RULE: notifications are a side effect. Every helper below
// swallows its own errors — a failed notification must NEVER break
// the mutation that triggered it, and with no database configured the
// helpers silently no-op.
// ---------------------------------------------------------------------------

function shapeNotification(n) {
  return {
    id: idOf(n),
    type: n.type ?? null,
    data: n.data ?? {},
    link: n.link ?? null,
    relatedType: n.relatedType ?? null,
    relatedId: n.relatedId != null ? String(n.relatedId) : null,
    isRead: Boolean(n.isRead),
    createdAt: n.createdAt ?? null,
  };
}

/**
 * Insert one notification for one user and emit it to their personal
 * socket room. Returns the shaped doc, or null when skipped/failed.
 * Never throws.
 */
async function createNotification(
  db,
  userId,
  type,
  data = {},
  link = null,
  related = {},
) {
  try {
    if (!MONGODB_URI || !db || userId == null) return null;
    const doc = {
      userId: String(userId),
      type,
      data: data ?? {},
      link: link ?? null,
      relatedType: related.relatedType ?? null,
      relatedId: related.relatedId != null ? String(related.relatedId) : null,
      isRead: false,
      createdAt: new Date(),
    };
    const result = await db.collection("notifications").insertOne(doc);
    const shaped = shapeNotification({ ...doc, _id: result.insertedId });
    try {
      io.to(`user:${doc.userId}`).emit("notification", shaped);
    } catch {
      // Socket delivery is best-effort; the stored doc is the record.
    }
    return shaped;
  } catch (error) {
    console.error("[notification] create failed:", error);
    return null;
  }
}

/**
 * Notify a set of users: ids are de-duplicated, nulls skipped, and
 * `excludeId` (usually the actor) is never notified about their own
 * action. Never throws.
 */
async function notifyUsers(
  db,
  userIds,
  type,
  data,
  link,
  related,
  { excludeId = null } = {},
) {
  try {
    const seen = new Set();
    const notified = [];
    for (const raw of userIds ?? []) {
      if (raw == null) continue;
      const id = String(raw);
      if (seen.has(id)) continue;
      seen.add(id);
      if (excludeId != null && id === String(excludeId)) continue;
      await createNotification(db, id, type, data, link, related);
      notified.push(id);
    }
    // Pack 9: the same notification, pushed to the recipients'
    // phones (Web Push, section 8l). Fire-and-forget — a push
    // problem must never slow down or break this fan-out.
    if (notified.length > 0) {
      void sendPushToUsers(db, notified, type, data, link);
    }
  } catch (error) {
    console.error("[notification] fan-out failed:", error);
  }
}

/** All ACTIVE users whose roles include "admin". Never throws. */
async function notifyAdmins(db, type, data, link, related, options = {}) {
  try {
    const admins = (await db.collection("user").find({}).toArray()).filter(
      (u) =>
        (u.roles ?? []).includes("admin") &&
        (u.status ?? "active") === "active",
    );
    await notifyUsers(
      db,
      admins.map((u) => u._id),
      type,
      data,
      link,
      related,
      options,
    );
  } catch (error) {
    console.error("[notification] notifyAdmins failed:", error);
  }
}

/**
 * Every ACTIVE user (used for published announcements — a per-user
 * fan-out, acceptable at this tournament's scale). Never throws.
 */
async function notifyAllActiveUsers(
  db,
  type,
  data,
  link,
  related,
  options = {},
) {
  try {
    const users = (await db.collection("user").find({}).toArray()).filter(
      (u) => (u.status ?? "active") === "active",
    );
    await notifyUsers(
      db,
      users.map((u) => u._id),
      type,
      data,
      link,
      related,
      options,
    );
  } catch (error) {
    console.error("[notification] notifyAllActiveUsers failed:", error);
  }
}

/**
 * The recipient set for team-scoped events: every user whose teamId
 * is this team, PLUS the team's captainId (the captain's own user doc
 * normally carries the teamId too, but the captain is included
 * explicitly so a captain whose doc lags still gets team news).
 */
async function teamMemberIds(db, teamId) {
  if (teamId == null) return [];
  const users = await db.collection("user").find({}).toArray();
  const ids = users
    .filter((u) => sameId(u.teamId, teamId))
    .map((u) => String(u._id));
  const team = await findDocById(db.collection("teams"), teamId);
  if (team?.captainId != null) ids.push(String(team.captainId));
  return [...new Set(ids)];
}

/** Both sides of a match: team A members + team B members, deduped. */
async function matchTeamMemberIds(db, match) {
  const [a, b] = await Promise.all([
    teamMemberIds(db, match.teamAId),
    teamMemberIds(db, match.teamBId),
  ]);
  return [...new Set([...a, ...b])];
}

/** { teamAName, teamBName } for notification payloads. */
async function teamNamesForMatch(db, match) {
  const teamMap = await loadTeamMap(db);
  return {
    teamAName: teamMap.get(String(match.teamAId))?.name ?? null,
    teamBName: teamMap.get(String(match.teamBId))?.name ?? null,
  };
}

/** Page/limit parsing shared by the paginated notification reads. */
function notificationPageParams(req) {
  const page = Math.max(1, Number.parseInt(req.query.page, 10) || 1);
  const limit = Math.min(
    50,
    Math.max(1, Number.parseInt(req.query.limit, 10) || 20),
  );
  return { page, limit };
}

/**
 * GET /notifications — the requester's OWN notifications only,
 * newest first. ?unread=true keeps only unread rows; ?page= ?limit=
 * paginate (default 20, max 50) -> { notifications, total, page,
 * limit }.
 */
app.get(
  "/notifications",
  verifyJWT,
  requireRole(...ANY_ROLE),
  async (req, res) => {
    try {
      const db = await getDb();
      const userId = String(req.user.userId);
      let docs = (
        await db.collection("notifications").find({}).toArray()
      ).filter((n) => String(n.userId) === userId);
      if (req.query.unread === "true") {
        docs = docs.filter((n) => !n.isRead);
      }
      docs = sortNewestFirst(docs, "createdAt");
      const total = docs.length;
      const { page, limit } = notificationPageParams(req);
      const slice = docs.slice((page - 1) * limit, page * limit);
      return res.status(200).json({
        notifications: slice.map(shapeNotification),
        total,
        page,
        limit,
      });
    } catch (error) {
      console.error("[notifications list] failed:", error);
      return res.status(500).json({
        code: "SERVER_ERROR",
        message: "Could not load notifications.",
      });
    }
  },
);

/** GET /notifications/unread-count — the bell badge number. */
app.get(
  "/notifications/unread-count",
  verifyJWT,
  requireRole(...ANY_ROLE),
  async (req, res) => {
    try {
      const db = await getDb();
      const userId = String(req.user.userId);
      const count = (
        await db.collection("notifications").find({}).toArray()
      ).filter((n) => String(n.userId) === userId && !n.isRead).length;
      return res.status(200).json({ count });
    } catch (error) {
      console.error("[notifications unread-count] failed:", error);
      return res.status(500).json({
        code: "SERVER_ERROR",
        message: "Could not count unread notifications.",
      });
    }
  },
);

/**
 * PATCH /notifications/read-all — mark every unread notification of
 * the requester as read. Answers { updated }.
 */
app.patch(
  "/notifications/read-all",
  verifyJWT,
  requireRole(...ANY_ROLE),
  async (req, res) => {
    try {
      const db = await getDb();
      const userId = String(req.user.userId);
      const mine = (
        await db.collection("notifications").find({}).toArray()
      ).filter((n) => String(n.userId) === userId && !n.isRead);
      for (const n of mine) {
        await db
          .collection("notifications")
          .updateOne({ _id: n._id }, { $set: { isRead: true } });
      }
      return res.status(200).json({ updated: mine.length });
    } catch (error) {
      console.error("[notifications read-all] failed:", error);
      return res.status(500).json({
        code: "SERVER_ERROR",
        message: "Could not mark notifications as read.",
      });
    }
  },
);

/**
 * PATCH /notifications/:id/read — mark one of the requester's own
 * notifications read. Another user's notification is a 404 (its
 * existence is not leaked).
 */
app.patch(
  "/notifications/:id/read",
  verifyJWT,
  requireRole(...ANY_ROLE),
  async (req, res) => {
    try {
      const db = await getDb();
      const userId = String(req.user.userId);
      const doc = await findDocById(
        db.collection("notifications"),
        req.params.id,
      );
      if (!doc || String(doc.userId) !== userId) {
        return res.status(404).json({ code: "NOT_FOUND" });
      }
      await db
        .collection("notifications")
        .updateOne({ _id: doc._id }, { $set: { isRead: true } });
      return res
        .status(200)
        .json({ notification: shapeNotification({ ...doc, isRead: true }) });
    } catch (error) {
      console.error("[notification read] failed:", error);
      return res.status(500).json({
        code: "SERVER_ERROR",
        message: "Could not mark the notification as read.",
      });
    }
  },
);

/** DELETE /notifications/:id — hard delete, own only (404 otherwise). */
app.delete(
  "/notifications/:id",
  verifyJWT,
  requireRole(...ANY_ROLE),
  async (req, res) => {
    try {
      const db = await getDb();
      const userId = String(req.user.userId);
      const doc = await findDocById(
        db.collection("notifications"),
        req.params.id,
      );
      if (!doc || String(doc.userId) !== userId) {
        return res.status(404).json({ code: "NOT_FOUND" });
      }
      await db.collection("notifications").deleteOne({ _id: doc._id });
      return res.status(200).json({ ok: true });
    } catch (error) {
      console.error("[notification delete] failed:", error);
      return res.status(500).json({
        code: "SERVER_ERROR",
        message: "Could not delete the notification.",
      });
    }
  },
);

// ---------------------------------------------------------------------------
// 8l. Launch (Pack 9) — Web Push: the in-app notification, pushed to
//     the phone even when the app is closed.
//
// Subscriptions live in `push_subscriptions` (one doc per browser
// endpoint, bound to the user who subscribed from it). Sending hooks
// into notifyUsers (section 8j): after the in-app notifications are
// stored, each recipient's subscriptions get a Web Push whose body is
// rendered HERE from the PUSH_TEXT map — a compact server-side mirror
// of the client's bn/en dictionary templates, in the recipient's own
// preference language (user_preferences.language, default bn).
//
// GRACEFUL BY DESIGN: the `web-push` package is loaded lazily and
// VAPID keys come from the environment (VAPID_PUBLIC_KEY /
// VAPID_PRIVATE_KEY / VAPID_SUBJECT). When either is missing, every
// push entry point silently no-ops — the rest of the system must
// never break because push is unconfigured. A subscription the push
// service reports as gone (HTTP 404/410) is deleted; other send
// failures are logged only.
// ---------------------------------------------------------------------------

const VAPID_PUBLIC_KEY = process.env.VAPID_PUBLIC_KEY || "";
const VAPID_PRIVATE_KEY = process.env.VAPID_PRIVATE_KEY || "";
const VAPID_SUBJECT = process.env.VAPID_SUBJECT || "mailto:admin@rpl.local";
const PUSH_TITLE = "RPL — RUET Premier League";

let webPushModule = null;
let webPushLoadAttempted = false;

/**
 * The web-push module with VAPID details applied, or null when push
 * is unavailable (package missing or VAPID keys unset). Loaded once,
 * lazily, so an unconfigured deployment never pays for it.
 */
async function getWebPush() {
  if (!VAPID_PUBLIC_KEY || !VAPID_PRIVATE_KEY) return null;
  if (!webPushLoadAttempted) {
    webPushLoadAttempted = true;
    try {
      const mod = await import("web-push");
      webPushModule = mod.default ?? mod;
      webPushModule.setVapidDetails(
        VAPID_SUBJECT,
        VAPID_PUBLIC_KEY,
        VAPID_PRIVATE_KEY,
      );
    } catch (error) {
      console.error("[push] web-push unavailable:", error);
      webPushModule = null;
    }
  }
  return webPushModule;
}

/** Enum localizations mirroring the client's status_* dictionary keys. */
const PUSH_STATUS_TEXT = {
  approved: { bn: "অনুমোদিত", en: "Approved" },
  rejected: { bn: "প্রত্যাখ্যাত", en: "Rejected" },
  pending: { bn: "অপেক্ষমাণ", en: "Pending" },
  in_review: { bn: "পর্যালোচনাধীন", en: "In Review" },
  resolved: { bn: "সমাধান হয়েছে", en: "Resolved" },
  dismissed: { bn: "খারিজ", en: "Dismissed" },
};

/** Role localizations mirroring lib/roles' roleLabel. */
const PUSH_ROLE_TEXT = {
  admin: { bn: "অ্যাডমিন", en: "Admin" },
  captain: { bn: "ক্যাপ্টেন", en: "Captain" },
  player: { bn: "প্লেয়ার", en: "Player" },
  moderator: { bn: "মডারেটর", en: "Moderator" },
};

/**
 * Per-type push body templates (bn + en) — a compact mirror of the
 * client's notif*Body dictionary strings, placeholders included.
 * application_decision carries an extra *Approved pair, mirroring
 * the client's dedicated approved-application body.
 */
const PUSH_TEXT = {
  application_submitted: {
    bn: "{teamName} দল {tournamentName} টুর্নামেন্টে আবেদন করেছে।",
    en: "{teamName} applied to the {tournamentName} tournament.",
  },
  application_decision: {
    bn: "{tournamentName} টুর্নামেন্টে আপনার দলের আবেদন {decision} হয়েছে।",
    en: "Your team's application for the {tournamentName} tournament was {decision}.",
    bnApproved:
      "অভিনন্দন! {tournamentName} টুর্নামেন্টে আপনার দলের আবেদন অনুমোদিত হয়েছে। এখন ফিক্সচারের জন্য অপেক্ষা করুন।",
    enApproved:
      "Congratulations! Your team's application for the {tournamentName} tournament was approved. Please wait for the fixtures.",
  },
  announcement: {
    bn: "একটি নতুন ঘোষণা প্রকাশিত হয়েছে।",
    en: "A new announcement has been published.",
  },
  match_scheduled: {
    bn: "{teamAName} বনাম {teamBName} — {date}",
    en: "{teamAName} vs {teamBName} — {date}",
  },
  match_live: {
    bn: "{teamAName} বনাম {teamBName} ম্যাচ শুরু হয়েছে।",
    en: "The {teamAName} vs {teamBName} match has started.",
  },
  result_submitted: {
    bn: "{teamAName} বনাম {teamBName} ম্যাচের ফলাফল জমা পড়েছে।",
    en: "A result was submitted for {teamAName} vs {teamBName}.",
  },
  result_verified: {
    bn: "{teamAName} বনাম {teamBName}: {summary}",
    en: "{teamAName} vs {teamBName}: {summary}",
  },
  result_rejected: {
    bn: "{teamAName} বনাম {teamBName} — কারণ: {reason}",
    en: "{teamAName} vs {teamBName} — Reason: {reason}",
  },
  report_status: {
    bn: "“{title}” রিপোর্টটির অবস্থা এখন: {status}",
    en: "Your report “{title}” is now: {status}",
  },
  role_changed: {
    bn: "আপনার বর্তমান ভূমিকা: {roles}",
    en: "Your current roles: {roles}",
  },
  team_joined: {
    bn: "আপনি {teamName} দলে যোগ দিয়েছেন।",
    en: "You have joined {teamName}.",
  },
  team_switched: {
    bn: "আপনাকে {teamName} দলে সরিয়ে দেওয়া হয়েছে।",
    en: "You have been moved to {teamName}.",
  },
  team_removed: {
    bn: "আপনাকে {teamName} দল থেকে সরিয়ে দেওয়া হয়েছে।",
    en: "You have been removed from {teamName}.",
  },
  team_created: {
    bn: "{captainName} “{teamName}” নামে একটি দল তৈরি করেছেন — অনুমোদনের অপেক্ষায়।",
    en: "{captainName} created a team named “{teamName}” — awaiting approval.",
  },
  team_decision: {
    bn: "আপনার দল “{teamName}”: {decision}",
    en: "Your team “{teamName}”: {decision}",
  },
  squad_request_submitted: {
    bn: "{playerName}-কে {teamName} দলে নেওয়ার অনুরোধ এসেছে।",
    en: "Request to add {playerName} to {teamName}.",
  },
  squad_request_decision: {
    bn: "{teamName} দলে {playerName}-এর অনুরোধ: {decision}",
    en: "Request for {playerName} to join {teamName}: {decision}",
  },
  // Pack 19 — team payment status.
  payment_updated: {
    bn: "{teamName} দলে আপনার জমা টাকার পরিমাণ এখন {amount} টাকা।",
    en: "Your paid amount for {teamName} is now {amount} tk.",
  },
  payment_request: {
    bn: "{playerName} {teamName} দলের জন্য {amount} টাকা জমা দেওয়ার অনুরোধ পাঠিয়েছেন।",
    en: "{playerName} requested to record {amount} tk as paid for {teamName}.",
  },
  payment_approved: {
    bn: "{teamName} দলে আপনার {amount} টাকার পেমেন্ট অনুমোদিত হয়েছে।",
    en: "Your payment of {amount} tk for {teamName} was approved.",
  },
  payment_rejected: {
    bn: "{teamName} দলে আপনার {amount} টাকার পেমেন্ট অনুরোধ প্রত্যাখ্যাত হয়েছে।",
    en: "Your payment request of {amount} tk for {teamName} was rejected.",
  },
};

const PUSH_FALLBACK_BODY = {
  bn: "নতুন notification এসেছে — app খুলে দেখুন",
  en: "You have a new notification — open the app to view it.",
};

function fillPushTemplate(template, data) {
  return template.replace(/\{(\w+)\}/g, (_m, key) => {
    const value = data?.[key];
    return value == null || value === "" ? "—" : String(value);
  });
}

/**
 * Render one notification's push body in the recipient's language.
 * Mirrors NotificationList's renderText: enum values (decision /
 * status) and role lists are localized BEFORE substitution, an
 * approved application uses its dedicated body, and an
 * announcement's own title is the most useful body there is.
 */
function renderPushBody(type, rawData, lang) {
  const data = { ...(rawData ?? {}) };
  const rawDecision = typeof data.decision === "string" ? data.decision : null;
  if (
    (type === "application_decision" ||
      type === "team_decision" ||
      type === "squad_request_decision") &&
    rawDecision &&
    PUSH_STATUS_TEXT[rawDecision]
  ) {
    data.decision = PUSH_STATUS_TEXT[rawDecision][lang];
  }
  if (type === "report_status" && typeof data.status === "string") {
    const mapped = PUSH_STATUS_TEXT[data.status];
    if (mapped) data.status = mapped[lang];
  }
  if (type === "role_changed" && typeof data.roles === "string") {
    data.roles = data.roles
      .split(",")
      .map((r) => PUSH_ROLE_TEXT[r.trim()]?.[lang] ?? r.trim())
      .join(", ");
  }
  if (
    type === "announcement" &&
    typeof data.title === "string" &&
    data.title.trim()
  ) {
    return data.title;
  }
  const entry = PUSH_TEXT[type];
  if (!entry) return PUSH_FALLBACK_BODY[lang];
  const template =
    type === "application_decision" && rawDecision === "approved"
      ? (entry[`${lang}Approved`] ?? entry[lang])
      : entry[lang];
  return fillPushTemplate(template, data);
}

/**
 * Push one notification to every subscription of the given users.
 * Fire-and-forget by contract (callers use `void`): never throws,
 * silently no-ops when push is unconfigured or nobody subscribed.
 */
async function sendPushToUsers(db, userIds, type, data, link, options = {}) {
  try {
    const wp = await getWebPush();
    if (!wp || !db || !Array.isArray(userIds) || userIds.length === 0) return;
    const ids = [...new Set(userIds.map((id) => String(id)))];
    const subs = await db
      .collection("push_subscriptions")
      .find({ userId: { $in: ids } })
      .toArray();
    if (subs.length === 0) return;
    const prefs = await db
      .collection("user_preferences")
      .find({ userId: { $in: ids } })
      .toArray();
    const langByUser = new Map(
      prefs.map((p) => [String(p.userId), p.language === "en" ? "en" : "bn"]),
    );
    await Promise.allSettled(
      subs.map(async (sub) => {
        const lang = langByUser.get(String(sub.userId)) ?? "bn";
        const custom =
          typeof options.payloadFor === "function"
            ? options.payloadFor(String(sub.userId), lang)
            : null;
        const payload = JSON.stringify({
          title: custom?.title ?? PUSH_TITLE,
          body: custom?.body ?? renderPushBody(type, data, lang),
          link: custom?.link ?? link ?? null,
          // Collapse key: a newer push with the same tag replaces the
          // older one on the phone instead of stacking (chat bursts).
          tag: custom?.tag ?? options.tag ?? null,
        });
        try {
          await wp.sendNotification(
            { endpoint: sub.endpoint, keys: sub.keys },
            payload,
          );
        } catch (error) {
          if (error?.statusCode === 404 || error?.statusCode === 410) {
            // The push service says this subscription is gone for
            // good (uninstalled / expired) — drop it.
            await db
              .collection("push_subscriptions")
              .deleteOne({ _id: sub._id });
          } else {
            console.error(
              "[push] send failed:",
              error?.statusCode ?? error?.message ?? error,
            );
          }
        }
      }),
    );
  } catch (error) {
    console.error("[push] fan-out failed:", error);
  }
}

// --- Chat message push (push-only) ----------------------------------------
// Team chat, captains chat and match chat messages push to the other
// members' phones: chat name as title, "Sender: preview" as body, in
// each recipient's language. Deliberately NO in-app notification
// record — the bell and unread badges already cover chat, and a
// record per message would flood them. Same graceful no-op as all
// push when VAPID keys are unset. The per-chat tag collapses a burst
// of messages into one phone notification (latest wins).

function chatPushPreview(text) {
  const clean = String(text ?? "").replace(/\s+/g, " ").trim();
  return clean.length > 80 ? `${clean.slice(0, 79)}…` : clean;
}

async function sendChatPush(
  db,
  { recipientIds, senderId, senderName, chatName, text, link, tag, mentionedIds },
) {
  try {
    const mentioned = new Set((mentionedIds ?? []).map((id) => String(id)));
    let ids = [...new Set((recipientIds ?? []).map((id) => String(id)))].filter(
      (id) => id !== String(senderId),
    );
    if (ids.length === 0) return;
    // Only active accounts receive chat push.
    const users = await db
      .collection("user")
      .find({ _id: { $in: ids.flatMap((id) => chatIdVariants(id)) } })
      .toArray();
    const active = new Set(
      users
        .filter((u) => (u.status ?? "active") === "active")
        .map((u) => String(u._id)),
    );
    ids = ids.filter((id) => active.has(id));
    if (ids.length === 0) return;
    const preview = chatPushPreview(text);
    const sender = senderName || "RPL";
    await sendPushToUsers(db, ids, "chat_message", {}, link, {
      tag,
      payloadFor: (userId, lang) => ({
        title: chatName?.[lang] ?? chatName?.bn ?? PUSH_TITLE,
        body: mentioned.has(userId)
          ? lang === "en"
            ? `${sender} mentioned you: ${preview}`
            : `${sender} আপনাকে mention করেছেন: ${preview}`
          : `${sender}: ${preview}`,
        link,
        tag,
      }),
    });
  } catch (error) {
    console.error("[push] chat push failed:", error);
  }
}

/** Group chat (team / captains): recipients = derived members. */
async function pushGroupChatMessage(db, group, me, doc, mentionDocs) {
  try {
    const members = await chatGroupMembers(db, group);
    const chatName =
      group.type === "captains"
        ? { bn: "ক্যাপ্টেনদের গ্রুপ", en: "Captains chat" }
        : {
            bn: `${group.title ?? "টিম"} — টিম চ্যাট`,
            en: `${group.title ?? "Team"} — Team chat`,
          };
    await sendChatPush(db, {
      recipientIds: members.map((m) => m._id),
      senderId: me._id,
      senderName: me.name ?? doc.senderName ?? null,
      chatName,
      text: doc.text,
      link: group.type === "captains" ? "/captain/chat" : "/player/chat",
      tag: `rpl-chat-${group.key}`,
      mentionedIds: (mentionDocs ?? []).map((m) => m.id),
    });
  } catch (error) {
    console.error("[push] group chat push failed:", error);
  }
}

/**
 * Match chat has no fixed membership (public read, signed-in write),
 * so its derived members are the people who have already posted in
 * this match's chat. First message in a match pushes to nobody.
 */
async function pushMatchChatMessage(db, match, senderId, doc) {
  try {
    const matchId = idOf(match);
    const participantIds = await db
      .collection("match_messages")
      .distinct("userId", { matchId });
    const label =
      match.teamAName && match.teamBName
        ? `${match.teamAName} vs ${match.teamBName}`
        : null;
    await sendChatPush(db, {
      recipientIds: participantIds,
      senderId,
      senderName: doc.userName ?? null,
      chatName: {
        bn: label ? `${label} — ম্যাচ চ্যাট` : "ম্যাচ চ্যাট",
        en: label ? `${label} — Match chat` : "Match chat",
      },
      text: doc.text,
      link: `/matches/${matchId}`,
      tag: `rpl-match-chat-${matchId}`,
      mentionedIds: [],
    });
  } catch (error) {
    console.error("[push] match chat push failed:", error);
  }
}

const pushSubscribeSchema = z.object({
  subscription: z.object({
    endpoint: z.string().min(1),
    keys: z.object({
      p256dh: z.string().min(1),
      auth: z.string().min(1),
    }),
  }),
  userAgent: z.string().max(400).optional(),
});

const pushUnsubscribeSchema = z.object({
  endpoint: z.string().min(1),
});

/** GET /push/vapid-public-key — the key browsers subscribe with. */
app.get("/push/vapid-public-key", verifyJWT, async (req, res) => {
  if (!VAPID_PUBLIC_KEY) {
    return res.status(503).json({
      code: "PUSH_NOT_CONFIGURED",
      message: "Push notifications are not configured on this server.",
    });
  }
  return res.status(200).json({ publicKey: VAPID_PUBLIC_KEY });
});

/** POST /push/subscribe — upsert this browser's subscription (by endpoint). */
app.post(
  "/push/subscribe",
  verifyJWT,
  requireRole(...ANY_ROLE),
  async (req, res) => {
    if (dbNotConfigured(res)) return;
    const data = validateBody(pushSubscribeSchema, req, res);
    if (!data) return;
    try {
      const user = await loadActiveUserOrRespond(req, res);
      if (!user) return;
      const db = await getDb();
      const now = new Date();
      await db.collection("push_subscriptions").updateOne(
        { endpoint: data.subscription.endpoint },
        {
          $set: {
            userId: String(req.user.userId),
            endpoint: data.subscription.endpoint,
            keys: data.subscription.keys,
            userAgent: data.userAgent ?? null,
            updatedAt: now,
          },
          $setOnInsert: { createdAt: now },
        },
        { upsert: true },
      );
      return res.status(200).json({ ok: true });
    } catch (error) {
      console.error("[push subscribe] failed:", error);
      return res.status(500).json({
        code: "SERVER_ERROR",
        message: "Could not save the push subscription.",
      });
    }
  },
);

/** POST /push/unsubscribe — drop the caller's subscription for an endpoint. */
app.post(
  "/push/unsubscribe",
  verifyJWT,
  requireRole(...ANY_ROLE),
  async (req, res) => {
    if (dbNotConfigured(res)) return;
    const data = validateBody(pushUnsubscribeSchema, req, res);
    if (!data) return;
    try {
      const user = await loadActiveUserOrRespond(req, res);
      if (!user) return;
      const db = await getDb();
      await db.collection("push_subscriptions").deleteOne({
        endpoint: data.endpoint,
        userId: String(req.user.userId),
      });
      return res.status(200).json({ ok: true });
    } catch (error) {
      console.error("[push unsubscribe] failed:", error);
      return res.status(500).json({
        code: "SERVER_ERROR",
        message: "Could not remove the push subscription.",
      });
    }
  },
);

// ---------------------------------------------------------------------------
// 8m. Pack 19 — team payment status.
//
// TEAM PAYMENTS: how much taka a player has given his captain.
//   team_payments    { teamId, playerId, captainId, amount, updatedBy,
//                      updatedAt, createdAt } — ONE row per team+player
//                      (unique index), amount is the current total paid.
//   payment_requests { teamId, playerId, captainId, amount, status:
//                      "pending"|"approved"|"rejected", createdAt,
//                      decidedAt, decidedBy } — a player asks the captain
//                      to record an amount; approving SETS team_payments
//                      to the requested amount.
// Ids are stored as strings; every query is scoped by teamId, so when a
// player leaves/switches team the old row never surfaces for the new
// team (it stays as that team's history if he ever rejoins).
//
// PRIVACY: amounts are visible only to an admin, the team's captain, or
// the player themself — enforced in GET /teams/:id (amountPaid omitted
// entirely for everyone else) and by the ownership checks below. The
// public API never reads these collections.
// ---------------------------------------------------------------------------

/** Parse { amount } from a body: whole taka 0..PAYMENT_AMOUNT_MAX, else null. */
function parsePaymentAmount(body) {
  const amount = body?.amount;
  if (
    typeof amount !== "number" ||
    !Number.isInteger(amount) ||
    amount < 0 ||
    amount > PAYMENT_AMOUNT_MAX
  ) {
    return null;
  }
  return amount;
}

function invalidAmount(res) {
  return res.status(400).json({
    code: "INVALID_AMOUNT",
    message: `amount must be an integer between 0 and ${PAYMENT_AMOUNT_MAX}.`,
  });
}

/** Map of playerId (string) -> amountPaid for one team (default 0). */
async function loadTeamPaymentMap(db, teamId) {
  const docs = await db
    .collection("team_payments")
    .find({ teamId: { $in: idCandidates(teamId) } })
    .toArray();
  const map = new Map();
  for (const doc of docs) {
    map.set(
      String(doc.playerId),
      typeof doc.amount === "number" ? doc.amount : 0,
    );
  }
  return map;
}

/** A team's pending payment requests, oldest first (the captain's queue). */
async function loadPendingPaymentRequests(db, teamId) {
  const docs = await db
    .collection("payment_requests")
    .find({ teamId: { $in: idCandidates(teamId) }, status: "pending" })
    .toArray();
  docs.sort(
    (a, b) =>
      new Date(a.createdAt ?? 0).getTime() -
      new Date(b.createdAt ?? 0).getTime(),
  );
  return docs;
}

function shapePaymentRequest(doc, player = null, paymentMap = null) {
  const shaped = {
    id: idOf(doc),
    teamId: doc.teamId != null ? String(doc.teamId) : null,
    playerId: doc.playerId != null ? String(doc.playerId) : null,
    playerName: player?.name ?? null,
    playerImage: player?.image ?? null,
    category: player?.category ?? null,
    position: player?.position ?? null,
    amount: doc.amount ?? 0,
    status: doc.status ?? "pending",
    createdAt: doc.createdAt ?? null,
    decidedAt: doc.decidedAt ?? null,
    decidedBy: doc.decidedBy != null ? String(doc.decidedBy) : null,
  };
  // The player's currently recorded amount, so the captain can see
  // what approving would replace. Only added when a map is passed
  // (captain/admin views).
  if (paymentMap) {
    shaped.currentAmountPaid = paymentMap.get(String(doc.playerId)) ?? 0;
  }
  return shaped;
}

async function shapePaymentRequests(db, docs, paymentMap = null) {
  const shaped = [];
  for (const doc of docs) {
    const player = doc.playerId
      ? await findUserById(db, doc.playerId)
      : null;
    shaped.push(shapePaymentRequest(doc, player, paymentMap));
  }
  return shaped;
}

/** Set (upsert) the current paid amount for one team+player. */
async function upsertTeamPayment(
  db,
  { teamId, playerId, captainId, amount, updatedBy, now },
) {
  await db.collection("team_payments").updateOne(
    { teamId: String(teamId), playerId: String(playerId) },
    {
      $set: {
        teamId: String(teamId),
        playerId: String(playerId),
        captainId: captainId != null ? String(captainId) : null,
        amount,
        updatedBy: String(updatedBy),
        updatedAt: now,
      },
      $setOnInsert: { createdAt: now },
    },
    { upsert: true },
  );
}

/**
 * Payment membership: the player's teamId is this team, OR the player
 * IS the team's captain (captain counts as a member even if his own
 * teamId lags — same rule as teamMemberIds in section 8j).
 */
function isPaymentTeamMember(team, player) {
  if (!team || !player) return false;
  return (
    sameId(player.teamId, idOf(team)) || sameId(team.captainId, player._id)
  );
}

/**
 * PATCH /teams/:teamId/members/:playerId/payment — the team's captain
 * (or an admin) sets how much a member has paid. Body: { amount }.
 * The player must be a member of the team (409 NOT_IN_TEAM otherwise).
 * Answers { payment: { teamId, playerId, amountPaid, updatedAt } } and
 * notifies the player (payment_updated; never the actor themself).
 */
app.patch(
  "/teams/:teamId/members/:playerId/payment",
  verifyJWT,
  requireRole(...ALL_ROLES),
  async (req, res) => {
    const amount = parsePaymentAmount(req.body);
    if (amount === null) return invalidAmount(res);
    try {
      const db = await getDb();
      const team = await findDocById(db.collection("teams"), req.params.teamId);
      if (!team) return res.status(404).json({ code: "NOT_FOUND" });
      if (!userOwnsTeam(freshActor(req), team)) {
        return res.status(403).json({
          code: "FORBIDDEN",
          message: "Only this team's captain or an admin can set payments.",
        });
      }
      const teamId = idOf(team);
      const player = await findUserById(db, req.params.playerId);
      if (!player) return res.status(404).json({ code: "NOT_FOUND" });
      if (!isPaymentTeamMember(team, player)) {
        return res.status(409).json({
          code: "NOT_IN_TEAM",
          message: "This player is not currently in this team.",
        });
      }
      const now = new Date();
      await upsertTeamPayment(db, {
        teamId,
        playerId: player._id,
        captainId: team.captainId,
        amount,
        updatedBy: req.user.userId,
        now,
      });
      await logActivity(db, req, {
        action: "team_payment_updated",
        targetType: "team",
        targetId: teamId,
        details: {
          playerId: String(player._id),
          playerName: player.name ?? null,
          amount,
        },
      });
      await notifyUsers(
        db,
        [player._id],
        "payment_updated",
        { teamId, teamName: team.name ?? null, amount },
        "/player/team",
        { relatedType: "team", relatedId: teamId },
        { excludeId: req.user.userId },
      );
      return res.status(200).json({
        payment: {
          teamId,
          playerId: String(player._id),
          amountPaid: amount,
          updatedAt: now,
        },
      });
    } catch (error) {
      console.error("[team payment update] failed:", error);
      return res.status(500).json({
        code: "SERVER_ERROR",
        message: "Could not update the payment.",
      });
    }
  },
);

/**
 * POST /teams/:teamId/payment-requests — a member asks the captain to
 * record an amount for THEMSELF. Body: { amount }. One pending request
 * per player per team (409 PAYMENT_REQUEST_PENDING). Notifies the
 * captain (payment_request). Answers 201 { request }.
 */
app.post(
  "/teams/:teamId/payment-requests",
  verifyJWT,
  requireRole(...ALL_ROLES),
  async (req, res) => {
    const amount = parsePaymentAmount(req.body);
    if (amount === null) return invalidAmount(res);
    try {
      const db = await getDb();
      const team = await findDocById(db.collection("teams"), req.params.teamId);
      if (!team) return res.status(404).json({ code: "NOT_FOUND" });
      const teamId = idOf(team);
      const player = await loadFreshUser(req);
      if (!player) {
        return res.status(401).json({
          code: "UNAUTHORIZED",
          message: "User no longer exists.",
        });
      }
      if (!isPaymentTeamMember(team, player)) {
        return res.status(403).json({
          code: "FORBIDDEN",
          message: "Only a member of this team can send a payment request.",
        });
      }
      const existing = await db.collection("payment_requests").findOne({
        teamId: { $in: idCandidates(teamId) },
        playerId: { $in: idCandidates(player._id) },
        status: "pending",
      });
      if (existing) {
        return res.status(409).json({
          code: "PAYMENT_REQUEST_PENDING",
          message:
            "You already have a pending payment request for this team.",
          requestId: idOf(existing),
        });
      }
      const now = new Date();
      const doc = {
        teamId,
        playerId: String(player._id),
        captainId: team.captainId != null ? String(team.captainId) : null,
        amount,
        status: "pending",
        createdAt: now,
        decidedAt: null,
        decidedBy: null,
      };
      const result = await db.collection("payment_requests").insertOne(doc);
      const saved = { ...doc, _id: result.insertedId };
      await logActivity(db, req, {
        action: "payment_request_created",
        targetType: "team",
        targetId: teamId,
        details: {
          playerId: String(player._id),
          playerName: player.name ?? null,
          amount,
          requestId: idOf(saved),
        },
      });
      await notifyUsers(
        db,
        [team.captainId],
        "payment_request",
        {
          teamId,
          teamName: team.name ?? null,
          playerId: String(player._id),
          playerName: player.name ?? null,
          amount,
        },
        "/captain/team",
        { relatedType: "team", relatedId: teamId },
        { excludeId: req.user.userId },
      );
      const paymentMap = await loadTeamPaymentMap(db, teamId);
      return res
        .status(201)
        .json({ request: shapePaymentRequest(saved, player, paymentMap) });
    } catch (error) {
      console.error("[payment request create] failed:", error);
      return res.status(500).json({
        code: "SERVER_ERROR",
        message: "Could not send the payment request.",
      });
    }
  },
);

/**
 * GET /teams/:teamId/payment-requests — the team's captain (or an
 * admin) lists pending requests, oldest first, each with the player's
 * name/image/category/position and currentAmountPaid.
 * Answers { paymentRequests: [...] }.
 */
app.get(
  "/teams/:teamId/payment-requests",
  verifyJWT,
  requireRole(...ALL_ROLES),
  async (req, res) => {
    try {
      const db = await getDb();
      const team = await findDocById(db.collection("teams"), req.params.teamId);
      if (!team) return res.status(404).json({ code: "NOT_FOUND" });
      if (!userOwnsTeam(freshActor(req), team)) {
        return res.status(403).json({
          code: "FORBIDDEN",
          message:
            "Only this team's captain or an admin can view payment requests.",
        });
      }
      const teamId = idOf(team);
      const paymentMap = await loadTeamPaymentMap(db, teamId);
      const paymentRequests = await shapePaymentRequests(
        db,
        await loadPendingPaymentRequests(db, teamId),
        paymentMap,
      );
      return res.status(200).json({ paymentRequests });
    } catch (error) {
      console.error("[payment requests list] failed:", error);
      return res.status(500).json({
        code: "SERVER_ERROR",
        message: "Could not load payment requests.",
      });
    }
  },
);

/**
 * POST /payment-requests/:id/approve and /reject — the team's captain
 * (or an admin) decides a pending request. Approving SETS the player's
 * team_payments amount to the requested amount; rejecting leaves it
 * unchanged. A non-pending request answers 409 ALREADY_DECIDED (the
 * conditional update also makes a double-decide race safe). The player
 * is notified (payment_approved / payment_rejected). Answers
 * { request, amountPaid } with the amount now recorded.
 */
async function decidePaymentRequest(req, res, decision) {
  try {
    const db = await getDb();
    const doc = await findDocById(
      db.collection("payment_requests"),
      req.params.id,
    );
    if (!doc) return res.status(404).json({ code: "NOT_FOUND" });
    const team = await findDocById(db.collection("teams"), doc.teamId);
    if (!team) return res.status(404).json({ code: "NOT_FOUND" });
    if (!userOwnsTeam(freshActor(req), team)) {
      return res.status(403).json({
        code: "FORBIDDEN",
        message:
          "Only this team's captain or an admin can decide payment requests.",
      });
    }
    if ((doc.status ?? "pending") !== "pending") {
      return res.status(409).json({
        code: "ALREADY_DECIDED",
        message: "This payment request has already been decided.",
      });
    }
    const teamId = idOf(team);
    const now = new Date();
    const claimed = await db.collection("payment_requests").updateOne(
      { _id: doc._id, status: "pending" },
      {
        $set: {
          status: decision,
          decidedAt: now,
          decidedBy: String(req.user.userId),
        },
      },
    );
    if (!claimed.modifiedCount) {
      return res.status(409).json({
        code: "ALREADY_DECIDED",
        message: "This payment request has already been decided.",
      });
    }
    if (decision === "approved") {
      await upsertTeamPayment(db, {
        teamId,
        playerId: doc.playerId,
        captainId: team.captainId,
        amount: doc.amount ?? 0,
        updatedBy: req.user.userId,
        now,
      });
    }
    const player = doc.playerId
      ? await findUserById(db, doc.playerId)
      : null;
    await logActivity(db, req, {
      action:
        decision === "approved"
          ? "payment_request_approved"
          : "payment_request_rejected",
      targetType: "team",
      targetId: teamId,
      details: {
        playerId: doc.playerId != null ? String(doc.playerId) : null,
        playerName: player?.name ?? null,
        amount: doc.amount ?? 0,
        requestId: idOf(doc),
      },
    });
    await notifyUsers(
      db,
      [doc.playerId],
      decision === "approved" ? "payment_approved" : "payment_rejected",
      { teamId, teamName: team.name ?? null, amount: doc.amount ?? 0 },
      "/player/team",
      { relatedType: "team", relatedId: teamId },
      { excludeId: req.user.userId },
    );
    const paymentMap = await loadTeamPaymentMap(db, teamId);
    const decided = {
      ...doc,
      status: decision,
      decidedAt: now,
      decidedBy: String(req.user.userId),
    };
    return res.status(200).json({
      request: shapePaymentRequest(decided, player, paymentMap),
      amountPaid: paymentMap.get(String(doc.playerId)) ?? 0,
    });
  } catch (error) {
    console.error("[payment request decision] failed:", error);
    return res.status(500).json({
      code: "SERVER_ERROR",
      message: "Could not decide the payment request.",
    });
  }
}

app.post(
  "/payment-requests/:id/approve",
  verifyJWT,
  requireRole(...ALL_ROLES),
  (req, res) => decidePaymentRequest(req, res, "approved"),
);

app.post(
  "/payment-requests/:id/reject",
  verifyJWT,
  requireRole(...ALL_ROLES),
  (req, res) => decidePaymentRequest(req, res, "rejected"),
);

// ---------------------------------------------------------------------------
// 8k. Phase 12 — JSON 404 for unknown API routes + final error handler.
// Registered after every route above. Socket.io requests are handled by
// the Socket.io engine attached to the same HTTP server and never reach
// Express routing, so this catch-all cannot swallow them.
// ---------------------------------------------------------------------------
app.use((req, res) => {
  return res.status(404).json({
    error: "Not found",
    code: "NOT_FOUND",
    path: req.originalUrl,
  });
});

// Final error handler: logs the real error server-side and answers with
// a generic 500 — no stack traces or internal messages ever leak to the
// client. A body-parser SyntaxError means the client sent malformed
// JSON, which is a 400, not a 500.
// eslint-disable-next-line no-unused-vars
app.use((err, req, res, _next) => {
  if (err instanceof SyntaxError && err.status === 400 && "body" in err) {
    return res.status(400).json({ error: "Invalid JSON" });
  }
  if (err?.type === "entity.too.large") {
    return res.status(413).json({ error: "Payload too large" });
  }
  console.error(`[error] ${req.method} ${req.originalUrl}:`, err);
  if (res.headersSent) return;
  return res.status(500).json({ error: "Internal server error" });
});

// ---------------------------------------------------------------------------
// 9. Index creation — run manually, never on server startup:
//      npm run create-indexes        (which runs: node index.js --create-indexes)
//    Idempotent. Without a real MONGODB_URI it prints a message and exits.
//    Indexes (from the approved plan):
//      user:               { email: 1 }                    unique
//      user:               { phoneNumber: 1 }              unique, sparse
//      user_devices:       { userId: 1, deviceType: 1 }    unique
//      match_scorer_locks: { matchId: 1 }                  unique
//      registrations:      { tournamentId: 1, teamId: 1 }  (Round 3:
//                          NOT unique any more — a rejected
//                          application must not block re-applying;
//                          a legacy unique index is dropped below)
//      notifications:      { userId: 1, createdAt: -1 }    (Phase 11)
//      match_messages:     { matchId: 1, createdAt: -1 }   (match chat)
//      match_streams:      { matchId: 1, active: 1 }       (live video)
//      match_streams:      { matchId: 1, userId: 1 }       (live video)
//      squad_requests:     { teamId: 1, status: 1 }        (Round 2)
//      squad_requests:     { playerId: 1, status: 1 }      (Round 2)
//      chat_messages:      { groupKey: 1, createdAt: -1 } (Round 4)
//      chat_messages:      { senderId: 1, clientId: 1 }   (Round 4,
//                          unique sparse — offline-send dedupe)
//      chat_reads:         { userId: 1, groupKey: 1 }     (Round 4,
//                          unique — one read mark per user+group)
//      team_payments:      { teamId: 1, playerId: 1 }     (Pack 19,
//                          unique — one paid-amount row per team+player)
//      payment_requests:   { teamId: 1, status: 1 }       (Pack 19)
//      payment_requests:   { playerId: 1, status: 1 }     (Pack 19)
// ---------------------------------------------------------------------------
async function createIndexes() {
  if (!MONGODB_URI) {
    console.log(
      "[create-indexes] MONGODB_URI is not set in server/.env — skipping. " +
        "No indexes were created.",
    );
    return;
  }

  const db = await getDb();
  const results = [];

  results.push({
    collection: "user",
    index: await db
      .collection("user")
      .createIndex({ email: 1 }, { unique: true }),
  });
  results.push({
    collection: "user",
    index: await db
      .collection("user")
      .createIndex({ phoneNumber: 1 }, { unique: true, sparse: true }),
  });
  results.push({
    collection: "user_devices",
    index: await db
      .collection("user_devices")
      .createIndex({ userId: 1, deviceType: 1 }, { unique: true }),
  });
  results.push({
    collection: "match_scorer_locks",
    index: await db
      .collection("match_scorer_locks")
      .createIndex({ matchId: 1 }, { unique: true }),
  });
  // Modification Round 3: the applications collection (still named
  // `registrations`) must allow several rows per (tournament, team)
  // — a rejected application stays as history and re-applying adds a
  // fresh pending row. Drop the legacy UNIQUE index if it exists,
  // then (re)create the lookup index non-unique.
  const registrationsIndexes = await db
    .collection("registrations")
    .indexes()
    .catch(() => []);
  for (const idx of registrationsIndexes) {
    const keys = Object.entries(idx.key ?? {});
    const isPairIndex =
      keys.length === 2 &&
      keys[0][0] === "tournamentId" &&
      keys[1][0] === "teamId";
    if (isPairIndex && idx.unique) {
      await db.collection("registrations").dropIndex(idx.name);
      console.log(
        `[create-indexes] registrations: dropped legacy unique index ${idx.name} (Round 3)`,
      );
    }
  }
  results.push({
    collection: "registrations",
    index: await db
      .collection("registrations")
      .createIndex({ tournamentId: 1, teamId: 1 }),
  });
  results.push({
    collection: "notifications",
    index: await db
      .collection("notifications")
      .createIndex({ userId: 1, createdAt: -1 }),
  });
  results.push({
    collection: "match_streams",
    index: await db
      .collection("match_streams")
      .createIndex({ matchId: 1, active: 1 }),
  });
  results.push({
    collection: "match_streams",
    index: await db
      .collection("match_streams")
      .createIndex({ matchId: 1, userId: 1 }),
  });
  results.push({
    collection: "match_messages",
    index: await db
      .collection("match_messages")
      .createIndex({ matchId: 1, createdAt: -1 }),
  });
  results.push({
    collection: "squad_requests",
    index: await db
      .collection("squad_requests")
      .createIndex({ teamId: 1, status: 1 }),
  });
  results.push({
    collection: "squad_requests",
    index: await db
      .collection("squad_requests")
      .createIndex({ playerId: 1, status: 1 }),
  });
  results.push({
    collection: "chat_messages",
    index: await db
      .collection("chat_messages")
      .createIndex({ groupKey: 1, createdAt: -1 }),
  });
  results.push({
    collection: "chat_messages",
    index: await db
      .collection("chat_messages")
      .createIndex(
        { senderId: 1, clientId: 1 },
        { unique: true, sparse: true },
      ),
  });
  results.push({
    collection: "chat_reads",
    index: await db
      .collection("chat_reads")
      .createIndex({ userId: 1, groupKey: 1 }, { unique: true }),
  });
  results.push({
    collection: "push_subscriptions",
    index: await db.collection("push_subscriptions").createIndex({ userId: 1 }),
  });
  results.push({
    collection: "push_subscriptions",
    index: await db
      .collection("push_subscriptions")
      .createIndex({ endpoint: 1 }, { unique: true }),
  });
  results.push({
    collection: "team_payments",
    index: await db
      .collection("team_payments")
      .createIndex({ teamId: 1, playerId: 1 }, { unique: true }),
  });
  results.push({
    collection: "payment_requests",
    index: await db
      .collection("payment_requests")
      .createIndex({ teamId: 1, status: 1 }),
  });
  results.push({
    collection: "payment_requests",
    index: await db
      .collection("payment_requests")
      .createIndex({ playerId: 1, status: 1 }),
  });
  for (const result of results) {
    console.log(`[create-indexes] ${result.collection}: ${result.index} ready`);
  }
  console.log("[create-indexes] Done.");
}

// ---------------------------------------------------------------------------
// 10. Start — `node index.js --create-indexes` runs index creation and exits;
//    plain `node index.js` starts the server.
// ---------------------------------------------------------------------------
if (process.argv.includes("--create-indexes")) {
  createIndexes()
    .then(() => process.exit(0))
    .catch((error) => {
      console.error("[create-indexes] Failed:", error);
      process.exit(1);
    });
} else {
  httpServer.listen(PORT, () => {
    console.log(`RPL server listening on http://localhost:${PORT}`);
  });
}

export default app;

export {
  app,
  io,
  getDb,
  loadFreshUser,
  requireRole,
  userOwnsTeam,
  userIsTeamMember,
  guardLastAdmin,
  isFixedAdmin,
};
