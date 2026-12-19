<div align="center">

<!-- <img src="banner.png" alt="RPL — RUET Premier League" width="100%" /> -->

# 🏏 RPL Server — Express API

### The backend engine of RUET Premier League

A role-based cricket tournament API powering authentication, teams, tournaments, live scoring, results, statistics, notifications, Web Push, and realtime group chat.

[![Node.js](https://img.shields.io/badge/Node.js-20+-339933?style=for-the-badge&logo=node.js&logoColor=white)](https://nodejs.org/)
[![Express](https://img.shields.io/badge/Express-5-000000?style=for-the-badge&logo=express&logoColor=white)](https://expressjs.com/)
[![MongoDB](https://img.shields.io/badge/MongoDB-Native_Driver-47A248?style=for-the-badge&logo=mongodb&logoColor=white)](https://www.mongodb.com/)
[![Socket.io](https://img.shields.io/badge/Socket.io-Realtime-010101?style=for-the-badge&logo=socket.io&logoColor=white)](https://socket.io/)
[![JWT](https://img.shields.io/badge/Auth-JWT-000000?style=for-the-badge&logo=jsonwebtokens&logoColor=white)](https://jwt.io/)

**Part of the RPL Tournament Management System**

Frontend: **`rpl-client`** · Backend: **`rpl-server`**

**🌐 Live Client:** _https://ruet-premier-league.vercel.app_  
**🌐 Live Server:** _https://rpl-api-lc6k.onrender.com_

</div>

---

## 📌 Table of Contents

<details open>
<summary><strong>Explore the backend documentation</strong></summary>

- [📖 About](#-about)
- [✨ Core Responsibilities](#-core-responsibilities)
- [🏗️ Request Flow](#️-request-flow)
- [🔌 API Overview](#-api-overview)
- [⚠️ Important Error Codes](#️-important-error-codes)
- [🧰 Technology Stack](#-technology-stack)
- [⚙️ Getting Started](#️-getting-started)
- [🔑 Environment Variables](#-environment-variables)
- [📲 Generate VAPID Keys](#-generate-vapid-keys)
- [📜 Available Scripts](#-available-scripts)
- [☁️ Deployment](#️-deployment)
- [🔒 Security Notes](#-security-notes)
- [👨‍💻 Developer](#-developer)

</details>

---

## 📖 About

**RPL Server** is the Express API backend for the **RPL (RUET Premier League) Tournament Management System**. It works with the Next.js frontend, **`rpl-client`**, and provides the server-side logic for the complete tournament platform.

### A deliberately single-file backend

The entire server is organized in one file:

```text
index.js
```

The file contains approximately **11,200 lines**, organized into clearly separated sections for routes, middleware, realtime communication, notifications, and Web Push.

- No build step
- No transpiler
- Runs directly with Node.js

The server shares one MongoDB database with the frontend.

> **Authentication ownership:** Registration, Gmail verification, PIN credentials, and Better Auth sessions are managed by the client. This server verifies the Better Auth session and issues its own JWT pair for API access.

---

## ✨ Core Responsibilities

<details open>
<summary><strong>🔑 Authentication Bridge & Device Management</strong></summary>

- Exchanges a Better Auth session for a JWT pair.
- Access token lifetime: **15 minutes**.
- Refresh token lifetime: **7 days**.
- Refresh tokens rotate on use.
- Maximum two devices per user: **one web + one phone**.
- Device swap logs out the previous device through Socket.io in realtime.

</details>

<details>
<summary><strong>🛡️ Role-based Authorization</strong></summary>

- Every mutating route verifies the JWT.
- Caller roles are checked against a fresh database read.
- Sensitive operations are restricted to admins.
- Ownership and account-status checks protect restricted actions.

</details>

<details>
<summary><strong>👥 Teams & Squad Management</strong></summary>

- Captains create teams and request players.
- Admins approve team and squad requests.
- A player cannot join a second team while already belonging to another team.
- Duplicate team membership is rejected with `409 PLAYER_IN_OTHER_TEAM`.

</details>

<details>
<summary><strong>🏆 Tournaments & Applications</strong></summary>

- Captains apply to tournaments in one click when applications are open.
- Admins approve or reject applications.
- Fixtures can only be created between teams with approved tournament applications.
- Tournament status transitions are validated.

</details>

<details>
<summary><strong>🎯 Live Match Scoring</strong></summary>

- Ball-by-ball scorecards.
- A single active scorer lock per match.
- Heartbeat-based scorer lock management.

</details>

<details>
<summary><strong>📊 Results & Statistics</strong></summary>

- Admin-verified results drive tournament standings.
- Automatic Net Run Rate (NRR).
- Leaderboards and per-player career statistics.
- Career statistics are based on tournament matches only.

</details>

<details>
<summary><strong>🔔 Notifications & Web Push</strong></summary>

- In-app notifications delivered over Socket.io.
- VAPID Web Push notifications.
- Push notifications can reach phones even when the app is closed.
- Push remains unavailable until VAPID keys are configured.

</details>

<details>
<summary><strong>💬 Realtime Group Chat</strong></summary>

- Team group chats.
- Dedicated Captains chat.
- Membership is derived dynamically from team and role data.
- No manually maintained chat member lists are required.

</details>

<details>
<summary><strong>🪪 Player Cards & Payment Tracking</strong></summary>

- Captain-first player cards with sorting by name, position, category (A–J), or amount paid.
- Captains record how much each player has paid; players can report a payment and request an update.
- Captain approves or rejects payment requests; amounts stay private to the player, their captain, and admins — never in public responses.

</details>

<details>
<summary><strong>📊 Google Sheet Live Sync</strong></summary>

- Players, Teams, Tournaments, Matches, Payments, and Applications mirror live to a Google Sheet (one tab each) through an Apps Script webhook.
- Admin Settings includes a one-click sync-all backfill.
- Passwords and PINs are never synced; sync stays disabled until the webhook env vars are set.

</details>

<details>
<summary><strong>🧾 Monitoring & API Protection</strong></summary>

- Activity logs for every mutation.
- Rate limiting.
- Smoke test suite.

</details>

---

## 🏗️ Request Flow

The frontend first exchanges its Better Auth session for server-issued JWTs. Subsequent protected API requests use the access token.

```mermaid
sequenceDiagram
    autonumber
    participant C as Next.js Client
    participant S as Express Server (index.js)
    participant DB as MongoDB (Shared)

    C->>S: POST /auth/exchange (Better Auth session cookie)
    S->>DB: Verify session + load user and roles
    S->>DB: Create or refresh device record
    Note over S,DB: Maximum 1 web + 1 phone
    S-->>C: Access JWT (15m) + Refresh JWT (7d)
    C->>S: API request with Bearer access token
    S->>DB: Verify fresh user and role (requireRole)
    S-->>C: JSON response
    S-->>C: Socket.io events / Web Push
```

<details>
<summary><strong>🔄 Token lifecycle details</strong></summary>

| Token | Lifetime | Purpose |
|---|---:|---|
| Access token | 15 minutes | Authorizes API requests |
| Refresh token | 7 days | Renews the token pair |

Refresh tokens are stored hashed and rotate during refresh. Device records associate active sessions with individual devices.

</details>

---

## 🔌 API Overview

The API uses JSON request and response bodies. **JWT authentication is required unless an endpoint is explicitly public or part of the authentication exchange flow.**

<details open>
<summary><strong>🌍 Public API — no authentication</strong></summary>

| Method | Endpoint | Purpose |
|---|---|---|
| GET | `/public/home` | Public home data |
| GET | `/public/tournaments` | Public tournaments |
| GET | `/public/teams` | Public teams |
| GET | `/public/matches` | Public matches |
| GET | `/public/standings` | Public standings |
| GET | `/public/leaderboards` | Public leaderboards |
| GET | `/public/players/:id/stats` | Public player statistics |
| GET | `/public/announcements` | Public announcements |

**Privacy rule:** Public responses expose public fields only — never email or phone numbers. Only verified results are exposed.

</details>

<details>
<summary><strong>🔐 Authentication API</strong></summary>

| Method | Endpoint | Purpose |
|---|---|---|
| POST | `/auth/exchange` | Exchange Better Auth session for JWTs |
| POST | `/auth/swap-device` | Swap an existing device |
| POST | `/auth/refresh` | Rotate and refresh tokens |
| POST | `/auth/logout` | Log out |
| GET | `/auth/devices` | List active devices |
| GET | `/auth/me` | Get current authenticated user |

</details>

<details>
<summary><strong>⚙️ Preferences API</strong></summary>

| Method | Endpoint | Purpose |
|---|---|---|
| GET | `/preferences` | Read preferences |
| PATCH | `/preferences` | Update preferences |

Supported preferences include theme (Dark by default), language (Bangla by default), and chat icon.

</details>

<details>
<summary><strong>👥 Teams API</strong></summary>

| Operations | Purpose |
|---|---|
| `POST /teams` | Create a team |
| `PATCH /teams/:id` | Update a team |
| Squad add/remove | Manage team members |
| `squad_requests` decisions | Process squad requests |

**Permission flow:** Captain creates their own team → Admin approves it.

A player already assigned to another team cannot be added again.

</details>

<details>
<summary><strong>🏆 Tournaments API</strong></summary>

| Operations | Purpose |
|---|---|
| Tournament CRUD | Create, read, update, and delete tournaments |
| Status transitions | Change tournament status |
| `POST /tournaments/:id/apply` | Submit a team application |
| Admin application decisions | Approve or reject applications |

Applications are lightweight: captains apply when applications are open, and admins make the decision.

</details>

<details>
<summary><strong>🏏 Matches API</strong></summary>

| Operations | Purpose |
|---|---|
| Match CRUD | Manage matches |
| Fixture clash warnings | Warn about scheduling conflicts |
| Live scoring state | Manage scoring data |
| Scorer lock | Control active scorer |
| Submit result | Submit match result |

Supported match kinds: `tournament` and `normal`.

**Important:** Fixture scheduling clashes are warnings, not blocking errors. The response can include:

```json
{
  "warnings": ["TEAM_SCHEDULE_CLASH"]
}
```

</details>

<details>
<summary><strong>🛡️ Admin API</strong></summary>

Admin-only operations include user and role management, team and squad approvals, tournament application decisions, result verification and rejection, reports, `GET /admin/stats`, and activity logs.

**Additional guards:** Last-admin protection, self-modification protection, and fixed-admin protection — an admin marked `isFixedAdmin` in MongoDB can never be demoted or blocked.

Admin also manages system settings and the Google Sheet sync-all backfill. Team payment endpoints let captains record amounts and approve or reject player payment requests.

</details>

<details>
<summary><strong>🔔 Notifications API</strong></summary>

| Operation | Purpose |
|---|---|
| List notifications | Retrieve notifications |
| Mark read | Update read status |
| Unread count | Get unread notification count |

Notifications are also delivered over Socket.io and Web Push.

</details>

<details>
<summary><strong>💬 Chats API</strong></summary>

| Operation | Purpose |
|---|---|
| `GET /chats` | Retrieve available chats |
| Group messages | Retrieve messages per group |
| Read markers | Track read status |
| Delete | Delete messages |

Group keys: `captains` and `team:<teamId>`.

</details>

<details>
<summary><strong>📲 Web Push API</strong></summary>

| Method | Endpoint | Purpose |
|---|---|---|
| GET | `/push/vapid-public-key` | Retrieve public VAPID key |
| POST | `/push/subscribe` | Register push subscription |
| POST | `/push/unsubscribe` | Remove push subscription |

Until VAPID keys are configured, push endpoints can return `503 PUSH_NOT_CONFIGURED`.

</details>

---

## ⚠️ Important Error Codes

| Status / Code | Meaning |
|---|---|
| `409 DEVICE_LIMIT` | A device of this type is already logged in; client shows Cancel / Swap |
| `409 PLAYER_IN_OTHER_TEAM` | Player already belongs to another captain's team |
| `409 TEAM_NOT_APPROVED_FOR_TOURNAMENT` | Fixture requires both teams to have approved applications |
| `409 APPLICATIONS_CLOSED` | Tournament applications are closed |
| `409 ALREADY_APPLIED` | Team has already applied |
| `409 INVALID_TRANSITION` | Invalid tournament status transition |
| `403 ACCOUNT_NOT_ACTIVE` | Account is disabled |
| `403 FORBIDDEN` | Role or ownership check failed |
| `429 PIN_LOCKED` | Three wrong PIN attempts lock that phone number for five minutes (client-side route) |
| `503 PUSH_NOT_CONFIGURED` | VAPID keys are not configured on the server |

<details>
<summary><strong>💡 Important behavior notes</strong></summary>

- `DEVICE_LIMIT` triggers a Cancel / Swap flow in the client.
- `PLAYER_IN_OTHER_TEAM` prevents a player from being assigned to another team.
- Tournament fixtures require approved applications from both teams.
- Fixture scheduling clashes return warnings; they do not block fixture creation.
- `PIN_LOCKED` is handled by the client-side route.

</details>

---

## 🧰 Technology Stack

| Area | Technology |
|---|---|
| Runtime | Node.js 20+ |
| Framework | Express 5 |
| Server structure | Single `index.js` file; no build step |
| Database | MongoDB Native Driver |
| Realtime | Socket.io — rooms per user and per chat group |
| Authentication | `jsonwebtoken` + Better Auth session verification |
| Push | `web-push` with VAPID |
| Email | Nodemailer |
| Validation | Zod |
| Security | CORS allowlist, rate limiting, security headers |

**Push implementation:** `web-push` is lazy-loaded and remains silently disabled until configured.

---

## ⚙️ Getting Started

### 1. Prerequisites

- [Node.js 20+](https://nodejs.org/)
- A MongoDB database, such as MongoDB Atlas
- The **`rpl-client`** application running — it owns registration and login through Better Auth

### 2. Clone the repository

```bash
git clone <your-server-repository-url>
cd <your-server-folder>
```

### 3. Install dependencies

```bash
npm install
```

### 4. Configure environment variables

```bash
cp .env.example .env
```

Fill in the required values in `.env`. See [Environment Variables](#-environment-variables).

### 5. Create MongoDB indexes

Run this once after setup, and again whenever a new release adds indexes:

```bash
npm run create-indexes
```

### 6. Start the server

```bash
npm start
```

For development with Node watch mode:

```bash
npm run dev
```

---

## 🔑 Environment Variables

Create a `.env` file in the server project root.

| Variable | Purpose |
|---|---|
| `MONGODB_URI` | MongoDB connection string |
| `MONGODB_DB` | Database name; defaults to `rpl_db` |
| `JWT_SECRET` | Signing secret for the JWT pair |
| `JWT_ACCESS_EXPIRES` | Access token lifetime; defaults to `15m` |
| `JWT_REFRESH_EXPIRES` | Refresh token lifetime; defaults to `7d` |
| `CLIENT_URL` | Client origin for CORS allowlist and links |
| `PORT` | Server port; hosting provider may supply it |
| `VAPID_PUBLIC_KEY` | Public Web Push VAPID key |
| `VAPID_PRIVATE_KEY` | Private Web Push VAPID key |
| `VAPID_SUBJECT` | Web Push contact; defaults to `mailto:admin@rpl.local` |
| `GOOGLE_SHEET_WEBHOOK_URL` | Apps Script Web App URL for Google Sheet live sync (optional) |
| `GOOGLE_SHEET_SECRET` | Shared secret checked by the Apps Script webhook (optional) |

> 🔒 **Keep secrets private.** Never commit `.env` or expose `JWT_SECRET`, `VAPID_PRIVATE_KEY`, or database credentials in frontend code.

---

## 📲 Generate VAPID Keys

VAPID keys are required to enable Web Push notifications.

### 1. Install `web-push` if needed

```bash
npm install web-push
```

### 2. Generate a key pair

```bash
node -e "const wp=require('web-push'); console.log(wp.generateVAPIDKeys())"
```

### 3. Add the generated values to `.env`

```env
VAPID_PUBLIC_KEY=your_public_key
VAPID_PRIVATE_KEY=your_private_key
VAPID_SUBJECT=mailto:your-contact@example.com
```

Use the generated key values. Do not share the private key publicly.

---

## 📜 Available Scripts

| Command | Description |
|---|---|
| `npm start` | Start the server |
| `npm run dev` | Start with `node --watch` |
| `npm run create-indexes` | Create or update MongoDB indexes; idempotent |
| `npm run test:smoke` | Run 28 smoke checks against a test database |

---

## ☁️ Deployment

The backend uses Socket.io for realtime communication, so hosting choice affects chat and notification behavior.

<details open>
<summary><strong>⭐ Recommended: Always-on hosting (e.g. Render)</strong></summary>

An always-on host is recommended for a persistent Socket.io connection.

1. Create a Web Service.
2. Set the install/build command to `npm install`.
3. Set the start command to `node index.js`.
4. Configure all required environment variables.
5. Choose a region close to your users.

**Free-tier note:** Free tiers may sleep after roughly 15 minutes of inactivity. The first request after sleeping can be delayed by approximately 30–60 seconds.

</details>

<details>
<summary><strong>Vercel: Serverless hosting</strong></summary>

Vercel can run REST endpoints, but persistent Socket.io connections cannot survive serverless function execution.

As a result:

- Chat and notifications use polling fallback.
- Realtime updates are slower.
- Polling delays can reach approximately 25 seconds.

Use this option only if the polling fallback is acceptable.

</details>

---

## 🔒 Security Notes

<details open>
<summary><strong>Token storage & rotation</strong></summary>

- Refresh tokens are stored as **SHA-256 hashes**.
- Each device has its own refresh-token record.
- Refresh tokens rotate on every use.
- A **30-second grace period** is provided for the previous token so multiple open tabs do not log each other out.

</details>

<details>
<summary><strong>Device swap & session invalidation</strong></summary>

- Swapping a device deletes the old device record.
- The old refresh token becomes invalid immediately.
- The old device receives a realtime force-logout event.

</details>

<details>
<summary><strong>API protection & activity tracking</strong></summary>

- Auth endpoints have strict rate limits: exchange, swap, and refresh.
- Other endpoints use a general rate limit.
- Every mutation writes an activity log.
- Mutating routes verify the caller's JWT and roles against a fresh database read.

</details>

---

## 👨‍💻 Developer

<div align="center">

### MD NAIMUR RAHMAN

**Backend Developer — RPL Server**

_RPL — RUET Premier League_ 🏏

Built to power a complete cricket tournament experience with secure APIs and realtime communication.

</div>

---

<div align="center">

**If you find this project useful, consider giving the repository a ⭐**

<sub>Made with passion for cricket and technology.</sub>

</div>
