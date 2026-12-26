# June Mini Hub — Central Control Plane (Render + MongoDB Atlas)

Ultra-lightweight **Control Plane / Coordinator** for **June Mini Web** (only 3 npm dependencies: `express`, `mongodb`, `dotenv`).

Works together with one or more **[june-mini-web](https://github.com/imppecable/june-mini-web)** Worker Nodes running on your VPS / Pterodactyl panels.

---

## Architecture

- **Render (`june-mini-hub`)** handles:
  - Public Pairing Page (`/` — Pairing Code + QR Code)
  - Unified June Web Login (`/login`)
  - Owner Admin Control Plane (`/admin` — all nodes + all sessions)
  - Permanent User Accounts & Node Registry in **MongoDB Atlas**
  - IP + Phone Rate Limiting & Global Maintenance Mode
  - **Automatic Proxy Mode vs Direct Mode** for June Web (`/chat` & `/api/*`):
    - **Proxy Mode** (worker has raw `http://IP:PORT` panel, `DIRECT_PUBLIC_URL` blank): Render streams `/chat`, `/api/*`, media, voice notes & SSE over free HTTPS and hides your raw panel IP.
    - **Direct Mode** (worker has its own HTTPS domain, `DIRECT_PUBLIC_URL=https://s1.yourdomain.com`): Render hands off a 60s HMAC-signed SSO token straight to the VPS — zero chat/media bandwidth goes through Render!
- **VPS / Panel (`june-mini-web`)** handles:
  - All Baileys WhatsApp sockets, per-user SQLite `webchat.db`, media downloads, and Mini-Bot commands
  - Self-registers with Render via `POST /internal/heartbeat` every 30 seconds

---

## Deploy on Render (5 Minutes)

1. **Create a free MongoDB Atlas database** at [cloud.mongodb.com](https://cloud.mongodb.com):
   - Create a free M0 cluster, add a DB user, allow Network Access `0.0.0.0/0`, and copy your `MONGODB_URI`.
2. **Deploy `june-mini-hub` on Render:**
   - Go to Render → **New → Web Service** (or **Blueprint** using `render.yaml`) → select `imppecable/june-mini-hub`.
   - Set Environment Variables:
     - `MONGODB_URI` = your MongoDB Atlas connection string
     - `CLUSTER_SECRET` = a long random secret (save this — you'll paste the exact same secret on every Worker!)
     - `COOKIE_SECRET` = another long random secret
     - `ADMIN_PASSWORD` = your private `/admin` password
3. **Connect your first Worker (`june-mini-web` on Courtney Tech Panel or VPS):**
   - Set `COORDINATOR_URL=https://your-service.onrender.com`, `CLUSTER_SECRET=<same secret>`, `WORKER_INTERNAL_URL=http://YOUR_PANEL_IP:YOUR_PORT`, and `NODE_ID=Node-1`.
   - Start the worker — it registers automatically on Render within seconds!

## Tests
```bash
npm test
```
