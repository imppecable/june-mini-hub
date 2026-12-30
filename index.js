'use strict';

require('dotenv').config();

const fs = require('fs');
const path = require('path');
const http = require('http');
const express = require('express');

const { createConfig } = require('./src/config');
const { createAuthHelper } = require('./src/auth');
const { createHubDb } = require('./src/db');
const { proxyToWorker, proxyWsToWorker } = require('./src/proxy');
const { createInternalRouter } = require('./src/routes/internalApi');
const { createPublicRouter } = require('./src/routes/publicApi');
const { createAdminRouter } = require('./src/routes/adminApi');
const { createSelfPinger } = require('./src/selfPing');
const { summarizeBotTotals } = require('./src/botTotals');

const PUBLIC_DIR = path.join(__dirname, 'public');
const WEBCHAT_ASSETS_DIR = path.join(PUBLIC_DIR, 'webchat-assets');
const WEBCHAT_INDEX_PATH = path.join(WEBCHAT_ASSETS_DIR, 'index.html');
const HUB_ASSET_VERSION = Date.now().toString(36);

async function createHubApp(overrides = {}) {
    const config = createConfig(overrides);
    const log = overrides.log || console.log;
    const auth = createAuthHelper(config);
    const db = await createHubDb(config, { log });

    const app = express();
    if (config.trustProxy) app.set('trust proxy', 1);
    app.disable('x-powered-by');
    app.use((_req, res, next) => {
        res.setHeader('X-Content-Type-Options', 'nosniff');
        res.setHeader('X-Frame-Options', 'DENY');
        res.setHeader('Referrer-Policy', 'no-referrer');
        next();
    });

    // Serve static June Web CSS/JS directly from Render (fast CDN edge, zero VPS hops!).
    // Chat shell/JS/CSS require a signed-in password session; only icons,
    // manifest and the service worker are public (login/PWA install).
    if (fs.existsSync(WEBCHAT_ASSETS_DIR)) {
        app.use('/webchat-assets', (req, res, next) => {
            if (/\.(png|ico|svg|jpe?g|webmanifest)$/i.test(req.path) || req.path === '/sw.js') return next();
            if (auth.readUserCookie(req)) return next();
            if (/\.html$/i.test(req.path)) return res.redirect('/login');
            return res.status(401).json({ ok: false, error: 'unauthorized' });
        });
        // Stamp relative ES module sub-imports (`from './composer.js'`) with the active `?v=`
        // version token so mobile browsers NEVER mix new HTML with cached old JS sub-modules.
        app.get('/webchat-assets/js/:file', (req, res, next) => {
            const file = String(req.params.file || '');
            if (!/^[a-zA-Z0-9._-]+\.js$/.test(file)) return next();
            const fullPath = path.join(WEBCHAT_ASSETS_DIR, 'js', file);
            fs.readFile(fullPath, 'utf8', (err, code) => {
                if (err) return next();
                const ver = typeof req.query.v === 'string' && /^[a-z0-9_-]{1,32}$/i.test(req.query.v)
                    ? req.query.v
                    : HUB_ASSET_VERSION;
                const stamped = code.replace(
                    /(from\s+['"]\.\/[^"'?]+\.js)(['"])/g,
                    `$1?v=${ver}$2`
                );
                res.setHeader('Content-Type', 'application/javascript; charset=utf-8');
                res.setHeader('Cache-Control', 'no-store, no-cache, must-revalidate');
                return res.send(stamped);
            });
        });
        app.use('/webchat-assets', express.static(WEBCHAT_ASSETS_DIR, {
            etag: true,
            maxAge: 0,
            index: false,
            setHeaders: (res) => res.setHeader('Cache-Control', 'no-cache, must-revalidate'),
        }));
        // Serve the real icon files with their correct MIME types. These used to all
        // point at logo.jpg as image/jpeg, which browsers reject for /favicon.ico and
        // which made the tab/shortcut icon fall back to a generic globe.
        const ROOT_ICON_FILES = new Map([
            ['/favicon.ico', ['favicon.ico', 'image/x-icon']],
            ['/favicon.svg', ['favicon.svg', 'image/svg+xml']],
            ['/favicon-32x32.png', ['favicon-32x32.png', 'image/png']],
            ['/apple-touch-icon.png', ['apple-touch-icon.png', 'image/png']],
            ['/icon-192.png', ['icon-192.png', 'image/png']],
            ['/icon-512.png', ['icon-512.png', 'image/png']],
            ['/badge-96.png', ['badge-96.png', 'image/png']],
            ['/manifest.webmanifest', ['manifest.webmanifest', 'application/manifest+json']],
        ]);
        for (const [routePath, [fileName, contentType]] of ROOT_ICON_FILES.entries()) {
            const fullPath = path.join(WEBCHAT_ASSETS_DIR, fileName);
            if (!fs.existsSync(fullPath)) continue;
            app.get(routePath, (_req, res) => {
                res.setHeader('Content-Type', contentType);
                res.setHeader('Cache-Control', 'public, max-age=86400');
                res.sendFile(fullPath);
            });
        }
        const swPath = path.join(WEBCHAT_ASSETS_DIR, 'sw.js');
        if (fs.existsSync(swPath)) {
            app.get('/sw.js', (_req, res) => {
                res.setHeader('Content-Type', 'application/javascript; charset=utf-8');
                res.setHeader('Cache-Control', 'no-cache, no-store, must-revalidate');
                res.setHeader('Service-Worker-Allowed', '/');
                res.sendFile(swPath);
            });
        }
    }

    // Lightweight health check for Render & Uptime monitors.
    app.get('/health', async (req, res) => {
        const nodes = await db.listNodes();
        const totals = summarizeBotTotals(nodes);
        res.json({
            ok: true,
            role: 'coordinator',
            dbMode: db.mode,
            totalBots: totals.totalBots,
            connectedSessions: totals.connectedSessions,
            onlineNodes: totals.onlineNodes,
            totalNodes: totals.totalNodes,
            uptimeSec: Math.floor(process.uptime()),
        });
    });

    const sendHtml = (file) => (req, res) => {
        res.setHeader('Cache-Control', 'no-store');
        res.sendFile(path.join(PUBLIC_DIR, file));
    };
    app.get(['/logo.jpg', '/logo.jpeg', '/favicon.jpg'], (req, res) => { res.setHeader('Content-Type', 'image/jpeg'); res.setHeader('Cache-Control', 'public, max-age=86400'); res.sendFile(path.join(PUBLIC_DIR, 'logo.jpg')); });
    app.get('/', sendHtml('index.html'));
    app.get('/login', sendHtml('login.html'));
    app.get('/admin', sendHtml('admin.html'));

    // Internal Worker Heartbeat API + Public Pairing API + Owner Admin API.
    const adminRouter = createAdminRouter({ config, auth, db, fetchImpl: overrides.fetchImpl, log });
    const internalRouter = createInternalRouter({
        config,
        auth,
        db,
        onHeartbeat: (doc, settings) => adminRouter.onWorkerHeartbeat?.(doc, settings),
    });
    const publicRouter = createPublicRouter({ config, auth, db, fetchImpl: overrides.fetchImpl });
    app.use(internalRouter);
    app.use(publicRouter);
    app.use(adminRouter);

    // Handle June Web's built-in /api/logout right on the Hub so the Render cookie is revoked immediately.
    app.post('/api/logout', (req, res) => {
        auth.revokeUserCookie(req, res);
        res.json({ ok: true });
    });

    // ─── Automatic Proxy Mode / Direct Mode June Web Dispatcher (/chat & /api/*) ───
    app.use(async (req, res, next) => {
        const isWebChatPath =
            (req.path === '/chat' || req.path === '/chat/') ||
            (req.path.startsWith('/api/') && !req.path.startsWith('/api/hub/') && !req.path.startsWith('/api/admin/'));
        if (!isWebChatPath) return next();

        const userSess = auth.readUserCookie(req);
        if (!userSess) {
            if (req.path.startsWith('/api/')) {
                return res.status(401).json({ ok: false, error: 'unauthorized' });
            }
            return res.redirect('/login');
        }

        const node = await db.findNodeForPhone(userSess.phone);
        if (!node || !node.internalUrl) {
            if (req.path.startsWith('/api/')) {
                return res.status(503).json({ ok: false, error: 'worker_unavailable' });
            }
            return res.redirect('/login');
        }

        // Direct Mode: if browser visits /chat on Render for a worker that has its own HTTPS domain,
        // seamlessly hand off with a 60s signed SSO token!
        if ((req.path === '/chat' || req.path === '/chat/') && node.directPublicUrl) {
            const token = auth.mintDirectSsoToken(userSess.phone);
            return res.redirect(`${node.directPublicUrl}/sso?token=${encodeURIComponent(token)}`);
        }

        // Proxy Mode: serve /chat HTML shell directly from Render Hub so favicon, manifest,
        // CSS, and JS always match the Hub deploy instantly with zero VPS round-trip!
        if (req.method === 'GET' && (req.path === '/chat' || req.path === '/chat/') && fs.existsSync(WEBCHAT_INDEX_PATH)) {
            return fs.readFile(WEBCHAT_INDEX_PATH, 'utf8', (err, html) => {
                if (err) {
                    return proxyToWorker(req, res, {
                        targetBaseUrl: node.internalUrl,
                        tenantPhone: userSess.phone,
                        clusterSecret: config.clusterSecret,
                    });
                }
                const stamped = html.replace(
                    /(\/webchat-assets\/(?:css|js)\/[^"'?]+)(?=["'])/g,
                    `$1?v=${HUB_ASSET_VERSION}`
                );
                res.setHeader('Content-Type', 'text/html; charset=utf-8');
                res.setHeader('Cache-Control', 'no-store, no-cache, must-revalidate');
                return res.send(stamped);
            });
        }

        // Proxy Mode: stream /api/*, media, voice notes & SSE transparently over HTTPS!
        return proxyToWorker(req, res, {
            targetBaseUrl: node.internalUrl,
            tenantPhone: userSess.phone,
            clusterSecret: config.clusterSecret,
        });
    });

    async function close() {
        publicRouter.destroyLimiters?.();
        adminRouter.destroyLimiters?.();
        await db.close();
    }

    return { app, config, auth, db, close };
}

async function startHubServer(overrides = {}) {
    const ctx = await createHubApp(overrides);
    const server = http.createServer(ctx.app);

    const upgradeSockets = new Set();

    // Authenticated WebSocket proxy (/ws/call) for live WhatsApp Web voice/video calls.
    server.on('upgrade', async (req, socket, head) => {
        upgradeSockets.add(socket);
        socket.once('close', () => upgradeSockets.delete(socket));
        const rejectWs = (code, text) => {
            try {
                if (!socket.destroyed) {
                    socket.end(`HTTP/1.1 ${code} ${text}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n`);
                }
            } catch (_) {}
        };
        try {
            const pathname = new URL(req.url || '/', 'http://localhost').pathname;
            if (pathname !== '/ws/call') return rejectWs(404, 'Not Found');
            const userSess = ctx.auth.readUserCookie(req);
            if (!userSess) return rejectWs(401, 'Unauthorized');
            const node = await ctx.db.findNodeForPhone(userSess.phone);
            if (!node || !node.internalUrl) return rejectWs(503, 'Service Unavailable');
            proxyWsToWorker(req, socket, head, {
                targetBaseUrl: node.internalUrl,
                tenantPhone: userSess.phone,
                clusterSecret: ctx.config.clusterSecret,
            });
        } catch (_) {
            rejectWs(500, 'Internal Server Error');
        }
    });

    await new Promise((resolve, reject) => {
        server.once('error', reject);
        server.listen(ctx.config.port, ctx.config.host, resolve);
    });

    const selfPinger = createSelfPinger({
        url: ctx.config.selfPingEnabled ? ctx.config.selfPingUrl : '',
        intervalMs: ctx.config.selfPingIntervalMs,
        fetchImpl: overrides.fetchImpl,
        label: 'hub',
    });
    selfPinger.start();
    const addr = server.address();
    const port = typeof addr === 'object' && addr ? addr.port : ctx.config.port;

    if (!overrides.silent) {
        console.log(`\n🌐 ${ctx.config.brandName} [COORDINATOR HUB] listening on http://${ctx.config.host}:${port}`);
        console.log(`   • Database:        ${ctx.db.mode === 'mongodb' ? `MongoDB Atlas (${ctx.config.mongoDbName})` : 'In-Memory (set MONGODB_URI!)'}`);
        console.log(`   • Pairing Page:    http://localhost:${port}/`);
        console.log(`   • June Web Login:  http://localhost:${port}/login`);
        console.log(`   • Admin Dashboard: http://localhost:${port}/admin`);
        if (ctx.config.generatedAdminPassword) {
            console.log('   • ADMIN_PASSWORD not set in env — admin login is locked until you set ADMIN_PASSWORD (value not printed for security).');
        } else {
            console.log('   • Admin auth:      loaded from ADMIN_PASSWORD\n');
        }
    }

    async function stop() {
        selfPinger.stop();
        const closing = new Promise((resolve) => server.close(() => resolve()));
        for (const s of upgradeSockets) {
            try { s.destroy(); } catch (_) {}
        }
        upgradeSockets.clear();
        server.closeAllConnections?.();
        await closing;
        await ctx.close();
    }

    return { ...ctx, server, port, stop };
}

if (require.main === module) {
    let instance = null;
    startHubServer().then((s) => {
        instance = s;
    }).catch((err) => {
        console.error('[hub] Fatal startup error:', err);
        process.exit(1);
    });

    const onSig = (sig) => {
        console.log(`\n[hub] Received ${sig} — shutting down cleanly...`);
        Promise.resolve(instance?.stop?.()).catch(() => {}).finally(() => process.exit(0));
    };
    process.on('SIGINT', () => onSig('SIGINT'));
    process.on('SIGTERM', () => onSig('SIGTERM'));
}

module.exports = { createHubApp, startHubServer };
