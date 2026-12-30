'use strict';

const express = require('express');
const { createRateLimiter, getClientIp } = require('../rateLimit');
const { normalizePhone, isValidPhone } = require('../auth');

function createPublicRouter({ config, auth, db, fetchImpl }) {
    const doFetch = fetchImpl || global.fetch;
    const router = express.Router();
    const json = express.json({ limit: '64kb' });

    const pairIpLimiter = createRateLimiter({ max: config.pairRateIpMax, windowMs: config.pairRateIpWindowMs });
    const pairPhoneLimiter = createRateLimiter({ max: config.pairRatePhoneMax, windowMs: config.pairRatePhoneWindowMs });
    const loginIpLimiter = createRateLimiter({ max: config.loginRateIpMax, windowMs: config.loginRateIpWindowMs });
    const loginAccountLimiter = createRateLimiter({ max: 8, windowMs: 15 * 60 * 1000 });

    // Short-lived in-memory map for in-progress QR pairings: qrId -> { nodeId, internalUrl, directPublicUrl, password, createdAt }
    const pendingQr = new Map();
    const qrSweep = setInterval(() => {
        const cutoff = Date.now() - 10 * 60 * 1000;
        for (const [id, rec] of pendingQr.entries()) {
            if (rec.createdAt < cutoff) pendingQr.delete(id);
        }
    }, 60 * 1000);
    qrSweep.unref?.();

    function workerHeaders() {
        const h = { 'Content-Type': 'application/json' };
        if (config.clusterSecret) h['x-cluster-secret'] = config.clusterSecret;
        return h;
    }

    function resolveWebUrl(node, phone) {
        if (node?.directPublicUrl) {
            const token = auth.mintDirectSsoToken(phone);
            return `${node.directPublicUrl}/sso?token=${encodeURIComponent(token)}`;
        }
        return '/chat';
    }

    // Public Hub Status
    router.get('/api/hub/status', async (req, res) => {
        try {
            const [settings, nodes] = await Promise.all([db.getSettings(), db.listNodes()]);
            const online = nodes.filter((n) => n.alive);
            const activeSessions = online.reduce((sum, n) => sum + (Number(n.activeSessions) || 0), 0);
            const connectedSessions = online.reduce((sum, n) => sum + (Number(n.connectedSessions) || 0), 0);
            const totalCapacity = online.reduce((sum, n) => sum + (Number(n.maxSessions) || 0), 0);
            const me = auth.readUserCookie(req);

            res.json({
                ok: true,
                brandName: config.brandName,
                // Admin-set value (DB) wins over the env var, so it can be changed
                // from /admin without redeploying.
                whatsappChannelUrl: String(settings.whatsappChannelUrl || config.whatsappChannelUrl || '').trim(),
                maintenance: Boolean(settings.maintenance),
                activeSessions,
                connectedSessions,
                totalCapacity,
                freeSlots: Math.max(0, totalCapacity - activeSessions),
                onlineNodes: online.length,
                totalNodes: nodes.length,
                loggedInPhone: me?.phone || null,
                dbMode: db.mode,
            });
        } catch (err) {
            res.status(500).json({ ok: false, error: err?.message || 'Status unavailable' });
        }
    });

    // Public Pairing Code (IP + phone rate-limited, routed to best available Worker Node)
    router.post('/api/hub/pair', json, async (req, res) => {
        try {
            const settings = await db.getSettings();
            if (settings.maintenance) {
                return res.status(503).json({ ok: false, error: 'Server is in maintenance mode. Please check back soon.' });
            }

            const ipHit = pairIpLimiter.check(getClientIp(req));
            if (!ipHit.allowed) {
                res.setHeader('Retry-After', String(ipHit.retryAfterSec));
                return res.status(429).json({
                    ok: false,
                    error: `Too many pairing attempts from your IP. Try again in ${ipHit.retryAfterSec}s.`,
                    retryAfterSec: ipHit.retryAfterSec,
                });
            }

            const phone = normalizePhone(req.body?.phone || req.body?.number);
            if (!isValidPhone(phone)) {
                return res.status(400).json({
                    ok: false,
                    error: 'Enter your WhatsApp number with country code (digits only, e.g. 2348012345678).',
                });
            }

            const password = typeof req.body?.password === 'string' ? req.body.password.trim() : '';
            const pwdErr = password ? auth.validatePasswordStrength(password, phone) : null;
            if (pwdErr) return res.status(400).json({ ok: false, error: pwdErr });

            const phoneHit = pairPhoneLimiter.check(phone);
            if (!phoneHit.allowed) {
                res.setHeader('Retry-After', String(phoneHit.retryAfterSec));
                return res.status(429).json({
                    ok: false,
                    error: `Too many pairing attempts for this number. Try again in ${phoneHit.retryAfterSec}s.`,
                    retryAfterSec: phoneHit.retryAfterSec,
                });
            }

            // Prefer user's existing online worker if already assigned; otherwise pick least-loaded node!
            let target = await db.findNodeForPhone(phone);
            if (!target || !target.alive || target.maintenance || !target.internalUrl) {
                target = await db.pickBestNode();
            }
            if (!target) {
                return res.status(503).json({
                    ok: false,
                    error: 'No worker nodes are currently available (all nodes full or offline).',
                });
            }

            const wr = await doFetch(`${target.internalUrl}/internal/pair`, {
                method: 'POST',
                headers: workerHeaders(),
                body: JSON.stringify({ phone }),
                signal: AbortSignal.timeout(30000),
            });
            const wd = await wr.json().catch(() => ({ ok: false, error: 'Worker returned invalid JSON' }));
            if (!wr.ok || !wd.ok) {
                return res.status(wr.status || 502).json({
                    ok: false,
                    error: wd.error || `Worker ${target.nodeId} could not generate a pairing code.`,
                });
            }

            const { generatedPassword } = await db.upsertUser({
                phone,
                password: password || null,
                nodeId: target.nodeId,
            });
            auth.issueUserCookie(req, res, phone);

            return res.json({
                ok: true,
                phone,
                code: wd.code || null,
                alreadyConnected: Boolean(wd.alreadyConnected),
                status: wd.status || 'pairing',
                expiresInSec: wd.expiresInSec || 120,
                generatedPassword,
                nodeId: target.nodeId,
                routingMode: target.routingMode,
                webUrl: target.directPublicUrl ? '/api/hub/open' : '/chat',
            });
        } catch (err) {
            res.status(err?.status || 500).json({ ok: false, error: err?.message || 'Pairing failed' });
        }
    });

    // Poll Pairing Status by phone number
    router.get('/api/hub/pair/:phone', async (req, res) => {
        try {
            const phone = normalizePhone(req.params.phone);
            if (!isValidPhone(phone)) return res.status(400).json({ ok: false, error: 'Invalid phone number' });
            const node = await db.findNodeForPhone(phone);
            if (!node || !node.internalUrl) {
                return res.json({ ok: true, phone, status: 'not_found', connected: false });
            }
            const wr = await doFetch(`${node.internalUrl}/internal/pair/${encodeURIComponent(phone)}`, {
                headers: workerHeaders(),
                signal: AbortSignal.timeout(8000),
            });
            const wd = await wr.json().catch(() => ({ status: 'not_found', connected: false }));
            const connected = Boolean(wd.connected || wd.status === 'connected');
            return res.json({
                ok: true,
                phone,
                status: wd.status || 'not_found',
                name: wd.name || '',
                connected,
                nodeId: node.nodeId,
                routingMode: node.routingMode,
                webUrl: connected ? resolveWebUrl(node, phone) : (node.directPublicUrl ? '/api/hub/open' : '/chat'),
            });
        } catch (err) {
            res.status(502).json({ ok: false, error: err?.message || 'Worker poll failed' });
        }
    });

    // Public QR Code Pairing (routed to best online worker)
    router.post('/api/hub/qr', json, async (req, res) => {
        try {
            const settings = await db.getSettings();
            if (settings.maintenance) {
                return res.status(503).json({ ok: false, error: 'Server is in maintenance mode.' });
            }
            const ipHit = pairIpLimiter.check(getClientIp(req));
            if (!ipHit.allowed) {
                res.setHeader('Retry-After', String(ipHit.retryAfterSec));
                return res.status(429).json({
                    ok: false,
                    error: `Too many QR requests from your IP. Try again in ${ipHit.retryAfterSec}s.`,
                    retryAfterSec: ipHit.retryAfterSec,
                });
            }
            const password = typeof req.body?.password === 'string' ? req.body.password.trim() : '';
            const pwdErr = password ? auth.validatePasswordStrength(password) : null;
            if (pwdErr) return res.status(400).json({ ok: false, error: pwdErr });

            const target = await db.pickBestNode();
            if (!target) {
                return res.status(503).json({ ok: false, error: 'No worker nodes are currently available.' });
            }

            const wr = await doFetch(`${target.internalUrl}/internal/qr`, {
                method: 'POST',
                headers: workerHeaders(),
                body: JSON.stringify({}),
                signal: AbortSignal.timeout(30000),
            });
            const wd = await wr.json().catch(() => ({ ok: false, error: 'Worker returned invalid QR response' }));
            if (!wr.ok || !wd.ok) {
                return res.status(wr.status || 502).json({ ok: false, error: wd.error || 'QR generation failed' });
            }

            pendingQr.set(wd.qrId, {
                nodeId: target.nodeId,
                internalUrl: target.internalUrl,
                directPublicUrl: target.directPublicUrl || '',
                password: password || null,
                savedPhone: null,
                generatedPassword: null,
                createdAt: Date.now(),
            });

            return res.json({
                ok: true,
                qrId: wd.qrId,
                qr: wd.qr,
                qrDataUrl: wd.qrDataUrl,
                expiresInSec: wd.expiresInSec || 120,
                nodeId: target.nodeId,
            });
        } catch (err) {
            res.status(err?.status || 500).json({ ok: false, error: err?.message || 'QR pairing failed' });
        }
    });

    router.get('/api/hub/qr/:id', async (req, res) => {
        try {
            const qrId = String(req.params.id || '');
            const rec = pendingQr.get(qrId);
            if (!rec) return res.status(404).json({ ok: false, status: 'expired' });

            const wr = await doFetch(`${rec.internalUrl}/internal/qr/${encodeURIComponent(qrId)}`, {
                headers: workerHeaders(),
                signal: AbortSignal.timeout(8000),
            });
            if (!wr.ok) {
                pendingQr.delete(qrId);
                return res.status(404).json({ ok: false, status: 'expired' });
            }
            const wd = await wr.json();
            let webUrl = '/chat';

            if (wd.status === 'connected' && wd.phone) {
                if (!rec.savedPhone) {
                    const { generatedPassword } = await db.upsertUser({
                        phone: wd.phone,
                        password: rec.password,
                        nodeId: rec.nodeId,
                    });
                    rec.savedPhone = wd.phone;
                    rec.generatedPassword = generatedPassword;
                }
                auth.issueUserCookie(req, res, wd.phone);
                webUrl = resolveWebUrl(rec, wd.phone);
            }

            return res.json({
                ok: true,
                id: qrId,
                status: wd.status,
                qr: wd.qr,
                qrDataUrl: wd.qrDataUrl,
                phone: wd.phone || null,
                generatedPassword: rec.generatedPassword,
                nodeId: rec.nodeId,
                webUrl,
            });
        } catch (err) {
            res.status(502).json({ ok: false, error: err?.message || 'QR poll failed' });
        }
    });

    // Multi-User June Web Sign-In (verified against MongoDB Atlas)
    router.post('/api/hub/login', json, async (req, res) => {
        try {
            const ip = getClientIp(req);
            const phone = normalizePhone(req.body?.phone || req.body?.number);
            const password = typeof req.body?.password === 'string' ? req.body.password : '';
            if (!isValidPhone(phone) || !password || password.length > 128) {
                return res.status(400).json({ ok: false, error: 'Enter your WhatsApp number and password.' });
            }
            const ipHit = loginIpLimiter.peek(ip);
            const acctHit = loginAccountLimiter.peek(phone);
            const blocked = !ipHit.allowed ? ipHit : (!acctHit.allowed ? acctHit : null);
            if (blocked) {
                res.setHeader('Retry-After', String(blocked.retryAfterSec));
                return res.status(429).json({ ok: false, error: `Too many failed login attempts. Account locked, wait ${blocked.retryAfterSec}s.` });
            }
            const user = await db.verifyUserLogin(phone, password);
            if (!user) {
                loginIpLimiter.record(ip); loginAccountLimiter.record(phone);
                return res.status(401).json({ ok: false, error: 'Invalid WhatsApp number or password.' });
            }
            loginAccountLimiter.reset(phone);
            auth.issueUserCookie(req, res, phone);
            const node = await db.findNodeForPhone(phone);
            return res.json({
                ok: true,
                phone,
                nodeId: node?.nodeId || user.nodeId || null,
                routingMode: node?.routingMode || 'proxy',
                webUrl: resolveWebUrl(node, phone),
            });
        } catch (err) {
            res.status(500).json({ ok: false, error: err?.message || 'Login failed' });
        }
    });

    // Smart redirect to the user's June Web (Proxy -> /chat, Direct -> https://s1.domain/sso?token=...)
    router.get('/api/hub/open', async (req, res) => {
        const me = auth.readUserCookie(req);
        if (!me) return res.redirect('/login');
        const node = await db.findNodeForPhone(me.phone);
        if (!node) return res.redirect('/login');
        return res.redirect(resolveWebUrl(node, me.phone));
    });

    router.post('/api/hub/logout', (req, res) => {
        auth.revokeUserCookie(req, res);
        res.json({ ok: true });
    });

    // Multi-Account Switcher: list, switch, and remove signed-in WhatsApp accounts on this browser
    router.get('/api/hub/accounts', (req, res) => {
        const { activePhone, accounts } = auth.readAccountCookies(req);
        res.json({
            ok: true,
            activePhone,
            accounts: accounts.map((a) => ({
                phone: a.phone,
                active: a.phone === activePhone,
            })),
        });
    });

    router.post('/api/hub/accounts/switch', json, async (req, res) => {
        try {
            const phone = normalizePhone(req.body?.phone || req.body?.number);
            if (!isValidPhone(phone)) {
                return res.status(400).json({ ok: false, error: 'Invalid WhatsApp number.' });
            }
            const switched = auth.switchUserAccount(req, res, phone);
            if (!switched) {
                return res.status(401).json({ ok: false, error: 'Account is not signed in on this browser. Sign in with password first.' });
            }
            const node = await db.findNodeForPhone(phone);
            return res.json({
                ok: true,
                phone,
                nodeId: node?.nodeId || null,
                routingMode: node?.routingMode || 'proxy',
                webUrl: resolveWebUrl(node, phone),
            });
        } catch (err) {
            res.status(500).json({ ok: false, error: err?.message || 'Could not switch account' });
        }
    });

    router.post('/api/hub/accounts/remove', json, (req, res) => {
        const phone = normalizePhone(req.body?.phone || req.body?.number);
        if (!isValidPhone(phone)) {
            return res.status(400).json({ ok: false, error: 'Invalid WhatsApp number.' });
        }
        const result = auth.removeUserAccount(req, res, phone);
        res.json({ ok: true, ...result });
    });

    router.destroyLimiters = () => {
        try { clearInterval(qrSweep); } catch (_) {}
        pairIpLimiter.destroy();
        pairPhoneLimiter.destroy();
        loginIpLimiter.destroy(); loginAccountLimiter.destroy();
    };

    return router;
}

module.exports = { createPublicRouter };
