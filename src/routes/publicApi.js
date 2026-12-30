'use strict';

const crypto = require('crypto');
const express = require('express');
const { createRateLimiter, getClientIp } = require('../rateLimit');
const { normalizePhone, isValidPhone } = require('../auth');
const { summarizeBotTotals } = require('../botTotals');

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

    // Pending pairing-code claims: pairTokenHash -> { phone, password, nodeId,
    // internalUrl, directPublicUrl, generatedPassword, claimed, createdAt }.
    // A chat session cookie is issued ONLY after WhatsApp confirms pairing
    // and the browser that requested the code claims it with this token.
    // Requesting a code for someone else's number therefore grants nothing
    // and never overwrites their password.
    const pendingPair = new Map();
    const pairSweep = setInterval(() => {
        const cutoff = Date.now() - 10 * 60 * 1000;
        for (const [id, rec] of pendingPair.entries()) {
            if (rec.createdAt < cutoff) pendingPair.delete(id);
        }
    }, 60 * 1000);
    pairSweep.unref?.();
    const hashPairToken = (t) => crypto.createHash('sha256').update(String(t || '')).digest('hex');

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
            const totals = summarizeBotTotals(nodes);
            const me = auth.readUserCookie(req);

            res.json({
                ok: true,
                brandName: config.brandName,
                // Admin-set value (DB) wins over the env var, so it can be changed
                // from /admin without redeploying.
                whatsappChannelUrl: String(settings.whatsappChannelUrl || config.whatsappChannelUrl || '').trim(),
                maintenance: Boolean(settings.maintenance),
                totalBots: totals.totalBots,
                totalSessions: totals.totalSessions,
                activeSessions: totals.activeSessions,
                connectedSessions: totals.connectedSessions,
                totalCapacity: totals.totalCapacity,
                usedSessions: totals.usedSessions,
                freeSlots: totals.freeSlots,
                onlineNodes: totals.onlineNodes,
                totalNodes: totals.totalNodes,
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

            const ipHit = pairIpLimiter.peek(getClientIp(req));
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

            const phoneHit = pairPhoneLimiter.peek(phone);
            if (!phoneHit.allowed) {
                res.setHeader('Retry-After', String(phoneHit.retryAfterSec));
                return res.status(429).json({
                    ok: false,
                    error: `Too many pairing attempts for this number. Try again in ${phoneHit.retryAfterSec}s.`,
                    retryAfterSec: phoneHit.retryAfterSec,
                });
            }

            // Node selection: a bot already saved on a node re-pairs only on
            // its home node (it owns its slot there, even at 0 free). A NEW
            // number tries every candidate node in turn — one full, stale,
            // duplicate or unreachable node must never block pairing another
            // number while other nodes have slots.
            const home = await db.findNodeForPhone(phone);
            const isHomeNode = Boolean(home && ((home.phones || []).includes(phone) || (home.sessions || []).some((x) => String(x?.phone || '').replace(/\D/g, '') === phone)));
            let candidates = [];
            if (isHomeNode && home.alive && !home.maintenance && home.workerUrl) {
                candidates = [home];
            } else if (typeof db.listPairingNodes === 'function') {
                candidates = await db.listPairingNodes();
                // Heartbeat counts can be stale/wrong: if every node merely
                // LOOKS full, still ask the workers — they know their slots.
                if (!candidates.length) candidates = await db.listPairingNodes({ includeFull: true });
            } else {
                const best = await db.pickBestNode();
                if (best) candidates = [best];
            }
            if (!candidates.length) {
                const nodes = await db.listNodes().catch(() => []);
                const alive = nodes.filter((n) => n.alive && !n.maintenance && n.workerUrl);
                return res.status(503).json({
                    ok: false,
                    error: alive.length
                        ? 'All server nodes are currently full. Please try again later.'
                        : 'No worker node is online right now. Please try again shortly.',
                });
            }

            let target = null;
            let wd = null;
            let lastFail = null;
            for (const candidate of candidates) {
                try {
                    const wr = await doFetch(`${candidate.workerUrl || candidate.internalUrl}/internal/pair`, {
                        method: 'POST',
                        headers: workerHeaders(),
                        body: JSON.stringify({ phone }),
                        signal: AbortSignal.timeout(60000),
                    });
                    const data = await wr.json().catch(() => ({ ok: false, error: 'Worker returned invalid JSON' }));
                    if (wr.ok && data.ok && (data.alreadyConnected || data.code)) {
                        target = candidate;
                        wd = data;
                        break;
                    }
                    lastFail = {
                        status: wr.status === 403 ? 502 : (wr.status || 502),
                        error: wr.status === 403
                            ? 'Worker rejected the hub (CLUSTER_SECRET mismatch). Set the same CLUSTER_SECRET on hub and worker, then redeploy both.'
                            : (data.error || (data.ok ? 'Worker returned no pairing code. Please try again.' : `Worker ${candidate.nodeId} could not generate a pairing code.`)),
                    };
                    if (wr.status === 400) break;
                } catch (err) {
                    lastFail = { status: 502, error: `Worker ${candidate.nodeId} unreachable. Please try again shortly.` };
                }
            }
            if (!target) {
                return res.status(lastFail?.status || 503).json({ ok: false, error: lastFail?.error || 'All server nodes are currently full. Please try again later.' });
            }

            // Only a successfully issued code counts against the rate limit,
            // so failed attempts never lock the user out of pairing.
            if (!wd.alreadyConnected) { pairIpLimiter.record(getClientIp(req)); pairPhoneLimiter.record(phone); }

            if (wd.alreadyConnected) {
                // Already paired: chat requires the account password.
                // Never issue a session or change the password from pairing.
                return res.json({
                    ok: true,
                    phone,
                    code: null,
                    alreadyConnected: true,
                    requireLogin: true,
                    status: 'connected',
                    expiresInSec: 0,
                    generatedPassword: null,
                    nodeId: target.nodeId,
                    routingMode: target.routingMode,
                    webUrl: '/login',
                });
            }

            const pairToken = crypto.randomBytes(24).toString('base64url');
            pendingPair.set(hashPairToken(pairToken), {
                phone,
                password: password || null,
                nodeId: target.nodeId,
                internalUrl: target.internalUrl,
                directPublicUrl: target.directPublicUrl || '',
                generatedPassword: null,
                claimed: false,
                createdAt: Date.now(),
            });

            return res.json({
                ok: true,
                phone,
                code: wd.code || null,
                pairToken,
                alreadyConnected: false,
                status: wd.status || 'pairing',
                expiresInSec: wd.expiresInSec || 120,
                generatedPassword: null,
                nodeId: target.nodeId,
                routingMode: target.routingMode,
                webUrl: '/login',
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
            let node = await db.findNodeForPhone(phone);
            // A just-paired number may not be in any heartbeat yet: the
            // claim token knows which node issued its code — poll that node
            // directly instead of reporting not_found / never claiming.
            const earlyToken = String(req.headers['x-pair-token'] || req.query?.pairToken || '');
            const earlyRec = earlyToken ? pendingPair.get(hashPairToken(earlyToken)) : null;
            if ((!node || !node.internalUrl) && earlyRec && earlyRec.phone === phone && earlyRec.internalUrl) {
                node = { nodeId: earlyRec.nodeId, internalUrl: earlyRec.internalUrl, directPublicUrl: earlyRec.directPublicUrl || '' };
            }
            if (!node || !node.internalUrl) {
                return res.json({ ok: true, phone, status: 'not_found', connected: false });
            }
            const wr = await doFetch(`${node.internalUrl}/internal/pair/${encodeURIComponent(phone)}`, {
                headers: workerHeaders(),
                signal: AbortSignal.timeout(8000),
            });
            const wd = await wr.json().catch(() => ({ status: 'not_found', connected: false }));
            const connected = Boolean(wd.connected || wd.status === 'connected');

            // Claim: only the browser holding the one-time pair token (or an
            // already signed-in session for this same number) may receive a
            // chat session / SSO link. Knowing the phone number is not enough.
            const pairToken = String(req.headers['x-pair-token'] || req.query?.pairToken || '');
            const rec = pairToken ? pendingPair.get(hashPairToken(pairToken)) : null;
            const claim = rec && rec.phone === phone && Date.now() - rec.createdAt < 10 * 60 * 1000 ? rec : null;
            const me = auth.readUserCookie(req);
            let webUrl = '/login';
            let generatedPassword = null;
            if (connected && claim) {
                if (!claim.claimed) {
                    const up = await db.upsertUser({
                        phone,
                        password: claim.password,
                        nodeId: claim.nodeId || node.nodeId,
                    });
                    claim.generatedPassword = up.generatedPassword;
                    claim.claimed = true;
                }
                generatedPassword = claim.generatedPassword;
                auth.issueUserCookie(req, res, phone);
                webUrl = resolveWebUrl(node, phone);
            } else if (connected && me?.phone === phone) {
                webUrl = resolveWebUrl(node, phone);
            }
            return res.json({
                ok: true,
                phone,
                status: wd.status || 'not_found',
                connected,
                // Fresh reissued code, only for the browser that requested
                // pairing (claim token) — never for a bare phone poll.
                code: claim && !connected ? (wd.code || null) : null,
                expiresInSec: claim ? (wd.expiresInSec ?? null) : null,
                requireLogin: connected && webUrl === '/login',
                generatedPassword,
                nodeId: node.nodeId,
                routingMode: node.routingMode,
                webUrl,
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
            const password = typeof req.body?.password === 'string' ? req.body.password : '';
            if (!isValidPhone(phone)) {
                return res.status(400).json({ ok: false, error: 'Invalid WhatsApp number.' });
            }
            // Switching accounts always asks for that account's password.
            if (!password) {
                return res.status(401).json({ ok: false, error: 'Enter the password for this account.', passwordRequired: true });
            }
            const ip = getClientIp(req);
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
                return res.status(401).json({ ok: false, error: 'Invalid WhatsApp number or password.', passwordRequired: true });
            }
            loginAccountLimiter.reset(phone);
            const switched = auth.switchUserAccount(req, res, phone) || (auth.issueUserCookie(req, res, phone), { phone });
            if (!switched) {
                return res.status(401).json({ ok: false, error: 'Sign in with password first.', passwordRequired: true });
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
        try { clearInterval(qrSweep); clearInterval(pairSweep); } catch (_) {}
        pairIpLimiter.destroy();
        pairPhoneLimiter.destroy();
        loginIpLimiter.destroy(); loginAccountLimiter.destroy();
    };

    return router;
}

module.exports = { createPublicRouter };
