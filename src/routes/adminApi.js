'use strict';

const express = require('express');
const { createRateLimiter, getClientIp } = require('../rateLimit');
const { normalizePhone } = require('../auth');

function createAdminRouter({ config, auth, db, fetchImpl }) {
    const doFetch = fetchImpl || global.fetch;
    const router = express.Router();
    const json = express.json({ limit: '64kb' });
    const adminLoginLimiter = createRateLimiter({ max: 10, windowMs: 5 * 60 * 1000 });

    function requireAdmin(req, res, next) {
        if (auth.isAdminRequest(req)) return next();
        return res.status(401).json({ ok: false, error: 'admin_unauthorized' });
    }

    function workerHeaders() {
        const h = { 'Content-Type': 'application/json' };
        if (config.clusterSecret) h['x-cluster-secret'] = config.clusterSecret;
        return h;
    }

    router.post('/api/admin/login', json, (req, res) => {
        const hit = adminLoginLimiter.check(getClientIp(req));
        if (!hit.allowed) {
            return res.status(429).json({ ok: false, error: `Too many attempts. Retry in ${hit.retryAfterSec}s.` });
        }
        if (!auth.verifyAdminPassword(req.body?.password)) {
            return res.status(401).json({ ok: false, error: 'Wrong admin password.' });
        }
        auth.issueAdminCookie(req, res);
        res.json({ ok: true });
    });

    router.post('/api/admin/logout', (req, res) => {
        auth.revokeAdminCookie(req, res);
        res.json({ ok: true });
    });

    router.get('/api/admin/stats', requireAdmin, async (req, res) => {
        try {
            const [settings, nodes, registeredUsers] = await Promise.all([
                db.getSettings(),
                db.listNodes(),
                db.countUsers(),
            ]);
            const online = nodes.filter((n) => n.alive);
            const activeSessions = online.reduce((s, n) => s + (Number(n.activeSessions) || 0), 0);
            const connectedSessions = online.reduce((s, n) => s + (Number(n.connectedSessions) || 0), 0);
            const totalCapacity = online.reduce((s, n) => s + (Number(n.maxSessions) || 0), 0);

            const allSessions = [];
            for (const n of nodes) {
                for (const s of (n.sessions || [])) {
                    allSessions.push({ ...s, nodeId: n.nodeId, nodeAlive: n.alive, routingMode: n.routingMode });
                }
            }

            const mem = process.memoryUsage();
            res.json({
                ok: true,
                maintenance: Boolean(settings.maintenance),
                dbMode: db.mode,
                hub: {
                    rssMB: Math.round(mem.rss / 1024 / 1024),
                    uptimeSec: Math.floor(process.uptime()),
                    nodeVersion: process.version,
                    registeredUsers,
                },
                totals: {
                    activeSessions,
                    connectedSessions,
                    totalCapacity,
                    onlineNodes: online.length,
                    totalNodes: nodes.length,
                },
                nodes,
                sessions: allSessions,
            });
        } catch (err) {
            res.status(500).json({ ok: false, error: err?.message || 'Stats failed' });
        }
    });

    router.post('/api/admin/settings', requireAdmin, json, async (req, res) => {
        try {
            const updated = await db.updateSettings({ maintenance: req.body?.maintenance });
            res.json({ ok: true, ...updated });
        } catch (err) {
            res.status(500).json({ ok: false, error: err?.message || 'Update failed' });
        }
    });

    router.post('/api/admin/nodes/:nodeId/settings', requireAdmin, json, async (req, res) => {
        try {
            const node = await db.getNode(req.params.nodeId);
            if (!node || !node.internalUrl) return res.status(404).json({ ok: false, error: 'Node not found' });
            const wr = await doFetch(`${node.internalUrl}/internal/settings`, {
                method: 'POST',
                headers: workerHeaders(),
                body: JSON.stringify({
                    maintenance: req.body?.maintenance,
                    maxSessions: req.body?.maxSessions,
                }),
                signal: AbortSignal.timeout(8000),
            });
            const wd = await wr.json().catch(() => ({ ok: false }));
            if (!wr.ok || !wd.ok) return res.status(wr.status || 502).json({ ok: false, error: wd.error || 'Worker rejected update' });
            res.json(wd);
        } catch (err) {
            res.status(502).json({ ok: false, error: err?.message || 'Could not reach worker node' });
        }
    });

    router.delete('/api/admin/nodes/:nodeId', requireAdmin, async (req, res) => {
        const removed = await db.deleteNode(req.params.nodeId);
        res.json({ ok: true, removed });
    });

    router.delete('/api/admin/sessions/:phone', requireAdmin, async (req, res) => {
        try {
            const phone = normalizePhone(req.params.phone);
            if (!phone) return res.status(400).json({ ok: false, error: 'Invalid phone' });
            const wipeUser = req.query.wipeUser === '1' || req.query.wipeUser === 'true';
            const node = await db.findNodeForPhone(phone);
            let workerDeleted = false;

            if (node?.internalUrl) {
                try {
                    const wr = await doFetch(
                        `${node.internalUrl}/internal/sessions/${encodeURIComponent(phone)}?wipeUser=${wipeUser ? '1' : '0'}`,
                        { method: 'DELETE', headers: workerHeaders(), signal: AbortSignal.timeout(8000) }
                    );
                    workerDeleted = wr.ok;
                } catch (_) {}
            }
            if (wipeUser) await db.deleteUser(phone);
            res.json({ ok: true, phone, workerDeleted, wipedUser: wipeUser });
        } catch (err) {
            res.status(500).json({ ok: false, error: err?.message || 'Delete failed' });
        }
    });

    router.destroyLimiters = () => adminLoginLimiter.destroy();
    return router;
}

module.exports = { createAdminRouter };
