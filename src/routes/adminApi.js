'use strict';

const express = require('express');
const { summarizeBotTotals } = require('../botTotals');
const { createRateLimiter, getClientIp } = require('../rateLimit');
const { normalizePhone } = require('../auth');

function createAdminRouter({ config, auth, db, fetchImpl, log = console.log }) {
    const doFetch = fetchImpl || global.fetch;
    const router = express.Router();
    const json = express.json({ limit: '64kb' });
    const adminLoginLimiter = createRateLimiter({ max: 5, windowMs: 15 * 60 * 1000 });
    let lastAutoUpdateSummary = null;
    let fleetUpdateBusy = false;
    const bootCheckedNodes = new Set();
    const inFlightNodeChecks = new Set();

    function requireAdmin(req, res, next) {
        if (auth.isAdminRequest(req)) return next();
        return res.status(401).json({ ok: false, error: 'admin_unauthorized' });
    }

    function workerHeaders() {
        const h = { 'Content-Type': 'application/json' };
        if (config.clusterSecret) h['x-cluster-secret'] = config.clusterSecret;
        return h;
    }

    async function checkFleetUpdates(targetNodeId = '') {
        const allNodes = await db.listNodes();
        const filtered = targetNodeId
            ? allNodes.filter((n) => n.nodeId === targetNodeId)
            : allNodes;
        const online = filtered.filter((n) => n.alive && n.internalUrl);
        if (!online.length) {
            return {
                ok: true,
                anyUpdates: false,
                status: 'no_online_nodes',
                updatableCount: 0,
                upToDateCount: 0,
                unreachableCount: 0,
                checkedAt: Date.now(),
                message: targetNodeId
                    ? `Node "${targetNodeId}" is offline or unreachable.`
                    : 'No online worker nodes are connected right now.',
                nodes: [],
            };
        }

        const results = await Promise.all(online.map(async (n) => {
            try {
                const wr = await doFetch(`${n.internalUrl}/internal/update/check`, {
                    method: 'GET',
                    headers: workerHeaders(),
                    signal: AbortSignal.timeout(25000),
                });
                const wd = await wr.json().catch(() => null);
                if (!wr.ok || !wd) {
                    return {
                        nodeId: n.nodeId,
                        ok: false,
                        hasUpdate: false,
                        status: 'unreachable',
                        currentCommit: n.gitCommit || '',
                        message: wd?.error || `Worker returned HTTP ${wr.status}`,
                    };
                }
                return { nodeId: n.nodeId, ...wd };
            } catch (err) {
                return {
                    nodeId: n.nodeId,
                    ok: false,
                    hasUpdate: false,
                    status: 'unreachable',
                    currentCommit: n.gitCommit || '',
                    message: err?.message || 'Could not reach worker node',
                };
            }
        }));

        const updatable = results.filter((r) => r.ok && r.hasUpdate);
        const upToDate = results.filter((r) => r.ok && !r.hasUpdate && r.supported !== false);
        const unsupported = results.filter((r) => r.ok && r.supported === false);
        const unreachable = results.filter((r) => !r.ok);

        let message;
        let status;
        if (updatable.length > 0) {
            status = 'update_available';
            const totalCommits = Math.max(...updatable.map((u) => Number(u.behindCount) || 1));
            const latest = updatable[0].latestCommit || '';
            message = `Update available on ${updatable.length} of ${online.length} online node${online.length === 1 ? '' : 's'}${latest ? ` (latest: ${latest}, ${totalCommits} new commit${totalCommits === 1 ? '' : 's'})` : ''}.`;
        } else if (unreachable.length === online.length) {
            status = 'unreachable';
            message = 'Could not check updates — unable to reach online worker nodes.';
        } else if (unsupported.length === online.length) {
            status = 'unsupported';
            message = 'Remote git updates are not available on these nodes (.git folder missing).';
        } else {
            status = 'up_to_date';
            const cur = upToDate[0]?.currentCommit || '';
            message = `Update not available — all ${upToDate.length} online node${upToDate.length === 1 ? '' : 's'} ${upToDate.length === 1 ? 'is' : 'are'} already running the latest version${cur ? ` (${cur})` : ''}.`;
        }

        return {
            ok: true,
            anyUpdates: updatable.length > 0,
            status,
            updatableCount: updatable.length,
            upToDateCount: upToDate.length,
            unsupportedCount: unsupported.length,
            unreachableCount: unreachable.length,
            checkedAt: Date.now(),
            message,
            nodes: results,
        };
    }

    async function applyFleetUpdates({ nodeId = '', scheduleRestart = true } = {}) {
        if (fleetUpdateBusy) {
            return {
                ok: true,
                anyUpdated: false,
                status: 'in_progress',
                updatedCount: 0,
                upToDateCount: 0,
                unreachableCount: 0,
                message: 'A fleet update check is already in progress. Please wait a few seconds.',
                results: [],
            };
        }
        fleetUpdateBusy = true;
        try {
            const allNodes = await db.listNodes();
            const filtered = nodeId
                ? allNodes.filter((n) => n.nodeId === nodeId)
                : allNodes;
            const online = filtered.filter((n) => n.alive && n.internalUrl);
            if (!online.length) {
                return {
                    ok: true,
                    anyUpdated: false,
                    status: 'no_online_nodes',
                    updatedCount: 0,
                    upToDateCount: 0,
                    unreachableCount: 0,
                    checkedAt: Date.now(),
                    message: nodeId
                        ? `Node "${nodeId}" is offline or unreachable.`
                        : 'No online worker nodes found to update.',
                    results: [],
                };
            }

            const results = await Promise.all(online.map(async (n) => {
                try {
                    const wr = await doFetch(`${n.internalUrl}/internal/update/apply`, {
                        method: 'POST',
                        headers: workerHeaders(),
                        body: JSON.stringify({ scheduleRestart }),
                        signal: AbortSignal.timeout(90000),
                    });
                    const wd = await wr.json().catch(() => null);
                    if (!wr.ok || !wd) {
                        return {
                            nodeId: n.nodeId,
                            ok: false,
                            updated: false,
                            restarted: false,
                            status: 'unreachable',
                            message: wd?.error || `Worker returned HTTP ${wr.status}`,
                        };
                    }
                    return { nodeId: n.nodeId, ...wd };
                } catch (err) {
                    return {
                        nodeId: n.nodeId,
                        ok: false,
                        updated: false,
                        restarted: false,
                        status: 'unreachable',
                        message: err?.message || 'Could not reach worker node',
                    };
                }
            }));

            const updated = results.filter((r) => r.ok && r.updated);
            const upToDate = results.filter((r) => r.ok && !r.updated && r.status === 'up_to_date');
            const unsupported = results.filter((r) => r.ok && r.status === 'unsupported');
            const failed = results.filter((r) => !r.ok);

            for (const r of results) {
                if (r.ok && r.nodeId) bootCheckedNodes.add(r.nodeId);
            }

            let status;
            let message;
            if (updated.length > 0) {
                status = 'updating';
                const toSha = updated[0].toCommit || updated[0].latestCommit || '';
                message = `Updated & restarting ${updated.length} node${updated.length === 1 ? '' : 's'}${toSha ? ` (${toSha})` : ''} once cleanly.${upToDate.length ? ` ${upToDate.length} already up to date (untouched).` : ''}`;
            } else if (failed.length === online.length) {
                status = 'failed';
                message = 'Could not update nodes — all targeted worker nodes were unreachable or returned an error.';
            } else if (unsupported.length === online.length) {
                status = 'unsupported';
                message = 'Update not available — worker nodes do not have a .git repository configured.';
            } else {
                status = 'up_to_date';
                const cur = upToDate[0]?.currentCommit || '';
                message = `Update not available — all online nodes are already up to date${cur ? ` (${cur})` : ''}. No servers were restarted.`;
            }

            const summary = {
                ok: true,
                anyUpdated: updated.length > 0,
                status,
                updatedCount: updated.length,
                upToDateCount: upToDate.length,
                unsupportedCount: unsupported.length,
                unreachableCount: failed.length,
                checkedAt: Date.now(),
                message,
                results,
            };
            lastAutoUpdateSummary = { ...summary, at: Date.now() };
            return summary;
        } finally {
            fleetUpdateBusy = false;
        }
    }

    // Background Auto-Update watcher:
    // 1. Runs an immediate startup sweep after Hub boot/redeploy (so Render redeploys never wait a full interval).
    // 2. Runs on the first heartbeat of any worker not yet checked since Hub boot (handles Hub wake-ups / late nodes).
    // 3. Polls periodically (default every 60s) and updates & restarts outdated worker nodes ONCE.
    const autoUpdateIntervalMs = Math.max(15000, Number(config.autoUpdateIntervalMs) || 60000);
    const autoUpdateStartupDelayMs = Number.isFinite(Number(config.autoUpdateStartupDelayMs))
        ? Number(config.autoUpdateStartupDelayMs)
        : 8000;
    let destroyed = false;

    async function runAutoUpdateSweep(reason, targetNodeId = '') {
        if (destroyed) return;
        try {
            const st = await db.getSettings();
            if (!st.autoUpdate) return;
            const res = await applyFleetUpdates({ nodeId: targetNodeId, scheduleRestart: true });
            if (res.anyUpdated) {
                log(`[hub-updater] Auto-update (${reason}) applied: ${res.message}`);
            } else if (res.status === 'failed') {
                log(`[hub-updater] Auto-update (${reason}) warning: ${res.message}`);
            }
        } catch (err) {
            log(`[hub-updater] Auto-update (${reason}) error: ${err?.message || err}`);
        }
    }

    let startupAutoUpdateTimer = null;
    if (autoUpdateStartupDelayMs >= 0) {
        startupAutoUpdateTimer = setTimeout(() => {
            runAutoUpdateSweep('startup').catch(() => {});
        }, autoUpdateStartupDelayMs);
        startupAutoUpdateTimer.unref?.();
    }

    const autoUpdateTimer = setInterval(() => {
        runAutoUpdateSweep('periodic').catch(() => {});
    }, autoUpdateIntervalMs);
    autoUpdateTimer.unref?.();

    router.onWorkerHeartbeat = (doc, settings) => {
        if (destroyed || !settings?.autoUpdate || !doc?.nodeId || !doc?.internalUrl) return;
        if (bootCheckedNodes.has(doc.nodeId) || inFlightNodeChecks.has(doc.nodeId)) return;
        inFlightNodeChecks.add(doc.nodeId);
        runAutoUpdateSweep('first-heartbeat', doc.nodeId)
            .catch(() => {})
            .finally(() => { inFlightNodeChecks.delete(doc.nodeId); });
    };

    router.post('/api/admin/login', json, (req, res) => {
        const ip = getClientIp(req);
        const hit = adminLoginLimiter.peek(ip);
        if (!hit.allowed) {
            res.setHeader('Retry-After', String(hit.retryAfterSec));
            return res.status(429).json({ ok: false, error: `Too many failed attempts. Locked, retry in ${hit.retryAfterSec}s.` });
        }
        if (!auth.verifyAdminPassword(req.body?.password)) {
            adminLoginLimiter.record(ip);
            return res.status(401).json({ ok: false, error: 'Wrong admin password.' });
        }
        adminLoginLimiter.reset(ip);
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
            const totals = summarizeBotTotals(nodes);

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
                autoUpdate: Boolean(settings.autoUpdate),
                whatsappChannelUrl: String(settings.whatsappChannelUrl || config.whatsappChannelUrl || '').trim(),
                autoUpdateIntervalSec: Math.round(autoUpdateIntervalMs / 1000),
                lastUpdateCheck: lastAutoUpdateSummary,
                dbMode: db.mode,
                hub: {
                    rssMB: Math.round(mem.rss / 1024 / 1024),
                    uptimeSec: Math.floor(process.uptime()),
                    nodeVersion: process.version,
                    registeredUsers,
                },
                totals: {
                    totalBots: totals.totalBots,
                    totalSessions: totals.totalSessions,
                    activeSessions: totals.activeSessions,
                    connectedSessions: totals.connectedSessions,
                    totalCapacity: totals.totalCapacity,
                    usedSessions: totals.usedSessions,
                    freeSlots: totals.freeSlots,
                    onlineNodes: totals.onlineNodes,
                    totalNodes: totals.totalNodes,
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
            const prev = await db.getSettings();
            const updated = await db.updateSettings({
                maintenance: req.body?.maintenance,
                autoUpdate: req.body?.autoUpdate,
                whatsappChannelUrl: req.body?.whatsappChannelUrl,
            });
            let updateResult = null;
            // When Auto-Update toggle is turned ON (or explicitly requested), run an immediate smart check
            // that updates ONLY if an update actually exists — never restarting up-to-date nodes.
            const turnedOn = !prev.autoUpdate && updated.autoUpdate;
            if (turnedOn || req.body?.runUpdateCheck === true) {
                updateResult = await applyFleetUpdates({
                    scheduleRestart: req.body?.scheduleRestart !== false,
                });
            }
            res.json({ ok: true, ...updated, updateResult });
        } catch (err) {
            res.status(500).json({ ok: false, error: err?.message || 'Update failed' });
        }
    });

    router.get('/api/admin/updates/check', requireAdmin, async (req, res) => {
        try {
            const nodeId = typeof req.query?.nodeId === 'string' ? req.query.nodeId.trim() : '';
            const info = await checkFleetUpdates(nodeId);
            res.json(info);
        } catch (err) {
            res.status(500).json({ ok: false, error: err?.message || 'Update check failed' });
        }
    });

    router.post('/api/admin/updates/apply', requireAdmin, json, async (req, res) => {
        try {
            const nodeId = typeof req.body?.nodeId === 'string' ? req.body.nodeId.trim() : '';
            const scheduleRestart = req.body?.scheduleRestart !== false;
            const summary = await applyFleetUpdates({ nodeId, scheduleRestart });
            res.json(summary);
        } catch (err) {
            res.status(500).json({ ok: false, error: err?.message || 'Fleet update failed' });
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

    // Danger zone: flush hub-side records. Requires an explicit confirm token so it
    // can't be triggered by a stray POST. Node-side bots/sessions are NOT touched —
    // use the session delete (or the node panel) for those.
    router.post('/api/admin/flush', requireAdmin, json, async (req, res) => {
        const scope = String(req.body?.scope || '').trim();
        const confirm = String(req.body?.confirm || '').trim();
        if (confirm !== 'FLUSH') {
            return res.status(400).json({ ok: false, error: 'Type FLUSH to confirm.' });
        }
        if (!['users', 'nodes', 'all'].includes(scope)) {
            return res.status(400).json({ ok: false, error: 'scope must be users, nodes or all.' });
        }
        try {
            let usersDeleted = 0;
            let nodesDeleted = 0;
            if (scope === 'users' || scope === 'all') usersDeleted = await db.clearUsers();
            if (scope === 'nodes' || scope === 'all') nodesDeleted = await db.clearNodes();
            const message = `Flushed ${scope}: ${usersDeleted} user(s), ${nodesDeleted} node(s) removed.`;
            log(`[admin] ${message}`);
            res.json({ ok: true, scope, usersDeleted, nodesDeleted, message });
        } catch (err) {
            res.status(500).json({ ok: false, error: err?.message || 'Flush failed' });
        }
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

    router.destroyLimiters = () => {
        destroyed = true;
        if (startupAutoUpdateTimer) {
            clearTimeout(startupAutoUpdateTimer);
            startupAutoUpdateTimer = null;
        }
        clearInterval(autoUpdateTimer);
        adminLoginLimiter.destroy();
    };
    return router;
}

module.exports = { createAdminRouter };
