'use strict';

const express = require('express');

function createInternalRouter({ config, auth, db, onHeartbeat }) {
    const router = express.Router();
    const json = express.json({ limit: '512kb' });
    const autoUpdateIntervalSec = Math.max(15, Math.round((Number(config?.autoUpdateIntervalMs) || 60000) / 1000));

    function requireClusterSecret(req, res, next) {
        if (auth.verifyClusterHeader(req)) return next();
        return res.status(403).json({ ok: false, error: 'forbidden' });
    }

    router.post('/internal/heartbeat', requireClusterSecret, json, async (req, res) => {
        try {
            const doc = await db.recordHeartbeat(req.body || {});
            const settings = await db.getSettings();
            if (typeof onHeartbeat === 'function') {
                Promise.resolve(onHeartbeat(doc, settings)).catch(() => {});
            }
            res.json({
                ok: true,
                nodeId: doc.nodeId,
                recordedAt: doc.lastHeartbeatAt,
                autoUpdate: Boolean(settings.autoUpdate),
                autoUpdateIntervalSec,
            });
        } catch (err) {
            res.status(400).json({ ok: false, error: err?.message || 'Invalid heartbeat payload' });
        }
    });

    return router;
}

module.exports = { createInternalRouter };
