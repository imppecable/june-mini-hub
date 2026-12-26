'use strict';

const express = require('express');

function createInternalRouter({ auth, db }) {
    const router = express.Router();
    const json = express.json({ limit: '512kb' });

    function requireClusterSecret(req, res, next) {
        if (auth.verifyClusterHeader(req)) return next();
        return res.status(403).json({ ok: false, error: 'forbidden' });
    }

    router.post('/internal/heartbeat', requireClusterSecret, json, async (req, res) => {
        try {
            const doc = await db.recordHeartbeat(req.body || {});
            res.json({ ok: true, nodeId: doc.nodeId, recordedAt: doc.lastHeartbeatAt });
        } catch (err) {
            res.status(400).json({ ok: false, error: err?.message || 'Invalid heartbeat payload' });
        }
    });

    return router;
}

module.exports = { createInternalRouter };
