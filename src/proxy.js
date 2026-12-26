'use strict';

const http = require('http');
const https = require('https');

const HOP_BY_HOP = new Set([
    'connection',
    'keep-alive',
    'proxy-authenticate',
    'proxy-authorization',
    'te',
    'trailer',
    'transfer-encoding',
    'upgrade',
    'host',
    'cookie',
]);

// Lightweight streaming reverse proxy from Render Hub -> Worker Node (supports JSON,
// 25MB media uploads, Range byte streaming, and long-lived SSE /api/events streams).
function proxyToWorker(req, res, { targetBaseUrl, tenantPhone, clusterSecret }) {
    let target;
    try {
        target = new URL(req.originalUrl || req.url, targetBaseUrl);
    } catch (_) {
        if (!res.headersSent) res.status(502).json({ ok: false, error: 'Invalid worker target URL' });
        return;
    }

    const isHttps = target.protocol === 'https:';
    const transport = isHttps ? https : http;

    const outHeaders = {};
    for (const [k, v] of Object.entries(req.headers || {})) {
        if (HOP_BY_HOP.has(k.toLowerCase()) || v == null) continue;
        outHeaders[k] = v;
    }
    outHeaders['x-tenant-phone'] = String(tenantPhone);
    if (clusterSecret) outHeaders['x-cluster-secret'] = String(clusterSecret);
    outHeaders['x-forwarded-host'] = req.headers.host || '';
    outHeaders['x-forwarded-proto'] = req.secure || req.headers['x-forwarded-proto'] === 'https' ? 'https' : 'http';

    const upstreamReq = transport.request(
        {
            hostname: target.hostname,
            port: target.port || (isHttps ? 443 : 80),
            path: `${target.pathname}${target.search}`,
            method: req.method,
            headers: outHeaders,
        },
        (upstreamRes) => {
            const respHeaders = {};
            for (const [k, v] of Object.entries(upstreamRes.headers || {})) {
                const low = k.toLowerCase();
                if (HOP_BY_HOP.has(low) || low === 'set-cookie' || v == null) continue;
                respHeaders[k] = v;
            }
            const isSse = String(upstreamRes.headers['content-type'] || '').includes('text/event-stream');
            if (isSse) {
                respHeaders['cache-control'] = 'no-cache';
                respHeaders['x-accel-buffering'] = 'no';
            }
            res.writeHead(upstreamRes.statusCode || 502, respHeaders);
            if (isSse && typeof res.flushHeaders === 'function') res.flushHeaders();
            upstreamRes.pipe(res);
        }
    );

    upstreamReq.on('error', () => {
        if (!res.headersSent) {
            if (req.path.startsWith('/api/')) {
                res.status(502).json({ ok: false, error: 'Assigned worker node is unreachable. Please retry shortly.' });
            } else {
                res.status(502).send('Your assigned WhatsApp worker node is temporarily unreachable. Please refresh in a moment.');
            }
        } else {
            try { res.end(); } catch (_) {}
        }
    });

    // Cleanly tear down upstream SSE / download socket when browser disconnects.
    res.on('close', () => {
        if (!upstreamReq.destroyed) upstreamReq.destroy();
    });

    req.pipe(upstreamReq);
}

module.exports = { proxyToWorker };
