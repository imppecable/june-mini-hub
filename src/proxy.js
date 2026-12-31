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

    try { req.socket?.setNoDelay?.(true); } catch (_) {}
    try { res.socket?.setNoDelay?.(true); } catch (_) {}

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
                respHeaders['cache-control'] = 'no-cache, no-transform';
                respHeaders['x-accel-buffering'] = 'no';
                try { upstreamRes.socket?.setNoDelay?.(true); } catch (_) {}
                try { res.socket?.setNoDelay?.(true); } catch (_) {}
            }
            res.writeHead(upstreamRes.statusCode || 502, respHeaders);
            if (isSse && typeof res.flushHeaders === 'function') res.flushHeaders();
            if (isSse) {
                // Flush every SSE chunk immediately without stream pipe buffering delay.
                upstreamRes.on('data', (chunk) => {
                    if (res.writableEnded || res.destroyed) return;
                    res.write(chunk);
                    if (typeof res.flush === 'function') res.flush();
                });
                upstreamRes.on('end', () => {
                    if (!res.writableEnded) res.end();
                });
                upstreamRes.on('error', () => {
                    if (!res.writableEnded) res.end();
                });
            } else {
                upstreamRes.pipe(res);
            }
        }
    );
    try { upstreamReq.setNoDelay?.(true); } catch (_) {}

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

// Raw WebSocket upgrade reverse proxy from Render Hub -> Worker Node (used by /ws/call
// for real-time 2-way voice/video calling over Render's native HTTPS wss://).
function proxyWsToWorker(req, clientSocket, head, { targetBaseUrl, tenantPhone, clusterSecret }) {
    const abort = (code, text) => {
        try {
            if (!clientSocket.destroyed) {
                clientSocket.end(`HTTP/1.1 ${code} ${text}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n`);
            }
        } catch (_) {}
    };

    let target;
    try {
        target = new URL(req.url || '/ws/call', targetBaseUrl);
    } catch (_) {
        return abort(502, 'Bad Gateway');
    }

    const isHttps = target.protocol === 'https:';
    const transport = isHttps ? https : http;

    const outHeaders = {
        connection: 'Upgrade',
        upgrade: req.headers.upgrade || 'websocket',
        'x-tenant-phone': String(tenantPhone),
        'x-forwarded-host': req.headers.host || '',
        'x-forwarded-proto': req.headers['x-forwarded-proto'] === 'https' ? 'https' : 'http',
    };
    if (clusterSecret) outHeaders['x-cluster-secret'] = String(clusterSecret);

    for (const key of [
        'sec-websocket-key',
        'sec-websocket-version',
        'sec-websocket-protocol',
        'sec-websocket-extensions',
        'origin',
        'user-agent',
    ]) {
        if (req.headers[key] != null) outHeaders[key] = req.headers[key];
    }

    const upstreamReq = transport.request({
        hostname: target.hostname,
        port: target.port || (isHttps ? 443 : 80),
        path: `${target.pathname}${target.search}`,
        method: 'GET',
        headers: outHeaders,
    });

    upstreamReq.on('upgrade', (upstreamRes, upstreamSocket, upstreamHead) => {
        let statusLine = `HTTP/1.1 ${upstreamRes.statusCode || 101} ${upstreamRes.statusMessage || 'Switching Protocols'}\r\n`;
        for (let i = 0; i < (upstreamRes.rawHeaders || []).length; i += 2) {
            const k = upstreamRes.rawHeaders[i];
            const v = upstreamRes.rawHeaders[i + 1];
            if (k.toLowerCase() === 'set-cookie') continue;
            statusLine += `${k}: ${v}\r\n`;
        }
        statusLine += '\r\n';
        try {
            clientSocket.write(statusLine);
            if (upstreamHead && upstreamHead.length) clientSocket.write(upstreamHead);
            if (head && head.length) upstreamSocket.write(head);
            upstreamSocket.setNoDelay?.(true);
            clientSocket.setNoDelay?.(true);
            upstreamSocket.pipe(clientSocket);
            clientSocket.pipe(upstreamSocket);
        } catch (_) {
            try { upstreamSocket.destroy(); } catch (__) {}
            try { clientSocket.destroy(); } catch (__) {}
            return;
        }
        const closeBoth = () => {
            if (!upstreamSocket.destroyed) upstreamSocket.destroy();
            if (!clientSocket.destroyed) clientSocket.destroy();
        };
        upstreamSocket.on('error', closeBoth);
        upstreamSocket.on('close', closeBoth);
        clientSocket.on('error', closeBoth);
        clientSocket.on('close', closeBoth);
    });

    upstreamReq.on('response', (upstreamRes) => {
        abort(upstreamRes.statusCode || 502, upstreamRes.statusMessage || 'Bad Gateway');
        try { upstreamRes.resume(); } catch (_) {}
    });

    upstreamReq.on('error', () => abort(502, 'Bad Gateway'));
    clientSocket.on('error', () => {
        try { upstreamReq.destroy(); } catch (_) {}
    });

    upstreamReq.end();
}

module.exports = { proxyToWorker, proxyWsToWorker };
