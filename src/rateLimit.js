'use strict';

function createRateLimiter({ max, windowMs, maxKeys = 10000 }) {
    const hits = new Map();

    const sweep = setInterval(() => {
        const cutoff = Date.now() - windowMs;
        for (const [key, list] of hits.entries()) {
            const kept = list.filter((t) => t > cutoff);
            if (kept.length) hits.set(key, kept);
            else hits.delete(key);
        }
    }, Math.min(Math.max(windowMs, 30000), 5 * 60 * 1000));
    sweep.unref?.();

    function check(rawKey) {
        const key = String(rawKey || 'unknown');
        const now = Date.now();
        const cutoff = now - windowMs;
        const active = (hits.get(key) || []).filter((t) => t > cutoff);
        if (active.length >= max) {
            hits.set(key, active);
            const retryAfterSec = Math.max(1, Math.ceil((active[0] + windowMs - now) / 1000));
            return { allowed: false, remaining: 0, retryAfterSec };
        }
        active.push(now);
        if (hits.size >= maxKeys && !hits.has(key)) hits.delete(hits.keys().next().value);
        hits.set(key, active);
        return { allowed: true, remaining: Math.max(0, max - active.length), retryAfterSec: 0 };
    }

    function destroy() {
        try { clearInterval(sweep); } catch (_) {}
        hits.clear();
    }

    return { check, destroy };
}

function getClientIp(req) {
    const xff = req.headers?.['x-forwarded-for'];
    if (typeof xff === 'string' && xff.trim()) return xff.split(',')[0].trim();
    return req.ip || req.socket?.remoteAddress || 'unknown';
}

module.exports = { createRateLimiter, getClientIp };
