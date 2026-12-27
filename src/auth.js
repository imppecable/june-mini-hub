'use strict';

const crypto = require('crypto');

const USER_COOKIE = 'june_hub_session';
const ACCOUNTS_COOKIE = 'june_hub_accounts';
const ADMIN_COOKIE = 'june_hub_admin';
const USER_TTL_MS = 7 * 24 * 60 * 60 * 1000;  // 7 days
const ADMIN_TTL_MS = 12 * 60 * 60 * 1000;     // 12 hours
const MAX_SAVED_ACCOUNTS = 5;

function normalizePhone(input) {
    return String(input || '').replace(/[^0-9]/g, '');
}

function isValidPhone(phone) {
    return /^[1-9][0-9]{6,14}$/.test(phone);
}

function safeEqual(a, b) {
    const ba = Buffer.from(String(a || ''), 'utf8');
    const bb = Buffer.from(String(b || ''), 'utf8');
    return ba.length > 0 && ba.length === bb.length && crypto.timingSafeEqual(ba, bb);
}

function parseCookies(req) {
    const out = {};
    const raw = req?.headers?.cookie;
    if (!raw || typeof raw !== 'string') return out;
    for (const part of raw.split(';')) {
        const idx = part.indexOf('=');
        if (idx <= 0) continue;
        const k = part.slice(0, idx).trim();
        const v = part.slice(idx + 1).trim();
        if (k) out[k] = decodeURIComponent(v);
    }
    return out;
}

function hashPassword(password, saltHex) {
    const salt = saltHex || crypto.randomBytes(16).toString('hex');
    const hash = crypto.scryptSync(String(password), salt, 32).toString('hex');
    return { salt, hash };
}

function verifyPasswordHash(password, salt, expectedHash) {
    if (!password || !salt || !expectedHash) return false;
    try {
        const actual = crypto.scryptSync(String(password), salt, 32).toString('hex');
        return safeEqual(actual, expectedHash);
    } catch (_) {
        return false;
    }
}

function createAuthHelper(config) {
    // Stateless HMAC-signed cookies with server-side revocation set (survives Render sleep/wake cleanly!).
    const revokedTokens = new Set();

    function sign(payload, secret = config.cookieSecret) {
        const sig = crypto.createHmac('sha256', String(secret)).update(payload).digest('base64url');
        return `${payload}.${sig}`;
    }

    function verify(token, secret = config.cookieSecret) {
        if (!token || typeof token !== 'string') return null;
        const dot = token.lastIndexOf('.');
        if (dot <= 0) return null;
        const payload = token.slice(0, dot);
        const sig = token.slice(dot + 1);
        const expected = crypto.createHmac('sha256', String(secret)).update(payload).digest('base64url');
        if (!safeEqual(sig, expected)) return null;
        return payload;
    }

    function cookieFlags(req) {
        const isHttps = req?.secure || req?.headers?.['x-forwarded-proto'] === 'https';
        return `HttpOnly; SameSite=Lax; Path=/${isHttps ? '; Secure' : ''}`;
    }

    function parseUserToken(raw) {
        const payload = verify(raw);
        if (!payload || !payload.startsWith('u:')) return null;
        const [, phone, expStr, jti] = payload.split(':');
        const exp = Number(expStr);
        if (!isValidPhone(phone) || !Number.isFinite(exp) || exp <= Date.now()) return null;
        if (jti && revokedTokens.has(jti)) return null;
        return { phone, exp, jti, token: raw };
    }

    function readUserCookie(req) {
        const raw = parseCookies(req)[USER_COOKIE];
        const parsed = parseUserToken(raw);
        if (!parsed) return null;
        return { phone: parsed.phone, exp: parsed.exp, jti: parsed.jti };
    }

    function readAccountCookies(req) {
        const cookies = parseCookies(req);
        const byPhone = new Map();
        const rawVault = cookies[ACCOUNTS_COOKIE];
        if (rawVault && typeof rawVault === 'string') {
            for (const part of rawVault.split('|')) {
                const parsed = parseUserToken(part.trim());
                if (parsed) byPhone.set(parsed.phone, parsed);
            }
        }
        const activeParsed = parseUserToken(cookies[USER_COOKIE]);
        if (activeParsed && !byPhone.has(activeParsed.phone)) {
            byPhone.set(activeParsed.phone, activeParsed);
        }
        const accounts = Array.from(byPhone.values()).slice(-MAX_SAVED_ACCOUNTS);
        return {
            activePhone: activeParsed?.phone || null,
            accounts,
        };
    }

    function writeAccountsCookie(req, res, entries) {
        const trimmed = entries.slice(-MAX_SAVED_ACCOUNTS);
        if (!trimmed.length) {
            res.append('Set-Cookie', `${ACCOUNTS_COOKIE}=; ${cookieFlags(req)}; Max-Age=0`);
            return;
        }
        const joined = trimmed.map((e) => e.token).join('|');
        res.append('Set-Cookie', `${ACCOUNTS_COOKIE}=${encodeURIComponent(joined)}; ${cookieFlags(req)}; Max-Age=${Math.floor(USER_TTL_MS / 1000)}`);
    }

    function issueUserCookie(req, res, rawPhone) {
        const phone = normalizePhone(rawPhone);
        const exp = Date.now() + USER_TTL_MS;
        const jti = crypto.randomBytes(10).toString('hex');
        const signed = sign(`u:${phone}:${exp}:${jti}`);
        res.append('Set-Cookie', `${USER_COOKIE}=${encodeURIComponent(signed)}; ${cookieFlags(req)}; Max-Age=${Math.floor(USER_TTL_MS / 1000)}`);

        const { accounts } = readAccountCookies(req);
        const next = accounts.filter((a) => a.phone !== phone);
        next.push({ phone, exp, jti, token: signed });
        writeAccountsCookie(req, res, next);
        return signed;
    }

    function switchUserAccount(req, res, rawPhone) {
        const phone = normalizePhone(rawPhone);
        if (!isValidPhone(phone)) return null;
        const { accounts } = readAccountCookies(req);
        const found = accounts.find((a) => a.phone === phone);
        if (!found) return null;
        issueUserCookie(req, res, phone);
        return { phone };
    }

    function removeUserAccount(req, res, rawPhone) {
        const phone = normalizePhone(rawPhone);
        const { activePhone, accounts } = readAccountCookies(req);
        const target = accounts.find((a) => a.phone === phone);
        if (target?.jti) {
            revokedTokens.add(target.jti);
            if (revokedTokens.size > 5000) revokedTokens.delete(revokedTokens.values().next().value);
        }
        const remaining = accounts.filter((a) => a.phone !== phone);
        if (activePhone === phone) {
            res.append('Set-Cookie', `${USER_COOKIE}=; ${cookieFlags(req)}; Max-Age=0`);
        }
        writeAccountsCookie(req, res, remaining);
        return { removed: Boolean(target), activeCleared: activePhone === phone, remainingPhones: remaining.map((a) => a.phone) };
    }

    function revokeUserCookie(req, res) {
        const cur = readUserCookie(req);
        if (cur?.jti) {
            revokedTokens.add(cur.jti);
            if (revokedTokens.size > 5000) revokedTokens.delete(revokedTokens.values().next().value);
        }
        res.append('Set-Cookie', `${USER_COOKIE}=; ${cookieFlags(req)}; Max-Age=0`);
        if (cur?.phone) {
            const { accounts } = readAccountCookies(req);
            const remaining = accounts.filter((a) => a.phone !== cur.phone);
            writeAccountsCookie(req, res, remaining);
        }
    }

    function issueAdminCookie(req, res) {
        const exp = Date.now() + ADMIN_TTL_MS;
        const jti = crypto.randomBytes(10).toString('hex');
        const signed = sign(`a:${exp}:${jti}`);
        res.append('Set-Cookie', `${ADMIN_COOKIE}=${encodeURIComponent(signed)}; ${cookieFlags(req)}; Max-Age=${Math.floor(ADMIN_TTL_MS / 1000)}`);
        return signed;
    }

    function isAdminRequest(req) {
        const hdr = req?.headers?.['x-admin-password'];
        if (hdr && safeEqual(hdr, config.adminPassword)) return true;
        const raw = parseCookies(req)[ADMIN_COOKIE];
        const payload = verify(raw);
        if (!payload || !payload.startsWith('a:')) return false;
        const [, expStr, jti] = payload.split(':');
        const exp = Number(expStr);
        if (!Number.isFinite(exp) || exp <= Date.now()) return false;
        if (jti && revokedTokens.has(jti)) return false;
        return true;
    }

    function revokeAdminCookie(req, res) {
        const raw = parseCookies(req)[ADMIN_COOKIE];
        const payload = verify(raw);
        if (payload && payload.startsWith('a:')) {
            const jti = payload.split(':')[2];
            if (jti) revokedTokens.add(jti);
        }
        res.append('Set-Cookie', `${ADMIN_COOKIE}=; ${cookieFlags(req)}; Max-Age=0`);
    }

    // Mints a short-lived (60s) HMAC-signed SSO handoff token for Direct Mode workers (https://s1.domain/sso?token=...).
    function mintDirectSsoToken(rawPhone, ttlMs = 60 * 1000) {
        const phone = normalizePhone(rawPhone);
        const exp = Date.now() + ttlMs;
        const nonce = crypto.randomBytes(8).toString('hex');
        const secret = config.clusterSecret || config.cookieSecret;
        return sign(`${phone}:${exp}:${nonce}`, secret);
    }

    function verifyAdminPassword(pwd) {
        return safeEqual(pwd, config.adminPassword);
    }

    function verifyClusterHeader(req) {
        if (!config.clusterSecret) return true;
        return safeEqual(req?.headers?.['x-cluster-secret'], config.clusterSecret);
    }

    return {
        normalizePhone,
        isValidPhone,
        safeEqual,
        hashPassword,
        verifyPasswordHash,
        issueUserCookie,
        readUserCookie,
        readAccountCookies,
        switchUserAccount,
        removeUserAccount,
        revokeUserCookie,
        issueAdminCookie,
        isAdminRequest,
        revokeAdminCookie,
        verifyAdminPassword,
        verifyClusterHeader,
        mintDirectSsoToken,
    };
}

module.exports = { createAuthHelper, normalizePhone, isValidPhone, safeEqual, hashPassword, verifyPasswordHash };
