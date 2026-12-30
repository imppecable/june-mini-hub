'use strict';

const crypto = require('crypto');

function boolEnv(name, fallback = false) {
    const raw = process.env[name];
    if (raw == null || raw === '') return fallback;
    return /^(1|true|yes|on)$/i.test(String(raw).trim());
}

function numEnv(name, fallback, min = 0) {
    const n = Number(process.env[name]);
    if (!Number.isFinite(n) || n < min) return fallback;
    return Math.floor(n);
}

function createConfig(overrides = {}) {
    const cookieSecret = overrides.cookieSecret || process.env.COOKIE_SECRET || crypto.randomBytes(32).toString('hex');
    const clusterSecret = String(overrides.clusterSecret ?? (process.env.CLUSTER_SECRET || '')).trim();
    let adminPassword = overrides.adminPassword || process.env.ADMIN_PASSWORD || '';
    let generatedAdminPassword = false;
    if (!adminPassword) {
        adminPassword = crypto.randomBytes(16).toString('hex');
        generatedAdminPassword = true;
    }

    return {
        port: overrides.port ?? numEnv('PORT', 3000, 0),
        host: overrides.host || process.env.HOST || '0.0.0.0',
        brandName: overrides.brandName || process.env.BRAND_NAME || 'June Mini Web',
        whatsappChannelUrl: String(overrides.whatsappChannelUrl ?? (process.env.WHATSAPP_CHANNEL_URL || '')).trim(),
        trustProxy: overrides.trustProxy ?? boolEnv('TRUST_PROXY', true),

        mongoUri: String(overrides.mongoUri ?? (process.env.MONGODB_URI || '')).trim(),
        mongoDbName: String(overrides.mongoDbName || process.env.MONGODB_DB_NAME || 'june_mini_hub').trim(),

        clusterSecret,
        cookieSecret,
        adminPassword,
        generatedAdminPassword,

        pairRateIpMax: overrides.pairRateIpMax ?? numEnv('PAIR_RATE_IP_MAX', 20, 1),
        pairRateIpWindowMs: (overrides.pairRateIpWindowSec ?? numEnv('PAIR_RATE_IP_WINDOW_SEC', 600, 10)) * 1000,
        pairRatePhoneMax: overrides.pairRatePhoneMax ?? numEnv('PAIR_RATE_PHONE_MAX', 10, 1),
        pairRatePhoneWindowMs: (overrides.pairRatePhoneWindowSec ?? numEnv('PAIR_RATE_PHONE_WINDOW_SEC', 600, 10)) * 1000,
        loginRateIpMax: overrides.loginRateIpMax ?? numEnv('LOGIN_RATE_IP_MAX', 10, 1),
        loginRateIpWindowMs: (overrides.loginRateIpWindowSec ?? numEnv('LOGIN_RATE_IP_WINDOW_SEC', 900, 10)) * 1000,

        // Render keep-awake: RENDER_EXTERNAL_URL is injected by Render itself;
        // SELF_PING_URL overrides, SELF_PING_ENABLED=0 disables.
        selfPingUrl: String(overrides.selfPingUrl ?? (process.env.SELF_PING_URL || process.env.RENDER_EXTERNAL_URL || '')).trim(),
        selfPingEnabled: overrides.selfPingEnabled ?? boolEnv('SELF_PING_ENABLED', Boolean(process.env.SELF_PING_URL || process.env.RENDER_EXTERNAL_URL)),
        selfPingIntervalMs: (overrides.selfPingIntervalSec ?? numEnv('SELF_PING_INTERVAL_SEC', 600, 60)) * 1000,

        nodeStaleMs: (overrides.nodeStaleSec ?? numEnv('NODE_STALE_SEC', 95, 10)) * 1000,
        autoUpdateIntervalMs: (overrides.autoUpdateIntervalSec ?? numEnv('AUTO_UPDATE_INTERVAL_SEC', 60, 15)) * 1000,
        autoUpdateStartupDelayMs: overrides.autoUpdateStartupDelayMs ?? ((overrides.autoUpdateStartupDelaySec ?? numEnv('AUTO_UPDATE_STARTUP_DELAY_SEC', 8, 0)) * 1000),
    };
}

module.exports = { createConfig };
