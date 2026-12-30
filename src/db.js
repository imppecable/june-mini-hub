'use strict';

const crypto = require('crypto');
const { MongoClient } = require('mongodb');
const { normalizePhone, isValidPhone, hashPassword, verifyPasswordHash, validatePasswordStrength, needsPasswordRehash, verifyDummyPassword } = require('./auth');

// Persistent MongoDB Atlas store for users, worker nodes & hub settings.
// Falls back cleanly to an identical in-memory store when MONGODB_URI is empty (for local dev & tests).
async function createHubDb(config, { log = console.log } = {}) {
    let client = null;
    let mongoDb = null;
    let mode = 'memory';

    // In-memory maps (used only when MONGODB_URI is not set)
    const memUsers = new Map();
    const memNodes = new Map();
    const memSettings = { _id: 'global', maintenance: false, autoUpdate: false, whatsappChannelUrl: '' };

    if (config.mongoUri) {
        client = new MongoClient(config.mongoUri, {
            maxPoolSize: 10,
            serverSelectionTimeoutMS: 10000,
        });
        await client.connect();
        mongoDb = client.db(config.mongoDbName);
        await mongoDb.collection('users').createIndex({ phone: 1 }, { unique: true });
        await mongoDb.collection('nodes').createIndex({ nodeId: 1 }, { unique: true });
        mode = 'mongodb';
        log(`[hub-db] Connected to MongoDB Atlas (${config.mongoDbName})`);
    } else {
        log('[hub-db] MONGODB_URI not set — running with in-memory store (set MONGODB_URI on Render for persistence)');
    }

    // ─── Settings ─────────────────────────────────────────────────────────────
    async function getSettings() {
        if (mongoDb) {
            const doc = await mongoDb.collection('settings').findOne({ _id: 'global' });
            return {
                maintenance: Boolean(doc?.maintenance),
                autoUpdate: Boolean(doc?.autoUpdate),
                whatsappChannelUrl: String(doc?.whatsappChannelUrl || '').trim(),
            };
        }
        return {
            maintenance: Boolean(memSettings.maintenance),
            autoUpdate: Boolean(memSettings.autoUpdate),
            whatsappChannelUrl: String(memSettings.whatsappChannelUrl || '').trim(),
        };
    }

    async function updateSettings(patch) {
        const next = {};
        if (typeof patch?.maintenance === 'boolean') next.maintenance = patch.maintenance;
        if (typeof patch?.autoUpdate === 'boolean') next.autoUpdate = patch.autoUpdate;
        if (typeof patch?.whatsappChannelUrl === 'string') next.whatsappChannelUrl = patch.whatsappChannelUrl.trim();
        if (mongoDb) {
            await mongoDb.collection('settings').updateOne(
                { _id: 'global' },
                { $set: { ...next, updatedAt: Date.now() } },
                { upsert: true }
            );
            return getSettings();
        }
        Object.assign(memSettings, next);
        return getSettings();
    }

    // ─── Users ────────────────────────────────────────────────────────────────
    async function getUser(rawPhone) {
        const phone = normalizePhone(rawPhone);
        if (!isValidPhone(phone)) return null;
        if (mongoDb) return mongoDb.collection('users').findOne({ phone });
        return memUsers.get(phone) || null;
    }

    async function upsertUser({ phone: rawPhone, password, nodeId }) {
        const phone = normalizePhone(rawPhone);
        if (!isValidPhone(phone)) throw new Error('Invalid phone number');
        const existing = await getUser(phone);
        const now = Date.now();

        let passwordHash = existing?.passwordHash || '';
        let passwordSalt = existing?.passwordSalt || '';
        let generatedPassword = null;

        if (password && !validatePasswordStrength(String(password).trim(), phone)) {
            const h = hashPassword(String(password).trim());
            passwordHash = h.hash;
            passwordSalt = h.salt;
        } else if (!passwordHash) {
            generatedPassword = crypto.randomBytes(9).toString('base64url');
            const h = hashPassword(generatedPassword);
            passwordHash = h.hash;
            passwordSalt = h.salt;
        }

        const doc = {
            phone,
            passwordHash,
            passwordSalt,
            nodeId: nodeId || existing?.nodeId || '',
            createdAt: existing?.createdAt || now,
            updatedAt: now,
            lastLoginAt: existing?.lastLoginAt || now,
        };

        if (mongoDb) {
            await mongoDb.collection('users').updateOne(
                { phone },
                { $set: doc },
                { upsert: true }
            );
        } else {
            memUsers.set(phone, doc);
        }
        return { user: doc, generatedPassword };
    }

    async function verifyUserLogin(rawPhone, password) {
        const user = await getUser(rawPhone);
        if (!user) { verifyDummyPassword(password); return null; }
        if (!verifyPasswordHash(password, user.passwordSalt, user.passwordHash)) return null;
        if (needsPasswordRehash(user.passwordHash)) {
            const h = hashPassword(String(password));
            user.passwordHash = h.hash; user.passwordSalt = h.salt;
            if (mongoDb) await mongoDb.collection('users').updateOne({ phone: user.phone }, { $set: { passwordHash: h.hash, passwordSalt: h.salt } });
        }
        const now = Date.now();
        if (mongoDb) {
            await mongoDb.collection('users').updateOne({ phone: user.phone }, { $set: { lastLoginAt: now } });
        } else {
            user.lastLoginAt = now;
        }
        return user;
    }

    async function assignUserNode(rawPhone, nodeId) {
        const phone = normalizePhone(rawPhone);
        if (!isValidPhone(phone) || !nodeId) return;
        const now = Date.now();
        if (mongoDb) {
            await mongoDb.collection('users').updateOne(
                { phone },
                { $set: { nodeId, updatedAt: now } }
            );
        } else {
            const u = memUsers.get(phone);
            if (u) { u.nodeId = nodeId; u.updatedAt = now; }
        }
    }

    async function deleteUser(rawPhone) {
        const phone = normalizePhone(rawPhone);
        if (!phone) return false;
        if (mongoDb) {
            const r = await mongoDb.collection('users').deleteOne({ phone });
            return r.deletedCount > 0;
        }
        return memUsers.delete(phone);
    }

    async function countUsers() {
        if (mongoDb) return mongoDb.collection('users').countDocuments();
        return memUsers.size;
    }

    /** Danger zone: wipe every registered hub account. Node-side bots are untouched. */
    async function clearUsers() {
        if (mongoDb) {
            const r = await mongoDb.collection('users').deleteMany({});
            return Number(r.deletedCount) || 0;
        }
        const n = memUsers.size;
        memUsers.clear();
        return n;
    }

    /** Danger zone: drop node records. Workers re-register on their next heartbeat. */
    async function clearNodes() {
        if (mongoDb) {
            const r = await mongoDb.collection('nodes').deleteMany({});
            return Number(r.deletedCount) || 0;
        }
        const n = memNodes.size;
        memNodes.clear();
        return n;
    }

    // ─── Worker Nodes ─────────────────────────────────────────────────────────
    async function recordHeartbeat(payload) {
        const nodeId = String(payload?.nodeId || '').trim();
        if (!nodeId) throw new Error('nodeId is required');
        const now = Date.now();
        const maxSessions = Math.min(2000, Math.max(1, Math.floor(Number(payload.maxSessions)) || 100));
        const activeSessions = Math.max(0, Number(payload.activeSessions) || 0);
        const connectedSessions = Math.max(0, Number(payload.connectedSessions) || 0);
        const sessionList = Array.isArray(payload.sessions) ? payload.sessions.slice(0, 500) : [];
        const derivedTotal = new Set(sessionList.filter((s) => s && s.state !== 'pairing' && s.occupiesSlot !== false).map((s) => normalizePhone(s.phone)).filter(isValidPhone)).size;
        const totalSessions = sessionList.length ? derivedTotal : Math.max(activeSessions, Number(payload.totalSessions ?? payload.totalBots) || 0);
        const doc = {
            nodeId,
            internalUrl: String(payload.internalUrl || '').trim().replace(/\/+$/, ''),
            directPublicUrl: String(payload.directPublicUrl || '').trim().replace(/\/+$/, ''),
            maxSessions,
            activeSessions,
            connectedSessions,
            totalSessions,
            usedSessions: Math.max(0, Number(payload.usedSessions) || 0),
            reportedFreeSlots: Math.max(0, Number(payload.freeSlots) || 0),
            maintenance: Boolean(payload.maintenance),
            gitCommit: String(payload.gitCommit || '').trim().slice(0, 40),
            gitBranch: String(payload.gitBranch || '').trim().slice(0, 60),
            appVersion: String(payload.appVersion || '').trim().slice(0, 32),
            memMB: Math.max(0, Number(payload.memMB) || 0),
            heapUsedMB: Math.max(0, Number(payload.heapUsedMB) || 0),
            uptimeSec: Math.max(0, Number(payload.uptimeSec) || 0),
            phones: Array.isArray(payload.phones) ? payload.phones.map(normalizePhone).filter(isValidPhone) : [],
            sessions: sessionList,
            lastHeartbeatAt: now,
        };

        if (mongoDb) {
            await mongoDb.collection('nodes').updateOne({ nodeId }, { $set: doc }, { upsert: true });
        } else {
            memNodes.set(nodeId, doc);
        }

        // Reconcile node ownership for any phones already registered in users collection.
        for (const p of doc.phones) {
            await assignUserNode(p, nodeId);
        }
        return doc;
    }

    function enrichNode(doc) {
        if (!doc) return null;
        const alive = Date.now() - Number(doc.lastHeartbeatAt || 0) <= config.nodeStaleMs;
        // Used slots = every saved bot on the node (incl. disconnected) +
        // in-flight pairings, derived from the heartbeat session list so it
        // matches the dashboard total. Fall back to reported counts.
        const sessPhones = new Set((Array.isArray(doc.sessions) ? doc.sessions : []).filter((s) => s?.occupiesSlot !== false).map((s) => normalizePhone(s?.phone)).filter(isValidPhone));
        const usedSessions = Math.max(sessPhones.size, Number(doc.usedSessions) || 0, sessPhones.size ? 0 : Math.max(Number(doc.totalSessions) || 0, Number(doc.activeSessions) || 0));
        const freeSlots = Math.max(0, Math.min(2000, Math.max(1, Math.floor(Number(doc.maxSessions)) || 100)) - usedSessions);
        return {
            ...doc,
            alive,
            usedSessions,
            freeSlots,
            workerUrl: doc.internalUrl || doc.directPublicUrl || '',
            routingMode: doc.directPublicUrl ? 'direct' : 'proxy',
        };
    }

    async function getNode(nodeId) {
        if (!nodeId) return null;
        const doc = mongoDb
            ? await mongoDb.collection('nodes').findOne({ nodeId: String(nodeId) })
            : memNodes.get(String(nodeId));
        return enrichNode(doc);
    }

    async function listNodes() {
        const docs = mongoDb
            ? await mongoDb.collection('nodes').find({}).sort({ nodeId: 1 }).toArray()
            : Array.from(memNodes.values()).sort((a, b) => a.nodeId.localeCompare(b.nodeId));
        return docs.map(enrichNode);
    }

    async function deleteNode(nodeId) {
        if (!nodeId) return false;
        if (mongoDb) {
            const r = await mongoDb.collection('nodes').deleteOne({ nodeId: String(nodeId) });
            return r.deletedCount > 0;
        }
        return memNodes.delete(String(nodeId));
    }

    async function findNodeForPhone(rawPhone) {
        const phone = normalizePhone(rawPhone);
        if (!isValidPhone(phone)) return null;
        // A node actually holding this bot wins over a stale user->node
        // assignment (renamed/redeployed nodes left users pointing at a
        // full or dead node, blocking pairing another number).
        const nodes = await listNodes();
        const containing = nodes
            .filter((n) => (Array.isArray(n.phones) && n.phones.includes(phone))
                || (Array.isArray(n.sessions) && n.sessions.some((x) => normalizePhone(x?.phone) === phone)))
            .sort((a, b) => (Number(b.alive) - Number(a.alive)) || (Number(b.lastHeartbeatAt || 0) - Number(a.lastHeartbeatAt || 0)));
        if (containing[0]) return containing[0];
        const user = await getUser(phone);
        if (user?.nodeId) {
            const byUser = await getNode(user.nodeId);
            if (byUser) return byUser;
        }
        return null;
    }

    // Pairing candidates: alive, not maintenance, deduped by worker URL
    // (duplicate registrations of one worker must not be tried/counted
    // twice), most free slots first. includeFull also returns full-looking
    // nodes as a last resort: heartbeat slot counts can be stale, and the
    // worker itself is the source of truth on capacity.
    async function listPairingNodes({ includeFull = false } = {}) {
        const nodes = await listNodes();
        const seen = new Set();
        return nodes
            .filter((n) => n.alive && !n.maintenance && n.workerUrl && (includeFull || n.freeSlots > 0))
            .sort((a, b) => (b.freeSlots - a.freeSlots) || (Number(b.lastHeartbeatAt || 0) - Number(a.lastHeartbeatAt || 0)))
            .filter((n) => {
                // Dedupe by nodeId ONLY: distinct workers commonly share an
                // internal URL (http://127.0.0.1:3000) — URL dedupe hid
                // every other node, so another number could not pair when
                // the first node was full.
                const key = String(n.nodeId || n.workerUrl);
                if (seen.has(key)) return false;
                seen.add(key);
                return true;
            });
    }

    async function pickBestNode() {
        const eligible = await listPairingNodes();
        return eligible[0] || null;
    }

    async function close() {
        if (client) {
            try { await client.close(); } catch (_) {}
            client = null;
            mongoDb = null;
        }
    }

    return {
        mode,
        getSettings,
        updateSettings,
        getUser,
        upsertUser,
        verifyUserLogin,
        assignUserNode,
        deleteUser,
        countUsers,
        clearUsers,
        clearNodes,
        recordHeartbeat,
        getNode,
        listNodes,
        deleteNode,
        findNodeForPhone,
        listPairingNodes,
        pickBestNode,
        close,
    };
}

module.exports = { createHubDb };
