'use strict';

// Accurate bot totals + slot counting across worker nodes.
// - totalBots: unique paired bots across ALL registered nodes, deduped by
//   phone. Archived chat mounts (occupiesSlot=false: disconnected, no
//   socket, no creds) are not bots and never counted.
// - usedSessions: unique slot-occupying bots on ONLINE nodes (connected,
//   connecting, disconnected/reconnecting, pairing) + in-flight QR
//   pairings reported by workers beyond their session list.
// - totalCapacity: sum of maxSessions over ONLINE nodes, deduped by
//   nodeId ONLY. Never dedupe by worker URL: distinct Panel workers
//   commonly share an internal URL (e.g. http://127.0.0.1:3000), and
//   URL-dedupe counted their capacity once while used summed both,
//   pinning freeSlots at 0. A renamed nodeId's old doc goes stale
//   (nodeStaleMs) and drops out of capacity on its own.
// - freeSlots = max(0, totalCapacity - usedSessions).
// Nodes reporting no session list fall back to their reported counts.
const ACTIVE_STATES = new Set(['connected', 'connecting', 'pairing']);
function summarizeBotTotals(nodes = []) {
    const totalPhones = new Set(); const connectedPhones = new Set(); const activePhones = new Set(); const usedPhones = new Set();
    let totalFallback = 0; let connectedFallback = 0; let activeFallback = 0; let usedExtra = 0; let totalCapacity = 0;
    const online = nodes.filter((n) => n && n.alive);
    const capacitySeen = new Set();
    for (const n of nodes) {
        const sessions = Array.isArray(n?.sessions) ? n.sessions : [];
        const seen = new Set(); let nodeUsed = 0;
        for (const s of sessions) {
            if (s?.occupiesSlot === false) continue; // archived phantom mount
            const phone = String(s?.phone || '').replace(/\D/g, '');
            if (!phone || seen.has(phone)) continue;
            seen.add(phone); nodeUsed++;
            if (s.state !== 'pairing') totalPhones.add(phone);
            if (n.alive) usedPhones.add(phone);
            if (n.alive && s.state === 'connected') connectedPhones.add(phone);
            if (n.alive && ACTIVE_STATES.has(s.state)) activePhones.add(phone);
        }
        if (!sessions.length) {
            totalFallback += Math.max(0, Number(n?.totalSessions ?? n?.totalBots ?? n?.activeSessions) || 0);
            if (n?.alive) {
                connectedFallback += Math.max(0, Number(n.connectedSessions) || 0);
                activeFallback += Math.max(0, Number(n.activeSessions) || 0);
                usedExtra += Math.max(0, Number(n.usedSessions) || 0, Number(n.totalSessions ?? n.totalBots) || 0, Number(n.activeSessions) || 0);
            }
        } else if (n?.alive) {
            // Worker-reported used beyond its listed sessions = in-flight
            // QR pairings not yet promoted to a session.
            usedExtra += Math.max(0, (Number(n.usedSessions) || 0) - nodeUsed);
        }
        if (n?.alive) {
            const key = String(n.nodeId || '').trim().toLowerCase();
            if (!key || !capacitySeen.has(key)) {
                if (key) capacitySeen.add(key);
                totalCapacity += Math.min(2000, Math.max(1, Math.floor(Number(n.maxSessions)) || 100));
            }
        }
    }
    const totalBots = totalPhones.size + totalFallback;
    const activeSessions = activePhones.size + activeFallback;
    const usedSessions = usedPhones.size + usedExtra;
    return {
        totalBots, totalSessions: totalBots,
        connectedSessions: connectedPhones.size + connectedFallback,
        activeSessions, usedSessions, totalCapacity,
        freeSlots: Math.max(0, totalCapacity - usedSessions),
        onlineNodes: online.length, totalNodes: nodes.length,
    };
}
module.exports = { summarizeBotTotals };
