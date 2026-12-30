'use strict';

// Accurate bot totals + slot counting across worker nodes.
// - totalBots: unique paired bots (non-pairing sessions) across ALL registered
//   nodes, deduped by phone, so a stale/offline node does not make the total
//   vanish and the same number on two nodes is never double-counted.
// - usedSlots: unique bots occupying a slot on ONLINE nodes = every saved
//   session (connected, connecting, disconnected/reconnecting) + in-flight
//   pairings. A disconnected bot still owns its slot, so free slots are
//   capacity - usedSlots, NOT capacity - connected/active. Counting only
//   connected made the dashboard show free slots that were already taken
//   (and vice versa once those bots reconnected).
// - capacity: ONLINE nodes only, deduped by worker URL so the same physical
//   node registered twice (renamed NODE_ID) never doubles capacity.
// Nodes that report no session list fall back to their reported counts.
const ACTIVE_STATES = new Set(['connected', 'connecting', 'pairing']);
function summarizeBotTotals(nodes = []) {
    const totalPhones = new Set(); const connectedPhones = new Set(); const activePhones = new Set(); const usedPhones = new Set();
    let totalFallback = 0; let connectedFallback = 0; let activeFallback = 0; let usedFallback = 0; let totalCapacity = 0;
    const online = nodes.filter((n) => n && n.alive);
    const capacitySeen = new Set();
    for (const n of nodes) {
        const sessions = Array.isArray(n?.sessions) ? n.sessions : [];
        const seen = new Set();
        for (const s of sessions) {
            const phone = String(s?.phone || '').replace(/\D/g, '');
            if (!phone || seen.has(phone)) continue;
            seen.add(phone);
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
                usedFallback += Math.max(0, Number(n.usedSessions) || 0, Number(n.totalSessions ?? n.totalBots) || 0, Number(n.activeSessions) || 0);
            }
        }
        if (n?.alive) {
            const key = String(n.internalUrl || n.directPublicUrl || n.nodeId || '').trim().toLowerCase().replace(/\/+$/, '');
            if (!key || !capacitySeen.has(key)) {
                if (key) capacitySeen.add(key);
                totalCapacity += Math.max(0, Number(n.maxSessions) || 0);
            }
        }
    }
    const totalBots = totalPhones.size + totalFallback;
    const activeSessions = activePhones.size + activeFallback;
    const usedSessions = usedPhones.size + usedFallback;
    return {
        totalBots, totalSessions: totalBots,
        connectedSessions: connectedPhones.size + connectedFallback,
        activeSessions, usedSessions, totalCapacity,
        freeSlots: Math.max(0, totalCapacity - usedSessions),
        onlineNodes: online.length, totalNodes: nodes.length,
    };
}
module.exports = { summarizeBotTotals };
