'use strict';

// Accurate bot totals across worker nodes.
// - totalBots: unique paired bots (non-pairing sessions) across ALL registered
//   nodes, deduped by phone, so a stale/offline node does not make the total
//   vanish and the same number on two nodes is never double-counted.
// - connected/active/capacity/free: ONLINE nodes only (live capacity).
// Nodes that report no session list fall back to their reported counts.
const ACTIVE_STATES = new Set(['connected', 'connecting', 'pairing']);
function summarizeBotTotals(nodes = []) {
    const totalPhones = new Set(); const connectedPhones = new Set(); const activePhones = new Set();
    let totalFallback = 0; let connectedFallback = 0; let activeFallback = 0; let totalCapacity = 0;
    const online = nodes.filter((n) => n && n.alive);
    for (const n of nodes) {
        const sessions = Array.isArray(n?.sessions) ? n.sessions : [];
        const seen = new Set();
        for (const s of sessions) {
            const phone = String(s?.phone || '').replace(/\D/g, '');
            if (!phone || seen.has(phone)) continue;
            seen.add(phone);
            if (s.state !== 'pairing') totalPhones.add(phone);
            if (n.alive && s.state === 'connected') connectedPhones.add(phone);
            if (n.alive && ACTIVE_STATES.has(s.state)) activePhones.add(phone);
        }
        if (!sessions.length) {
            totalFallback += Math.max(0, Number(n?.totalSessions ?? n?.totalBots ?? n?.activeSessions) || 0);
            if (n?.alive) {
                connectedFallback += Math.max(0, Number(n.connectedSessions) || 0);
                activeFallback += Math.max(0, Number(n.activeSessions) || 0);
            }
        }
        if (n?.alive) totalCapacity += Math.max(0, Number(n.maxSessions) || 0);
    }
    const totalBots = totalPhones.size + totalFallback;
    const activeSessions = activePhones.size + activeFallback;
    return {
        totalBots, totalSessions: totalBots,
        connectedSessions: connectedPhones.size + connectedFallback,
        activeSessions, totalCapacity,
        freeSlots: Math.max(0, totalCapacity - activeSessions),
        onlineNodes: online.length, totalNodes: nodes.length,
    };
}
module.exports = { summarizeBotTotals };
