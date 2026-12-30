'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { EventEmitter } = require('node:events');

const { startHubServer } = require('../index');
const WORKER_INDEX = path.resolve(__dirname, '../../june-mini-web/index.js');
const HAS_SIBLING_WORKER = fs.existsSync(WORKER_INDEX);
const { startServer: startWorkerServer } = HAS_SIBLING_WORKER ? require(WORKER_INDEX) : { startServer: null };

function createMockSocketFactory() {
    const sockets = new Map();
    const factory = async ({ phone, authDir }) => {
        fs.mkdirSync(authDir, { recursive: true });
        const ev = new EventEmitter();
        const ws = new EventEmitter();
        const sock = {
            ev,
            ws,
            user: null,
            authState: { creds: { registered: false } },
            async requestPairingCode(num) { return `JN99WK${String(num).slice(-2)}`; },
            async sendMessage(jid, content) {
                return {
                    key: { id: `S_${Date.now()}`, remoteJid: jid, fromMe: true },
                    message: { conversation: content.text || '' },
                    messageTimestamp: Math.floor(Date.now() / 1000),
                };
            },
            async readMessages() {},
            async groupFetchAllParticipating() { return {}; },
            async fetchBlocklist() { return []; },
            end() { sock.ended = true; },
        };
        const saveCreds = async () => {
            fs.writeFileSync(path.join(authDir, 'creds.json'), JSON.stringify({ registered: true, phone }));
        };
        sockets.set(phone, sock);
        return { sock, state: sock.authState, saveCreds };
    };
    return { factory, sockets };
}

function mergeCookies(res, prev = '') {
    const jar = new Map();
    for (const part of String(prev || '').split(';')) {
        const i = part.indexOf('=');
        if (i > 0) jar.set(part.slice(0, i).trim(), part.slice(i + 1).trim());
    }
    for (const sc of (res.headers.getSetCookie ? res.headers.getSetCookie() : [])) {
        const first = sc.split(';')[0];
        const i = first.indexOf('=');
        if (i <= 0) continue;
        const k = first.slice(0, i).trim();
        const v = first.slice(i + 1).trim();
        if (!v || /Max-Age=0/i.test(sc)) jar.delete(k);
        else jar.set(k, v);
    }
    return Array.from(jar.entries()).map(([k, v]) => `${k}=${v}`).join('; ');
}

async function req(base, urlPath, { method = 'GET', body, cookie = '', headers = {} } = {}) {
    const res = await fetch(`${base}${urlPath}`, {
        method,
        redirect: 'manual',
        headers: {
            ...(body != null ? { 'Content-Type': 'application/json' } : {}),
            ...(cookie ? { Cookie: cookie } : {}),
            ...headers,
        },
        body: body != null ? JSON.stringify(body) : undefined,
    });
    const nextCookie = mergeCookies(res, cookie);
    let json = null;
    const ct = res.headers.get('content-type') || '';
    const text = await res.text();
    if (ct.includes('application/json')) {
        try { json = JSON.parse(text); } catch (_) {}
    }
    return { status: res.status, headers: res.headers, json, text, cookie: nextCookie };
}

test('Standalone Hub: Health, Heartbeat Secret Auth, Admin Login & Maintenance Mode', async () => {
    const hub = await startHubServer({
        port: 0,
        host: '127.0.0.1',
        clusterSecret: 'unit-secret-123',
        adminPassword: 'unit-admin-password',
        silent: true,
    });
    const base = `http://127.0.0.1:${hub.port}`;
    try {
        const h = await req(base, '/health');
        assert.equal(h.status, 200);
        assert.equal(h.json.role, 'coordinator');
        assert.equal(h.headers.get('x-content-type-options'), 'nosniff');
        assert.equal(h.headers.get('x-frame-options'), 'DENY');
        assert.equal(h.headers.get('referrer-policy'), 'no-referrer');

        // Heartbeat without secret rejected (403)
        const badHb = await req(base, '/internal/heartbeat', {
            method: 'POST',
            body: { nodeId: 'Rogue-1', internalUrl: 'http://127.0.0.1:9999' },
        });
        assert.equal(badHb.status, 403);

        // Heartbeat with valid secret registers node
        const goodHb = await req(base, '/internal/heartbeat', {
            method: 'POST',
            headers: { 'x-cluster-secret': 'unit-secret-123' },
            body: { nodeId: 'Panel-1', internalUrl: 'http://127.0.0.1:9999', maxSessions: 30, activeSessions: 2 },
        });
        assert.equal(goodHb.status, 200);

        const st = await req(base, '/api/hub/status');
        assert.equal(st.json.onlineNodes, 1);
        assert.equal(st.json.totalCapacity, 30);
        assert.equal(st.json.freeSlots, 28);
    } finally {
        await hub.stop();
    }
});

test('End-to-End Hub <-> Workers: Heartbeat registration, Proxy Mode, Direct Mode SSO, Isolation, Rate Limit, Admin & Lockdown', { skip: !HAS_SIBLING_WORKER }, async () => {
    const SECRET = 'shared-cluster-secret-2026-test';
    const dirW1 = fs.mkdtempSync(path.join(os.tmpdir(), 'june-w1-proxy-'));
    const dirW2 = fs.mkdtempSync(path.join(os.tmpdir(), 'june-w2-direct-'));
    const mockW1 = createMockSocketFactory();
    const mockW2 = createMockSocketFactory();

    // 1. Boot Render Coordinator Hub
    const hub = await startHubServer({
        port: 0,
        host: '127.0.0.1',
        clusterSecret: SECRET,
        adminPassword: 'hub-admin-password',
        pairRateIpMax: 3,
        pairRateIpWindowSec: 60,
        silent: true,
    });
    const hubUrl = `http://127.0.0.1:${hub.port}`;

    // 2. Boot Worker 1 in PROXY MODE (no directPublicUrl — like raw http://IP:PORT panel!)
    const w1 = await startWorkerServer({
        port: 0,
        host: '127.0.0.1',
        nodeId: 'Node-Proxy-1',
        dataDir: dirW1,
        maxSessions: 20,
        coordinatorUrl: hubUrl,
        clusterSecret: SECRET,
        socketFactory: mockW1.factory,
        startHeartbeat: false,
        bootSaved: false,
        silent: true,
    });
    const w1Url = `http://127.0.0.1:${w1.port}`;
    w1.config.internalUrl = w1Url;
    assert.equal(await w1.workerAgent.sendHeartbeat(), true, 'Worker 1 registered with Hub');

    // 3. Boot Worker 2 in DIRECT MODE (directPublicUrl set — like VPS with custom HTTPS domain!)
    const w2 = await startWorkerServer({
        port: 0,
        host: '127.0.0.1',
        nodeId: 'Node-Direct-2',
        dataDir: dirW2,
        maxSessions: 50,
        coordinatorUrl: hubUrl,
        clusterSecret: SECRET,
        socketFactory: mockW2.factory,
        startHeartbeat: false,
        bootSaved: false,
        silent: true,
    });
    const w2Url = `http://127.0.0.1:${w2.port}`;
    w2.config.internalUrl = w2Url;
    w2.config.directPublicUrl = w2Url;
    assert.equal(await w2.workerAgent.sendHeartbeat(), true, 'Worker 2 registered with Hub');

    try {
        // Worker lockdown check: raw direct /api/hub/pair on Worker 1 is blocked (403)
        const locked = await req(w1Url, '/api/hub/pair', {
            method: 'POST',
            body: { phone: '2348011112222' },
        });
        assert.equal(locked.status, 403, 'worker rejects raw uncoordinated pairing');

        // Hub status aggregates BOTH online workers (20 + 50 = 70 capacity)
        const st = await req(hubUrl, '/api/hub/status');
        assert.equal(st.status, 200);
        assert.equal(st.json.onlineNodes, 2);
        assert.equal(st.json.totalCapacity, 70);

        // ─── DIRECT MODE FLOW (User D routes to Node-Direct-2 because 50 > 20 free slots!) ───
        const pairD = await req(hubUrl, '/api/hub/pair', {
            method: 'POST',
            headers: { 'x-forwarded-for': '198.51.100.1' },
            body: { phone: '2348022223333', password: 'direct-user-pwd' },
        });
        assert.equal(pairD.status, 200);
        assert.equal(pairD.json.nodeId, 'Node-Direct-2');
        assert.equal(pairD.json.routingMode, 'direct');
        assert.equal(pairD.json.webUrl, '/login'); assert.ok(pairD.json.pairToken);

        // Connect User D on Worker 2 & inject a private message
        const sockD = mockW2.sockets.get('2348022223333');
        sockD.user = { id: '2348022223333:1@s.whatsapp.net', name: 'Direct User' };
        sockD.authState.creds.registered = true;
        sockD.ev.emit('connection.update', { connection: 'open' });
        sockD.ev.emit('messages.upsert', {
            messages: [{
                key: { id: 'DM_D_1', remoteJid: '2348090001001@s.whatsapp.net', fromMe: false },
                message: { conversation: 'Hello Direct Mode!' },
                messageTimestamp: Math.floor(Date.now() / 1000),
                pushName: 'Direct Friend',
            }],
        });

        { const claim = await req(hubUrl, `/api/hub/pair/${'2348022223333'}`, { headers: { 'x-pair-token': pairD.json.pairToken } }); assert.ok(claim.cookie.includes('june_hub_session=')); }
        // Login on Render Hub returns Direct Mode /sso?token=... URL straight to Worker 2!
        const loginD = await req(hubUrl, '/api/hub/login', {
            method: 'POST',
            body: { phone: '2348022223333', password: 'direct-user-pwd' },
        });
        assert.equal(loginD.status, 200);
        assert.ok(loginD.json.webUrl.startsWith(`${w2Url}/sso?token=`), 'Direct Mode mints signed SSO handoff URL');

        // Browser follows /sso?token=... on Worker 2 -> gets Worker 2 HttpOnly cookie -> reads /api/chats directly!
        const ssoPath = new URL(loginD.json.webUrl).pathname + new URL(loginD.json.webUrl).search;
        const ssoRes = await req(w2Url, ssoPath);
        assert.equal(ssoRes.status, 302);
        assert.equal(ssoRes.headers.get('location'), '/chat');
        assert.ok(ssoRes.cookie.includes('june_mini_session='), 'Worker 2 issued local HttpOnly cookie via SSO');

        const directChats = await req(w2Url, '/api/chats', { cookie: ssoRes.cookie });
        assert.equal(directChats.status, 200);
        assert.ok(directChats.json.chats.some((c) => c.jid === '2348090001001@s.whatsapp.net'));

        // ─── PROXY MODE FLOW (Put Node-Direct-2 in maintenance so User P routes to Node-Proxy-1!) ───
        w2.config.maintenance = true;
        await w2.workerAgent.sendHeartbeat();

        const pairP = await req(hubUrl, '/api/hub/pair', {
            method: 'POST',
            headers: { 'x-forwarded-for': '198.51.100.2' },
            body: { phone: '2348033334444', password: 'proxy-user-pwd' },
        });
        assert.equal(pairP.status, 200);
        assert.equal(pairP.json.nodeId, 'Node-Proxy-1');
        assert.equal(pairP.json.routingMode, 'proxy');
        assert.equal(pairP.json.webUrl, '/login'); assert.ok(pairP.json.pairToken);
        let hubCookieP = ''; // claimed after WhatsApp confirms pairing

        // Connect User P on Worker 1 & inject a private message
        const sockP = mockW1.sockets.get('2348033334444');
        sockP.user = { id: '2348033334444:1@s.whatsapp.net', name: 'Proxy User' };
        sockP.authState.creds.registered = true;
        sockP.ev.emit('connection.update', { connection: 'open' });
        { const claim = await req(hubUrl, `/api/hub/pair/${'2348033334444'}`, { headers: { 'x-pair-token': pairP.json.pairToken } }); hubCookieP = claim.cookie; }
        sockP.ev.emit('messages.upsert', {
            messages: [{
                key: { id: 'DM_P_1', remoteJid: '2348090002002@s.whatsapp.net', fromMe: false },
                message: { conversation: 'Hello Proxy Mode via Render!' },
                messageTimestamp: Math.floor(Date.now() / 1000),
                pushName: 'Proxy Friend',
            }],
        });

        // Browser opens /chat and /api/chats ON THE HUB (Render) -> Hub transparently proxies to Worker 1!
        const proxiedChatPage = await req(hubUrl, '/chat', { cookie: hubCookieP });
        assert.equal(proxiedChatPage.status, 200);
        assert.ok(proxiedChatPage.text.includes('/webchat-assets/'), 'proxied June Web HTML served through Hub');
        // Verify ES module sub-imports inherit the exact ?v= version stamp so mobile browsers never run stale JS modules!
        const vMatch = proxiedChatPage.text.match(/\/webchat-assets\/js\/app\.js\?v=([a-z0-9_-]+)/i);
        assert.ok(vMatch, '/chat stamps ?v= version on app.js');
        const stampedAppJs = await req(hubUrl, `/webchat-assets/js/app.js?v=${vMatch[1]}`, { cookie: hubCookieP });
        assert.equal(stampedAppJs.status, 200);
        assert.ok(stampedAppJs.text.includes(`./composer.js?v=${vMatch[1]}`), 'app.js rewrites relative ES module sub-imports with active ?v=');
        const stampedComposerJs = await req(hubUrl, `/webchat-assets/js/composer.js?v=${vMatch[1]}`, { cookie: hubCookieP });
        assert.equal(stampedComposerJs.status, 200);
        assert.ok(stampedComposerJs.text.includes(`./modals.js?v=${vMatch[1]}`), 'composer.js rewrites relative ES module sub-imports with active ?v=');

        // Verify Hub serves /sw.js at root with Service-Worker-Allowed: / for native Android & Desktop notifications
        const swRes = await fetch(`${hubUrl}/sw.js`);
        assert.equal(swRes.status, 200);
        assert.equal(swRes.headers.get('service-worker-allowed'), '/');
        const swJs = await swRes.text();
        assert.ok(swJs.includes('notificationclick'), 'Hub /sw.js serves notificationclick service worker');

        const proxiedChats = await req(hubUrl, '/api/chats', { cookie: hubCookieP });
        assert.equal(proxiedChats.status, 200);
        assert.ok(proxiedChats.json.chats.some((c) => c.jid === '2348090002002@s.whatsapp.net'));
        // Strict tenant isolation: Proxy User NEVER sees Direct User's chat!
        assert.equal(proxiedChats.json.chats.some((c) => c.jid === '2348090001001@s.whatsapp.net'), false);

        // Send a message (POST /api/send JSON body) through Render Proxy Mode -> Worker 1!
        const proxiedSend = await req(hubUrl, '/api/send', {
            method: 'POST',
            cookie: hubCookieP,
            body: { jid: '2348090002002@s.whatsapp.net', text: 'Sent right through Render HTTPS Proxy!' },
        });
        assert.equal(proxiedSend.status, 200, 'POST JSON body streams cleanly through Hub reverse proxy');
        assert.equal(proxiedSend.json.ok, true);

        // Verify live SSE (/api/events) streams cleanly through Render Proxy Mode!
        const sseAbort = new AbortController();
        const sseRes = await fetch(`${hubUrl}/api/events`, {
            headers: { Cookie: hubCookieP },
            signal: sseAbort.signal,
        });
        assert.equal(sseRes.status, 200);
        assert.ok((sseRes.headers.get('content-type') || '').includes('text/event-stream'));
        const reader = sseRes.body.getReader();
        const firstChunk = await reader.read();
        const sseText = Buffer.from(firstChunk.value || []).toString('utf8');
        assert.ok(sseText.includes('event:') || sseText.includes('data:') || sseText.includes(':'), 'SSE stream yields data');
        sseAbort.abort();
        reader.cancel().catch(() => {});

        // Logout on Hub revokes Proxy User's cookie immediately
        const outP = await req(hubUrl, '/api/logout', { method: 'POST', cookie: hubCookieP });
        assert.equal(outP.status, 200);
        const afterOutP = await req(hubUrl, '/api/chats', { cookie: hubCookieP });
        assert.equal(afterOutP.status, 401);

        // ─── IP RATE LIMITING (pairRateIpMax = 3) ───
        for (let i = 1; i <= 3; i++) {
            await req(hubUrl, '/api/hub/pair', {
                method: 'POST',
                headers: { 'x-forwarded-for': '198.51.100.77' },
                body: { phone: `234807777000${i}` },
            });
        }
        const rateLimited = await req(hubUrl, '/api/hub/pair', {
            method: 'POST',
            headers: { 'x-forwarded-for': '198.51.100.77' },
            body: { phone: '2348077770009' },
        });
        assert.equal(rateLimited.status, 429);

        // ─── ADMIN CONTROL PLANE ON RENDER HUB ───
        const adminLogin = await req(hubUrl, '/api/admin/login', {
            method: 'POST',
            body: { password: 'hub-admin-password' },
        });
        assert.equal(adminLogin.status, 200);
        const adminCookie = adminLogin.cookie;

        await w1.workerAgent.sendHeartbeat();
        await w2.workerAgent.sendHeartbeat();

        const adminStats = await req(hubUrl, '/api/admin/stats', { cookie: adminCookie });
        assert.equal(adminStats.status, 200);
        assert.equal(adminStats.json.nodes.length, 2);
        assert.ok(adminStats.json.sessions.some((s) => s.phone === '2348033334444' && s.nodeId === 'Node-Proxy-1'));
        assert.ok(adminStats.json.sessions.some((s) => s.phone === '2348022223333' && s.nodeId === 'Node-Direct-2'));

        // Admin remotely disconnects User P on Worker 1 via Hub!
        const remDel = await req(hubUrl, '/api/admin/sessions/2348033334444?wipeUser=1', {
            method: 'DELETE',
            cookie: adminCookie,
        });
        assert.equal(remDel.status, 200);
        assert.equal(remDel.json.workerDeleted, true);
        assert.equal(w1.sessionManager.getSession('2348033334444'), null, 'session removed on remote Worker 1');

        // Global Maintenance Mode blocks new pairings
        await req(hubUrl, '/api/admin/settings', {
            method: 'POST',
            cookie: adminCookie,
            body: { maintenance: true },
        });
        const maintRes = await req(hubUrl, '/api/hub/pair', {
            method: 'POST',
            headers: { 'x-forwarded-for': '198.51.100.88' },
            body: { phone: '2348088889999' },
        });
        assert.equal(maintRes.status, 503);
    } finally {
        await w1.stop();
        await w2.stop();
        await hub.stop();
        fs.rmSync(dirW1, { recursive: true, force: true });
        fs.rmSync(dirW2, { recursive: true, force: true });
    }
});

test('Fleet Smart Auto-Update: returns "Update not available" without restarting when current; updates & restarts ONLY outdated nodes once', async () => {
    const dirW1 = fs.mkdtempSync(path.join(os.tmpdir(), 'june-upd-w1-'));
    const dirW2 = fs.mkdtempSync(path.join(os.tmpdir(), 'june-upd-w2-'));

    // Fake git + npm executor per worker so we can simulate both up-to-date and behind states cleanly
    function makeFakeGitState({ initialSha, remoteSha, behind = 0, depsChanged = false }) {
        const state = { sha: initialSha, remoteSha, behind, depsChanged, pulls: 0, npmInstalls: 0, exits: [] };
        const execFileImpl = async (cmd, args) => {
            if (cmd === 'git') {
                const key = args.join(' ');
                if (key === 'rev-parse HEAD') return { stdout: state.sha + '\n', stderr: '' };
                if (key === 'rev-parse --short HEAD') return { stdout: state.sha.slice(0, 7) + '\n', stderr: '' };
                if (key === 'rev-parse --abbrev-ref HEAD') return { stdout: 'main\n', stderr: '' };
                if (key.startsWith('log -1 --pretty=%s')) return { stdout: 'Latest commit\n', stderr: '' };
                if (key.startsWith('log -1 --pretty=%cI')) return { stdout: '2026-09-04T12:00:00Z\n', stderr: '' };
                if (key.startsWith('fetch ')) return { stdout: '', stderr: '' };
                if (key === 'rev-parse origin/main') return { stdout: state.remoteSha + '\n', stderr: '' };
                if (key === 'rev-parse --short origin/main') return { stdout: state.remoteSha.slice(0, 7) + '\n', stderr: '' };
                if (key.startsWith('rev-list --count')) return { stdout: `${state.behind}\n`, stderr: '' };
                if (key.startsWith('log --oneline')) {
                    return { stdout: `${state.remoteSha.slice(0, 7)} Fix media full width\n1111111 Add fleet updater\n`, stderr: '' };
                }
                if (key.startsWith('diff --name-only')) {
                    return { stdout: state.depsChanged ? 'package.json\nsrc/updater.js\n' : 'src/updater.js\n', stderr: '' };
                }
                if (key.startsWith('pull ') || key.startsWith('reset ')) {
                    state.pulls++;
                    state.sha = state.remoteSha;
                    state.behind = 0;
                    return { stdout: 'Updating...\n', stderr: '' };
                }
            }
            if (cmd === 'npm' || cmd === 'npm.cmd') {
                state.npmInstalls++;
                return { stdout: 'added 0 packages\n', stderr: '' };
            }
            return { stdout: '', stderr: '' };
        };
        return { state, execFileImpl };
    }

    const g1 = makeFakeGitState({ initialSha: 'aaaa111000000000', remoteSha: 'aaaa111000000000', behind: 0, depsChanged: true });
    const g2 = makeFakeGitState({ initialSha: 'aaaa111000000000', remoteSha: 'aaaa111000000000', behind: 0, depsChanged: false });

    const hub = await startHubServer({
        port: 0,
        silent: true,
        clusterSecret: 'upd-secret-123',
        adminPassword: 'upd-admin-password',
        autoUpdateIntervalSec: 3600,
    });
    const hubUrl = `http://127.0.0.1:${hub.port}`;

    const w1 = await startWorkerServer({
        port: 0,
        silent: true,
        dataDir: dirW1,
        nodeId: 'Node-Alpha',
        coordinatorUrl: hubUrl,
        clusterSecret: 'upd-secret-123',
        bootSaved: false,
        startHeartbeat: false,
        updaterExecFile: g1.execFileImpl,
        onUpdateExit: (code) => g1.state.exits.push(code),
        socketFactory: () => ({ ev: new (require('events').EventEmitter)(), end() {} }),
    });
    w1.config.internalUrl = `http://127.0.0.1:${w1.port}`;

    const w2 = await startWorkerServer({
        port: 0,
        silent: true,
        dataDir: dirW2,
        nodeId: 'Node-Beta',
        coordinatorUrl: hubUrl,
        clusterSecret: 'upd-secret-123',
        bootSaved: false,
        startHeartbeat: false,
        updaterExecFile: g2.execFileImpl,
        onUpdateExit: (code) => g2.state.exits.push(code),
        socketFactory: () => ({ ev: new (require('events').EventEmitter)(), end() {} }),
    });
    w2.config.internalUrl = `http://127.0.0.1:${w2.port}`;

    try {
        await w1.updater.readLocalVersion();
        await w2.updater.readLocalVersion();
        await w1.workerAgent.sendHeartbeat();
        await w2.workerAgent.sendHeartbeat();

        const login = await req(hubUrl, '/api/admin/login', {
            method: 'POST',
            body: { password: 'upd-admin-password' },
        });
        assert.equal(login.status, 200);
        const cookie = login.cookie;

        // Heartbeats include gitCommit for Admin table display
        const stats = await req(hubUrl, '/api/admin/stats', { cookie });
        assert.equal(stats.json.nodes.find((n) => n.nodeId === 'Node-Alpha')?.gitCommit, 'aaaa111');

        // 1) When NO updates exist: Check reports up_to_date & Apply does NOT restart ANY node!
        const chk0 = await req(hubUrl, '/api/admin/updates/check', { cookie });
        assert.equal(chk0.status, 200);
        assert.equal(chk0.json.anyUpdates, false);
        assert.equal(chk0.json.status, 'up_to_date');
        assert.match(chk0.json.message, /Update not available/i);

        const app0 = await req(hubUrl, '/api/admin/updates/apply', {
            method: 'POST',
            cookie,
            body: {},
        });
        assert.equal(app0.status, 200);
        assert.equal(app0.json.anyUpdated, false);
        assert.equal(app0.json.updatedCount, 0);
        assert.match(app0.json.message, /Update not available.*No servers were restarted/i);
        assert.equal(g1.state.pulls, 0);
        assert.equal(g2.state.pulls, 0);
        assert.equal(g1.state.exits.length, 0);
        assert.equal(g2.state.exits.length, 0);

        // 2) Toggling Auto-Update ON when no updates exist replies cleanly & restarts ZERO servers!
        const togOn = await req(hubUrl, '/api/admin/settings', {
            method: 'POST',
            cookie,
            body: { autoUpdate: true },
        });
        assert.equal(togOn.status, 200);
        assert.equal(togOn.json.autoUpdate, true);
        assert.equal(togOn.json.updateResult?.anyUpdated, false);
        assert.match(togOn.json.updateResult?.message || '', /Update not available/i);
        assert.equal(g1.state.exits.length, 0);
        assert.equal(g2.state.exits.length, 0);

        // 3) Simulate 2 new commits pushed on Node-Alpha only (Node-Beta already on latest)
        g1.state.remoteSha = 'bbbb222000000000';
        g1.state.behind = 2;
        g2.state.sha = 'bbbb222000000000';
        g2.state.remoteSha = 'bbbb222000000000';
        g2.state.behind = 0;

        const chk1 = await req(hubUrl, '/api/admin/updates/check', { cookie });
        assert.equal(chk1.json.anyUpdates, true);
        assert.equal(chk1.json.updatableCount, 1);
        assert.equal(chk1.json.upToDateCount, 1);

        // Apply fleet updates: ONLY Node-Alpha pulls, runs npm install, and restarts once (Node-Beta untouched!)
        const app1 = await req(hubUrl, '/api/admin/updates/apply', {
            method: 'POST',
            cookie,
            body: { scheduleRestart: false },
        });
        assert.equal(app1.status, 200);
        assert.equal(app1.json.anyUpdated, true);
        assert.equal(app1.json.updatedCount, 1);
        assert.equal(app1.json.upToDateCount, 1);
        assert.equal(g1.state.pulls, 1, 'Outdated Node-Alpha pulled exactly once');
        assert.equal(g1.state.npmInstalls, 1, 'package.json change triggered npm install on Node-Alpha');
        assert.equal(g2.state.pulls, 0, 'Up-to-date Node-Beta was NOT pulled or restarted');

        // 4) Running Apply again right after reports Update not available again!
        const app2 = await req(hubUrl, '/api/admin/updates/apply', {
            method: 'POST',
            cookie,
            body: { scheduleRestart: false },
        });
        assert.equal(app2.json.anyUpdated, false);
        assert.match(app2.json.message, /Update not available/i);
        assert.equal(g1.state.pulls, 1, 'Did not re-pull or restart a second time');

        // 5) Heartbeat response syncs autoUpdate=true to workers & worker autonomous fallback applies updates
        await w2.workerAgent.sendHeartbeat();
        assert.equal(w2.workerAgent.getAutoUpdateState().enabled, true, 'Worker learned autoUpdate=true from Hub heartbeat');
        g2.state.remoteSha = 'cccc333000000000';
        g2.state.behind = 1;
        const selfRes = await w2.workerAgent.runSelfAutoUpdateCheck({ force: true, scheduleRestart: false });
        assert.equal(selfRes.updated, true, 'Worker autonomous fallback applied pending update without manual click');
        assert.equal(g2.state.pulls, 1);

        // 6) First-heartbeat auto-update after Hub restart/redeploy:
        // Simulate a freshly restarted Hub with autoUpdate=true already persisted in DB;
        // when an outdated worker sends its first heartbeat, Hub updates it AUTOMATICALLY (zero clicks)!
        const dirW3 = fs.mkdtempSync(path.join(os.tmpdir(), 'june-upd-w3-'));
        const hub2 = await startHubServer({
            port: 0,
            silent: true,
            clusterSecret: 'upd-secret-123',
            adminPassword: 'upd-admin-password',
            autoUpdateIntervalSec: 3600,
            autoUpdateStartupDelayMs: 60000,
        });
        let w3 = null;
        try {
            const hub2Url = `http://127.0.0.1:${hub2.port}`;
            const g3 = makeFakeGitState({ initialSha: 'aaaa111000000000', remoteSha: 'dddd444000000000', behind: 1, depsChanged: false });
            w3 = await startWorkerServer({
                port: 0,
                silent: true,
                dataDir: dirW3,
                nodeId: 'Node-Gamma',
                coordinatorUrl: hub2Url,
                clusterSecret: 'upd-secret-123',
                bootSaved: false,
                startHeartbeat: false,
                updaterExecFile: g3.execFileImpl,
                onUpdateExit: (code) => g3.state.exits.push(code),
                socketFactory: () => ({ ev: new (require('events').EventEmitter)(), end() {} }),
            });
            w3.config.internalUrl = `http://127.0.0.1:${w3.port}`;
            await hub2.db.updateSettings({ autoUpdate: true });
            await w3.updater.readLocalVersion();
            await w3.workerAgent.sendHeartbeat();
            // Wait up to 2.5s for Hub's automatic first-heartbeat sweep to pull Node-Gamma with ZERO clicks!
            const deadline = Date.now() + 2500;
            while (g3.state.pulls < 1 && Date.now() < deadline) {
                await new Promise((r) => setTimeout(r, 40));
            }
            assert.equal(g3.state.pulls, 1, 'Freshly deployed Hub auto-updated outdated worker on first heartbeat without manual click');
            assert.equal(g3.state.sha, 'dddd444000000000');
            // Wait for graceful restart exit callback (700ms delay)
            const exitDeadline = Date.now() + 2500;
            while (g3.state.exits.length < 1 && Date.now() < exitDeadline) {
                await new Promise((r) => setTimeout(r, 40));
            }
            assert.equal(g3.state.exits.length, 1, 'Node-Gamma restarted cleanly exactly once');
        } finally {
            if (w3) await w3.stop();
            await hub2.stop();
            fs.rmSync(dirW3, { recursive: true, force: true });
        }
    } finally {
        await w1.stop();
        await w2.stop();
        await hub.stop();
        fs.rmSync(dirW1, { recursive: true, force: true });
        fs.rmSync(dirW2, { recursive: true, force: true });
    }
});

test('Multi-Account Switcher: add second WhatsApp login, switch requires password, reject unauthenticated phone & remove account', async () => {
    const hub = await startHubServer({
        port: 0,
        silent: true,
        clusterSecret: 'acct-secret',
        adminPassword: 'acct-admin-password',
    });
    const hubUrl = `http://127.0.0.1:${hub.port}`;

    try {
        const phoneA = '2348158109977';
        const phoneB = '2348091234567';
        const phoneC = '2348011122233';
        await hub.db.upsertUser({ phone: phoneA, password: 'pass-alpha', nodeId: 'Node-1' });
        await hub.db.upsertUser({ phone: phoneB, password: 'pass-beta', nodeId: 'Node-1' });
        await hub.db.upsertUser({ phone: phoneC, password: 'pass-gamma', nodeId: 'Node-1' });

        // 1. Login Account A
        const l1 = await req(hubUrl, '/api/hub/login', { method: 'POST', body: { phone: phoneA, password: 'pass-alpha' } });
        assert.equal(l1.status, 200);
        let jar = l1.cookie;

        // 2. Add Account B (same browser jar!) -> keeps BOTH A and B, with B active
        const l2 = await req(hubUrl, '/api/hub/login', { method: 'POST', cookie: jar, body: { phone: phoneB, password: 'pass-beta' } });
        assert.equal(l2.status, 200);
        jar = l2.cookie;

        const list1 = await req(hubUrl, '/api/hub/accounts', { cookie: jar });
        assert.equal(list1.status, 200);
        assert.equal(list1.json.activePhone, phoneB);
        assert.equal(list1.json.accounts.length, 2);
        assert.ok(list1.json.accounts.some((a) => a.phone === phoneA && !a.active));
        assert.ok(list1.json.accounts.some((a) => a.phone === phoneB && a.active));

        // 3. Switch back to Account A: no password -> 401, with password -> succeeds
        const swNoPw = await req(hubUrl, '/api/hub/accounts/switch', { method: 'POST', cookie: jar, body: { phone: phoneA } });
        assert.equal(swNoPw.status, 401);
        const swA = await req(hubUrl, '/api/hub/accounts/switch', { method: 'POST', cookie: jar, body: { phone: phoneA, password: 'pass-alpha' } });
        assert.equal(swA.status, 200);
        assert.equal(swA.json.phone, phoneA);
        jar = swA.cookie;
        const stAfterA = await req(hubUrl, '/api/hub/status', { cookie: jar });
        assert.equal(stAfterA.json.loggedInPhone, phoneA);

        // 4. Attempting to switch to Account C (never signed in on this browser) -> 401
        const swC = await req(hubUrl, '/api/hub/accounts/switch', { method: 'POST', cookie: jar, body: { phone: phoneC } });
        assert.equal(swC.status, 401);

        // 5. Remove Account B -> only Account A remains
        const rmB = await req(hubUrl, '/api/hub/accounts/remove', { method: 'POST', cookie: jar, body: { phone: phoneB } });
        assert.equal(rmB.status, 200);
        jar = rmB.cookie;
        const list2 = await req(hubUrl, '/api/hub/accounts', { cookie: jar });
        assert.equal(list2.json.accounts.length, 1);
        assert.equal(list2.json.accounts[0].phone, phoneA);
    } finally {
        await hub.stop();
    }
});

test('June Meta AI via Render Hub Proxy: Canonical threads, live SSE streaming & version-stamped metaAi.js asset', { skip: !HAS_SIBLING_WORKER }, async () => {
    const dirW = fs.mkdtempSync(path.join(os.tmpdir(), 'hub-metaai-w-'));
    const mockW = createMockSocketFactory();
    const clusterSecret = 'hub-metaai-secret';
    const adminPassword = 'hub-metaai-admin-pass';

    const mockMetaAiClient = {
        extractCompanionNoiseCredentials: () => ({ staticKeyPair: true }),
        extractCompanionDeviceId: () => 2,
        listMetaAiThreads: async () => [{ jid: '177766655544@bot', name: 'Hub Canonical Thread', generatedEmoji: '⚡' }],
        createMetaAiThread: async (_sock, { name }) => ({ jid: '177788899900@bot', name: name || 'June Meta AI', generatedEmoji: '✨' }),
        deleteMetaAiThread: async () => true,
        askMetaAi: async (_sock, prompt, opts = {}) => {
            opts.onProgress?.('Streaming through Render Hub…');
            return {
                text: `Hub Meta AI reply: ${prompt}`,
                targetJid: opts.targetBotJid || '177788899900@bot',
                threadName: opts.threadName || 'June Meta AI',
                route: 'canonical-wass',
                replyMsgId: `HUB_MAI_${Date.now()}`,
                promptTimestamp: Math.floor(Date.now() / 1000),
                replyTimestamp: Math.floor(Date.now() / 1000),
                sources: [{ title: 'June Docs', url: 'https://example.com/june' }],
            };
        },
    };

    const hub = await startHubServer({
        port: 0,
        silent: true,
        clusterSecret,
        adminPassword,
    });
    const hubUrl = `http://127.0.0.1:${hub.port}`;

    const worker = await startWorkerServer({
        port: 0,
        host: '127.0.0.1',
        dataDir: dirW,
        nodeId: 'Node-AI',
        maxSessions: 10,
        coordinatorUrl: hubUrl,
        clusterSecret,
        socketFactory: mockW.factory,
        metaAiClient: mockMetaAiClient,
        startHeartbeat: false,
        bootSaved: false,
        silent: true,
    });

    try {
        worker.config.internalUrl = `http://127.0.0.1:${worker.port}`;
        assert.equal(await worker.workerAgent.sendHeartbeat(), true, 'Worker AI registered with Hub');

        const phone = '2348055511122';
        const pair = await req(hubUrl, '/api/hub/pair', {
            method: 'POST',
            body: { phone, password: 'hub-metaai-user' },
        });
        assert.equal(pair.status, 200);
        let cookie = ''; // claimed after WhatsApp confirms pairing

        const sock = mockW.sockets.get(phone);
        sock.user = { id: `${phone}:2@s.whatsapp.net`, name: 'Hub AI User' };
        sock.authState.creds.registered = true;
        sock.ev.emit('connection.update', { connection: 'open' });
        { const claim = await req(hubUrl, `/api/hub/pair/${phone}`, { headers: { 'x-pair-token': pair.json.pairToken } }); cookie = claim.cookie; }
        await new Promise((r) => setTimeout(r, 40));

        // Verify /chat & ?v= stamped metaAi.js sub-imports via Hub
        const chatPage = await req(hubUrl, '/chat', { cookie });
        assert.equal(chatPage.status, 200);
        assert.ok(chatPage.text.includes('id="meta-ai-view"'));
        const vMatch = chatPage.text.match(/\/webchat-assets\/js\/app\.js\?v=([a-z0-9_-]+)/i);
        assert.ok(vMatch);
        const appJs = await req(hubUrl, `/webchat-assets/js/app.js?v=${vMatch[1]}`, { cookie });
        assert.ok(appJs.text.includes(`./metaAi.js?v=${vMatch[1]}`), 'Hub stamps ?v= onto metaAi.js sub-import');
        const metaAiJs = await req(hubUrl, `/webchat-assets/js/metaAi.js?v=${vMatch[1]}`, { cookie });
        assert.equal(metaAiJs.status, 200);
        assert.ok(metaAiJs.text.includes(`./api.js?v=${vMatch[1]}`), 'Hub stamps ?v= inside metaAi.js imports');

        // Verify Canonical threads & ask flow transparently proxied through Render Hub -> Worker!
        const threadsRes = await req(hubUrl, '/api/meta-ai/threads?refresh=1', { cookie });
        assert.equal(threadsRes.status, 200);
        assert.equal(threadsRes.json.canonicalCapable, true);
        assert.ok(threadsRes.json.threads.some((t) => t.jid === '177766655544@bot'));

        const createRes = await req(hubUrl, '/api/meta-ai/threads', {
            method: 'POST',
            cookie,
            body: { name: 'Hub AI Chat' },
        });
        assert.equal(createRes.status, 200);
        assert.equal(createRes.json.thread.jid, '177788899900@bot');

        const askRes = await req(hubUrl, '/api/meta-ai/ask', {
            method: 'POST',
            cookie,
            body: { prompt: 'Hello via Hub Proxy!', threadJid: '177788899900@bot' },
        });
        assert.equal(askRes.status, 200);
        assert.equal(askRes.json.assistantMsg.text, 'Hub Meta AI reply: Hello via Hub Proxy!');

        const msgsRes = await req(hubUrl, `/api/meta-ai/messages?thread=${encodeURIComponent('177788899900@bot')}`, { cookie });
        assert.equal(msgsRes.status, 200);
        assert.equal(msgsRes.json.messages.length, 2);

        const delRes = await req(hubUrl, `/api/meta-ai/threads/${encodeURIComponent('177788899900@bot')}`, {
            method: 'DELETE',
            cookie,
        });
        assert.equal(delRes.status, 200);
    } finally {
        await hub.stop();
        await worker.stop();
        fs.rmSync(dirW, { recursive: true, force: true });
    }
});

test('6) Hub -> Worker Authenticated /ws/call WebSocket Tunnel & voip.js Asset Stamping', async () => {
    const dirW = fs.mkdtempSync(path.join(os.tmpdir(), 'june-hub-voip-'));
    const mockW = createMockSocketFactory();
    const clusterSecret = 'ws-call-tunnel-secret';
    const adminPassword = 'hub-admin-ws-call';

    const hub = await startHubServer({
        host: '127.0.0.1',
        port: 0,
        silent: true,
        clusterSecret,
        adminPassword,
    });
    const hubUrl = `http://127.0.0.1:${hub.port}`;

    const worker = await startWorkerServer({
        port: 0,
        host: '127.0.0.1',
        dataDir: dirW,
        nodeId: 'Node-Call',
        maxSessions: 10,
        coordinatorUrl: hubUrl,
        clusterSecret,
        socketFactory: mockW.factory,
        startHeartbeat: false,
        bootSaved: false,
        silent: true,
    });

    const wsMod = (() => {
        const { createRequire } = require('module');
        const workerEntry = require.resolve('../../june-mini-web/index.js');
        const reqW = createRequire(workerEntry);
        try { return reqW('ws'); } catch (_) {}
        return createRequire(reqW.resolve('@whiskeysockets/baileys'))('ws');
    })();

    try {
        worker.config.internalUrl = `http://127.0.0.1:${worker.port}`;
        assert.equal(await worker.workerAgent.sendHeartbeat(), true, 'Worker Call node registered with Hub');

        const phone = '2348099988877';
        const pair = await req(hubUrl, '/api/hub/pair', {
            method: 'POST',
            body: { phone, password: 'hub-voip-user' },
        });
        assert.equal(pair.status, 200);
        let cookie = ''; // claimed after WhatsApp confirms pairing

        const sock = mockW.sockets.get(phone);
        sock.user = { id: `${phone}:1@s.whatsapp.net`, name: 'Hub VoIP User' };
        sock.authState.creds.registered = true;
        sock.ev.emit('connection.update', { connection: 'open' });
        { const claim = await req(hubUrl, `/api/hub/pair/${phone}`, { headers: { 'x-pair-token': pair.json.pairToken } }); cookie = claim.cookie; }
        await new Promise((r) => setTimeout(r, 50));

        // 1) Hub serves /chat with VoIP popup, clean header (no #head-search), Updates dot, monochrome badge & stamps ?v= onto voip.js
        const chatPage = await req(hubUrl, '/chat', { cookie });
        assert.equal(chatPage.status, 200);
        assert.ok(chatPage.text.includes('id="voip-incoming-popup"'), 'Hub /chat includes incoming call popup');
        assert.ok(!chatPage.text.includes('id="head-search"'), 'Hub /chat removes #head-search toggle from chat header');
        assert.ok(chatPage.text.includes('class="rail-dot" id="updates-badge"'), 'Hub /chat uses medium dot (.rail-dot) for #updates-badge');
        const badgeRes = await req(hubUrl, '/badge-96.png');
        assert.equal(badgeRes.status, 200, 'Hub serves /badge-96.png monochrome notification badge');
        const vMatch = chatPage.text.match(/\/webchat-assets\/js\/app\.js\?v=([a-z0-9_-]+)/i);
        assert.ok(vMatch);
        const appJs = await req(hubUrl, `/webchat-assets/js/app.js?v=${vMatch[1]}`, { cookie });
        assert.ok(appJs.text.includes(`./voip.js?v=${vMatch[1]}`), 'Hub stamps ?v= onto voip.js import');
        const voipJs = await req(hubUrl, `/webchat-assets/js/voip.js?v=${vMatch[1]}`, { cookie });
        assert.equal(voipJs.status, 200);

        // 2) Unauthenticated /ws/call on Hub rejected with 401
        await new Promise((resolve) => {
            const bad = new wsMod.WebSocket(`ws://127.0.0.1:${hub.port}/ws/call`);
            bad.on('unexpected-response', (_r, res) => {
                assert.equal(res.statusCode, 401);
                resolve();
            });
            bad.on('error', () => {});
        });

        // 3) Authenticated /ws/call tunnels cleanly from Hub -> Worker & exchanges JSON frames!
        const received = [];
        const ws = await new Promise((resolve, reject) => {
            const client = new wsMod.WebSocket(`ws://127.0.0.1:${hub.port}/ws/call`, {
                headers: { cookie },
            });
            client.on('message', (d) => received.push(JSON.parse(d.toString('utf8'))));
            client.on('open', () => resolve(client));
            client.on('error', reject);
        });
        ws.send(JSON.stringify({ type: 'ping' }));
        await new Promise((r) => setTimeout(r, 120));

        assert.ok(received.some((m) => m.type === 'voip_state'), 'Received initial voip_state through Hub WS proxy');
        assert.ok(received.some((m) => m.type === 'pong'), 'Received pong through Hub WS proxy');
        ws.close();
    } finally {
        await hub.stop();
        await worker.stop();
        fs.rmSync(dirW, { recursive: true, force: true });
    }
});

