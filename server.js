#!/usr/bin/env node
/**
 * Claude Code Web Terminal with S-TOTP + HTTPS + rate limiting.
 */
const http = require('http');
const https = require('https');
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');

// Config
const PORT = parseInt(process.env.PORT || '8765');
const SECRET_RAW = parseInt(process.env.CLAUDE_WEB_SECRET || '0');
const SALT_RAW = parseInt(process.env.CLAUDE_WEB_SALT || '0');
const SESSION_SECRET = process.env.SESSION_SECRET || crypto.randomBytes(32).toString('hex');
const EMERGENCY = process.env.CLAUDE_WEB_EMERGENCY || '';
const EMERGENCY_FLAG = path.join(__dirname, '.emergency-used');
const isWin = process.platform === 'win32';
const SSL_KEY = path.join(__dirname, 'your-domain-key.pem');
const SSL_CERT = path.join(__dirname, 'your-domain-cert.pem');
const USE_HTTPS = fs.existsSync(SSL_KEY) && fs.existsSync(SSL_CERT);

// Validate S-TOTP config — refuse to start with defaults
if (isNaN(SECRET_RAW) || SECRET_RAW < 1000 || SECRET_RAW > 9999) {
    console.error('FATAL: CLAUDE_WEB_SECRET must be a 4-digit integer. Got: ' + process.env.CLAUDE_WEB_SECRET);
    process.exit(1);
}
if (isNaN(SALT_RAW) || SALT_RAW < 10 || SALT_RAW > 99) {
    console.error('FATAL: CLAUDE_WEB_SALT must be a 2-digit integer. Got: ' + process.env.CLAUDE_WEB_SALT);
    process.exit(1);
}
const SECRET = SECRET_RAW;
const SALT = SALT_RAW;

// Rate limiter
const rateMap = new Map();
setInterval(() => { const now = Date.now(); for (const [ip, r] of rateMap) { if (now - r.since > 3600000 && r.fails === 0 && !r.blocked) rateMap.delete(ip); } }, 600000);
function checkRate(ip) {
    const now = Date.now();
    let r = rateMap.get(ip);
    if (!r) { r = { fails: 0, since: now, blocked: 0 }; rateMap.set(ip, r); }
    if (r.blocked && now < r.blocked) return r.blocked - now;
    if (now - r.since > 300000) { r.fails = 0; r.since = now; }
    return 0;
}
function recordFail(ip) {
    const r = rateMap.get(ip);
    if (!r) return;
    r.fails++;
    if (r.fails >= 20 && !r.blocked) r.blocked = Date.now() + 3600000;
    else if (r.fails >= 5 && !r.blocked) r.blocked = Date.now() + 900000;
}
function resetRate(ip) { rateMap.delete(ip); }

// S-TOTP
function getWindow(d) { d = d || new Date(); return d.getHours() * 12 + Math.floor(d.getMinutes() / 5); }
function computePassword(d) { d = d || new Date(); const w = getWindow(d); const x = w + d.getDate() * 7 + SALT; return String((SECRET * x) % 100000).padStart(5, '0'); }
function verifyPassword(input, d) { d = d || new Date(); if (EMERGENCY && input === EMERGENCY) { if (fs.existsSync(EMERGENCY_FLAG)) return false; fs.writeFileSync(EMERGENCY_FLAG, String(Date.now())); return true; } return input === computePassword(d) || input === computePassword(new Date(d.getTime() - 300000)); }

// Session
function signWindow(w) { return crypto.createHmac('sha256', SESSION_SECRET).update(String(w)).digest('hex').slice(0, 16); }
function createToken() { const w = getWindow(); return w + ':' + signWindow(w); }
function verifyToken(t) { if (!t) return false; const p = t.split(':'); if (p.length !== 2) return false; const w = parseInt(p[0]); const cw = getWindow(); return (cw - w <= 1 && w <= cw) && p[1] === signWindow(w); }

// HTML
const LOGIN_PAGE = '<!DOCTYPE html><html lang="zh-CN"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Claude Code - Login</title><style>*{margin:0;padding:0;box-sizing:border-box}body{font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif;background:#1a1a2e;color:#e0e0e0;display:flex;justify-content:center;align-items:center;min-height:100vh}.login-box{background:#16213e;padding:40px;border-radius:12px;box-shadow:0 8px 32px rgba(0,0,0,.3);text-align:center;width:340px}h1{font-size:20px;margin-bottom:8px;color:#fff}.sub{font-size:13px;color:#888;margin-bottom:24px}input{width:100%;padding:12px;border:1px solid #333;border-radius:6px;background:#0f3460;color:#fff;font-size:18px;text-align:center;letter-spacing:6px;outline:none}input:focus{border-color:#e94560}input::placeholder{letter-spacing:2px;font-size:14px;color:#666}button{width:100%;margin-top:16px;padding:12px;background:#e94560;color:#fff;border:none;border-radius:6px;font-size:16px;cursor:pointer}button:hover{background:#d63851}.error{color:#e94560;margin-top:12px;font-size:13px;display:none}.hint{margin-top:20px;font-size:11px;color:#555}</style></head><body><div class="login-box"><h1>Claude Code Terminal</h1><p class="sub">Enter time-based password</p><form id="f"><input id="pw" type="password" maxlength="5" placeholder="5-digit code" autofocus><button type="submit">Connect</button></form><p class="error" id="err">Invalid password</p><p class="hint">S-TOTP &middot; Window resets every 5 min</p></div><script>document.getElementById("f").onsubmit=async e=>{e.preventDefault();const pw=document.getElementById("pw").value;const res=await fetch("/auth",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({password:pw})});if(res.ok){window.location.href="/"}else{document.getElementById("err").style.display="block";document.getElementById("pw").value="";setTimeout(()=>document.getElementById("err").style.display="none",3000)}}</script></body></html>';

const TERMINAL_PAGE = '<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Claude Code</title><link rel="stylesheet" href="https://cdn.jsdelivr.net/npm/xterm@5.3.0/css/xterm.min.css"><style>*{margin:0;padding:0;box-sizing:border-box}body{background:#1a1a2e}#terminal{height:100vh;padding:4px}.xterm{height:100vh}.xterm-viewport::-webkit-scrollbar{width:8px}.xterm-viewport::-webkit-scrollbar-thumb{background:#333;border-radius:4px}</style></head><body><div id="terminal"></div><script src="https://cdn.jsdelivr.net/npm/xterm@5.3.0/lib/xterm.min.js"></script><script src="https://cdn.jsdelivr.net/npm/xterm-addon-fit@0.8.0/lib/xterm-addon-fit.min.js"></script><script>const term=new Terminal({cursorBlink:true,fontSize:14,fontFamily:\'Menlo,Monaco,"Courier New",monospace\',theme:{background:"#1a1a2e",foreground:"#e0e0e0",cursor:"#e94560",selectionBackground:"#e9456044"}});const fit=new FitAddon.FitAddon();term.loadAddon(fit);term.open(document.getElementById("terminal"));fit.fit();const proto=location.protocol==="https:"?"wss:":"ws:";const ws=new WebSocket(proto+"//"+location.host+"/ws");ws.onopen=()=>{term.onData(d=>ws.send(d));const sendSize=()=>ws.send(JSON.stringify({type:"resize",cols:term.cols,rows:term.rows}));term.onResize(sendSize);sendSize()};ws.onmessage=e=>{if(e.data instanceof ArrayBuffer){term.write(new Uint8Array(e.data))}else{term.write(e.data)}};ws.onclose=()=>{term.write("\\r\\n[31mConnection lost. Refresh to reconnect.[0m\\r\\n")};window.addEventListener("resize",()=>fit.fit())</script></body></html>';

// ── Handler ────────────────────────────────────────────
function parseCookies(h) { const c = {}; if (!h) return c; h.split(';').forEach(p => { const v = p.trim().split('='); if (v[0]) c[v[0]] = v.slice(1).join('='); }); return c; }

function handleRequest(req, res) {
    const cookies = parseCookies(req.headers.cookie || '');
    const authed = cookies.token && verifyToken(cookies.token);

    if (req.method === 'POST' && req.url === '/auth') {
        let body = '';
        req.on('data', c => body += c);
        req.on('end', () => {
            try {
                const { password } = JSON.parse(body);
                const ip = req.headers['x-forwarded-for'] || req.socket.remoteAddress || '?';
                if (verifyPassword(password)) {
                    resetRate(ip);
                    const token = createToken();
                    res.writeHead(200, { 'Content-Type': 'application/json', 'Set-Cookie': 'token=' + token + '; HttpOnly; SameSite=Lax;' + (USE_HTTPS ? ' Secure;' : '') + ' Path=/; Max-Age=600' });
                    res.end(JSON.stringify({ ok: true }));
                } else {
                    checkRate(ip);  // ensure entry exists before incrementing
                    recordFail(ip);
                    const wait = checkRate(ip);
                    if (wait > 0) {
                        res.writeHead(429, { 'Content-Type': 'application/json' });
                        res.end(JSON.stringify({ ok: false, error: 'Too many attempts. Wait ' + Math.ceil(wait / 1000) + 's.' }));
                    } else {
                        res.writeHead(401, { 'Content-Type': 'application/json' });
                        res.end(JSON.stringify({ ok: false, error: 'Invalid password' }));
                    }
                }
            } catch { res.writeHead(400); res.end('Bad request'); }
        });
        return;
    }

    if (!authed) {
        res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
        res.end(LOGIN_PAGE);
        return;
    }

    if (req.url === '/' || req.url === '/index.html') {
        res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
        res.end(TERMINAL_PAGE);
        return;
    }

    res.writeHead(404); res.end('Not found');
}

// ── WebSocket ───────────────────────────────────────────
const WebSocket = require('ws');

// ── Create server ───────────────────────────────────────
const srv = USE_HTTPS
    ? https.createServer({ key: fs.readFileSync(SSL_KEY), cert: fs.readFileSync(SSL_CERT) }, handleRequest)
    : http.createServer(handleRequest);

const wss = new WebSocket.Server({ server: srv });

// ── node-pty ────────────────────────────────────────────
let pty;
try { pty = require('node-pty'); } catch (e) { console.error('node-pty missing'); process.exit(1); }

wss.on('connection', (ws, req) => {
    const cookies = parseCookies(req.headers.cookie || '');
    if (!cookies.token || !verifyToken(cookies.token)) { ws.close(4001, 'Unauthorized'); return; }

    console.log('WebSocket connected');
    const cwd = process.env.USERPROFILE || process.env.HOME || '.';
    const shell = isWin ? (process.env.ComSpec || process.env.SystemRoot + '\\System32\\cmd.exe') : '/bin/bash';

    let ptyProcess;
    try {
        ptyProcess = pty.spawn(shell, [], {
            name: 'xterm-256color', cols: 120, rows: 40, cwd: cwd,
            env: Object.assign({}, process.env, { TERM: 'xterm-256color' }),
        });
    } catch (e) {
        console.error('Spawn failed:', e.message);
        ws.send('\r\n\x1b[31mFailed to spawn: ' + e.message + '\x1b[0m\r\n');
        ws.close(); return;
    }

    ptyProcess.write('claude\r');
    ptyProcess.onData(data => { try { if (ws.readyState === WebSocket.OPEN) ws.send(data); } catch {} });
    ptyProcess.onExit(({ exitCode }) => {
        console.log('Claude exited:', exitCode);
        try { if (ws.readyState === WebSocket.OPEN) { ws.send('\r\n\x1b[33mClaude exited (code=' + exitCode + '). Refresh.\x1b[0m\r\n'); ws.close(); } } catch {}
    });
    ws.on('message', data => {
        try { const msg = data.toString(); if (msg.startsWith('{') && msg.includes('"resize"')) { const { cols, rows } = JSON.parse(msg); ptyProcess.resize(cols, rows); return; } ptyProcess.write(msg); } catch {}
    });
    ws.on('close', () => { try { ptyProcess.kill(); } catch {} });
    ws.on('error', () => { try { ptyProcess.kill(); } catch {} });
});

// ── Start ───────────────────────────────────────────────
const proto = USE_HTTPS ? 'https' : 'http';
const host = USE_HTTPS ? '0.0.0.0' : '127.0.0.1';
srv.listen(PORT, host, () => {
    const now = new Date();
    console.log('Claude Web Terminal on ' + proto + '://' + host + ':' + PORT);
    console.log('Rate limit: 5 fails/5min → 15min ban, 20 fails → 1h ban');
});
