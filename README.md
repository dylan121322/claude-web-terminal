# Claude Code Web Terminal

Browser-based terminal for Claude Code CLI with S-TOTP time-based password
authentication, HTTPS support, and rate limiting.

## Architecture

```
Browser                    Node.js Server              Shell
  │                              │                       │
  ├─ GET / ────────────────────▶│                       │
  │◀──── login page ────────────┤                       │
  │                              │                       │
  ├─ POST /auth {password} ────▶│                       │
  │◀──── {ok:true} + cookie ────┤                       │
  │                              │                       │
  ├─ ws://.../ws (cookie) ─────▶│                       │
  │◀──── bidirectional ─────────┤── PTY spawn ─────────▶│
  │                              │    claude command     │
```

## Files

```
claude-web-terminal/
├── server.js          # All-in-one server
├── package.json       # Dependencies: ws, node-pty
├── start.bat          # Windows startup
├── start.sh           # macOS/Linux startup
├── s-totp.py          # Offline password calculator
└── README.md
```

## Quick Start

### 1. Install dependencies

```bash
npm install
```

### 2. Set environment variables

| Variable | Default | Purpose |
|----------|---------|---------|
| `PORT` | `8765` | Server port |
| `CLAUDE_WEB_SECRET` | (required) | 4-digit S-TOTP secret |
| `CLAUDE_WEB_SALT` | (required) | 2-digit S-TOTP salt |
| `CLAUDE_WEB_EMERGENCY` | `CHANGE_ME` | One-time emergency password |
| `SESSION_SECRET` | random | HMAC key for session cookies |

### 3. Start

```bash
# macOS/Linux
./start.sh

# Windows
start.bat
```

### 4. Connect

Open `http://localhost:8765`. Compute the current S-TOTP password:

```bash
python3 s-totp.py       # current window
python3 s-totp.py -n    # current + next window
```

## S-TOTP Algorithm

```
Window   = HH × 12 + floor(MM ÷ 5)
X        = Window + DD × 7 + SALT
Password = (SECRET × X) % 100000   (zero-padded to 5 digits)
```

- Changes every 5 minutes (288 windows/day)
- Previous window accepted (5-min grace for clock skew)
- All 288 daily windows produce unique passwords

### Compute offline

```bash
export CLAUDE_WEB_SECRET=7381
export CLAUDE_WEB_SALT=47
python3 s-totp.py
```

## HTTPS Mode

When `your-domain-key.pem` and `your-domain-cert.pem` exist in the server directory,
the server switches from HTTP (127.0.0.1) to HTTPS (0.0.0.0).

```bash
openssl req -x509 -newkey rsa:2048 -nodes \
  -keyout your-domain-key.pem -out your-domain-cert.pem \
  -days 3650 -subj "/CN=your-domain.com" \
  -addext "subjectAltName=DNS:your-domain.com"
```

## Rate Limiting

- 5 failed attempts per 5 minutes per IP → 15-minute ban
- 20 total failures → 1-hour ban
- Correct password resets the counter
- In-memory only (clears on restart)

## Auto-start (Windows)

```cmd
schtasks /create /tn ClaudeWebTerminal ^
  /tr "path\to\start.bat" ^
  /sc onstart /delay 0000:30 /f
```

## Emergency Password

- Set via `CLAUDE_WEB_EMERGENCY` env var
- One-time use: after first use, a `.emergency-used` flag file is created
- Delete `.emergency-used` to re-enable
