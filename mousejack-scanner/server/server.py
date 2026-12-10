"""
MouseJack Scanner — Flask Server + Web Dashboard

Passive detection dashboard for vulnerable 2.4GHz wireless HID dongles.
Receives sniff/scan telemetry from the ESP32 and displays it live.
Detection only — no transmit / no injection.

Install:  pip install flask flask-socketio
Run:      python server.py
Open:     http://YOUR_IP:5000
"""

import secrets

from flask import Flask, request, jsonify, Response
from flask_socketio import SocketIO
from datetime import datetime

app = Flask(__name__)
app.config['SECRET_KEY'] = secrets.token_hex(32)
socketio = SocketIO(app, cors_allowed_origins="*")

logs = []

# ================================================================
# DASHBOARD HTML (embedded, no separate files needed)
# ================================================================
DASHBOARD = """
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>MouseJack Scanner</title>
<script src="https://cdnjs.cloudflare.com/ajax/libs/socket.io/4.4.1/socket.io.min.js"></script>
<script>
// Polyfill crypto.randomUUID for plain HTTP contexts (Socket.IO 4.x uses it for session IDs)
if (typeof crypto !== 'undefined' && typeof crypto.randomUUID === 'undefined') {
  crypto.randomUUID = function() {
    return ([1e7]+-1e3+-4e3+-8e3+-1e11).replace(/[018]/g, c =>
      (c ^ (crypto.getRandomValues(new Uint8Array(1))[0] & (15 >> (c / 4)))).toString(16)
    );
  };
}
</script>
<style>
  * { box-sizing: border-box; margin: 0; padding: 0; }
  body {
    background: #0d1117; color: #c9d1d9;
    font-family: 'Courier New', monospace;
    padding: 24px;
  }
  h1 { color: #58a6ff; font-size: 20px; border-bottom: 1px solid #21262d; padding-bottom: 12px; margin-bottom: 20px; }
  .stats {
    display: grid;
    grid-template-columns: repeat(4, 1fr);
    gap: 12px;
    margin-bottom: 20px;
  }
  .stat {
    background: #161b22; border: 1px solid #30363d;
    border-radius: 8px; padding: 14px;
  }
  .stat .label { font-size: 11px; color: #8b949e; letter-spacing: 1px; text-transform: uppercase; }
  .stat .val   { font-size: 28px; font-weight: bold; color: #58a6ff; margin-top: 4px; }
  .stat .val.addr { font-size: 16px; color: #d29922; word-break: break-all; }
  #esp-status.online  { color: #3fb950; }
  #esp-status.offline { color: #f85149; }

  .panel {
    background: #161b22; border: 1px solid #30363d;
    border-radius: 8px; padding: 16px; margin-bottom: 16px;
  }
  .panel h2 { font-size: 14px; color: #8b949e; margin-bottom: 12px; letter-spacing: 1px; text-transform: uppercase; }

  #log-box {
    height: 460px; overflow-y: auto;
    font-size: 12px; line-height: 1.6;
  }
  .log-row { border-bottom: 1px solid #21262d; padding: 5px 0; word-break: break-all; }
  .ts   { color: #8b949e; margin-right: 8px; }
  .badge {
    display: inline-block; padding: 1px 7px; border-radius: 4px;
    font-size: 10px; font-weight: bold; margin-right: 8px;
    vertical-align: middle;
  }
  .SNIFF  { background: #1f6feb; }
  .SCAN   { background: #8957e5; }
  .INFO   { background: #238636; }

  .row { display: flex; gap: 10px; align-items: center; }
  button {
    background: #1f6feb; color: #fff; border: none;
    padding: 8px 18px; border-radius: 6px; cursor: pointer;
    font-family: inherit; font-size: 13px;
  }
  button:hover { background: #388bfd; }
  button.danger { background: #da3633; }
  button.danger:hover { background: #f85149; }

  .pulse {
    display: inline-block; width: 8px; height: 8px;
    background: #3fb950; border-radius: 50%; margin-right: 8px;
    animation: blink 1.2s infinite;
  }
  @keyframes blink { 0%,100%{opacity:1} 50%{opacity:.2} }

  .hint { font-size: 11px; color: #8b949e; margin-top: 8px; }
</style>
</head>
<body>

<h1><span class="pulse"></span>MouseJack Scanner — Live Dashboard</h1>

<div class="stats">
  <div class="stat">
    <div class="label">Packets Captured</div>
    <div class="val" id="cnt-pkt">0</div>
  </div>
  <div class="stat">
    <div class="label">Devices Seen</div>
    <div class="val" id="cnt-dev">0</div>
  </div>
  <div class="stat">
    <div class="label">Target Locked</div>
    <div class="val addr" id="target">—</div>
  </div>
  <div class="stat">
    <div class="label">ESP32 Status</div>
    <div class="val online" id="esp-status">WAITING</div>
  </div>
</div>

<div class="panel">
  <h2>Live RF Traffic</h2>
  <div class="row" style="margin-bottom:12px;">
    <button class="danger" onclick="clearLogs()">Clear</button>
    <span class="hint">Passive capture only. Move the target mouse to generate traffic during a scan.</span>
  </div>
  <div id="log-box">
    <div class="log-row" style="color:#8b949e; text-align:center; padding:40px 0;">
      Waiting for packets from ESP32...
    </div>
  </div>
</div>

<script>
const sock = io();
let cntPkt = 0, cntDev = 0;
const devices = new Set();
let lastSeen = 0;

sock.on('connect', () => console.log('Dashboard connected'));

sock.on('new_log', d => {
  if (d.type === 'HB') return;   // keep-alive only — don't clutter the log
  const box = document.getElementById('log-box');

  // Remove placeholder
  if (box.querySelector('[style*="Waiting"]')) box.innerHTML = '';

  const row = document.createElement('div');
  row.className = 'log-row';
  row.innerHTML = `<span class="ts">${d.time}</span><span class="badge ${d.type}">${d.type}</span>${escHtml(d.data)}`;
  box.appendChild(row);
  box.scrollTop = box.scrollHeight;

  if (d.type === 'SNIFF') {
    // Each SNIFF message is a batch of many packets — count every ADDR line
    const addrs = [...d.data.matchAll(/ADDR:([0-9a-f:]+)/gi)];
    cntPkt += addrs.length || 1;
    document.getElementById('cnt-pkt').textContent = cntPkt;
    addrs.forEach(mm => devices.add(mm[1]));
    document.getElementById('cnt-dev').textContent = devices.size;
  } else if (d.type === 'INFO') {
    // Show the locked target address when the scanner reports one
    const m = d.data.match(/ADDR_LOCKED\\s+([0-9a-f:]+)/i);
    if (m) document.getElementById('target').textContent = m[1];
  }
});

sock.on('heartbeat', () => {
  lastSeen = Date.now();
  const el = document.getElementById('esp-status');
  el.textContent = 'ONLINE';
  el.className = 'val online';
});

// Offline detection
setInterval(() => {
  if (lastSeen > 0 && Date.now() - lastSeen > 10000) {
    const el = document.getElementById('esp-status');
    el.textContent = 'OFFLINE';
    el.className = 'val offline';
  }
}, 3000);

function clearLogs() {
  document.getElementById('log-box').innerHTML =
    '<div class="log-row" style="color:#8b949e;text-align:center;padding:40px 0;">Logs cleared.</div>';
  cntPkt = cntDev = 0;
  ['cnt-pkt','cnt-dev'].forEach(id => document.getElementById(id).textContent = '0');
  document.getElementById('target').textContent = '—';
  devices.clear();
}

function escHtml(s) {
  return s.replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;');
}
</script>
</body>
</html>
"""

# ================================================================
# ROUTES
# ================================================================

@app.route('/')
def dashboard():
    return Response(DASHBOARD, mimetype='text/html; charset=utf-8')

@app.route('/log', methods=['POST'])
def receive_log():
    global logs
    data = request.get_json(silent=True, force=True)
    if not data:
        raw = request.get_data(as_text=True)[:300]
        print(f"[400] BAD JSON — raw body: {raw!r}")
        return jsonify({'error': 'no json'}), 400

    ts   = datetime.now().strftime('%H:%M:%S')
    typ  = data.get('type', 'INFO')
    body = data.get('data', '')

    entry = {'time': ts, 'type': typ, 'data': body}
    logs.append(entry)
    if len(logs) > 2000:
        logs = logs[-2000:]

    socketio.emit('new_log', entry)
    socketio.emit('heartbeat')

    # Truncate for console readability (skip heartbeat spam)
    if typ != 'HB':
        preview = body[:120].replace('\n', ' | ')
        print(f"[{ts}] [{typ:6s}] {preview}")
    return jsonify({'status': 'ok'})

@app.route('/status', methods=['GET'])
def status():
    return jsonify({'log_count': len(logs)})

# ================================================================
# MAIN
# ================================================================
if __name__ == '__main__':
    import socket
    hostname = socket.gethostname()
    local_ip = socket.gethostbyname(hostname)
    print("=" * 50)
    print("MouseJack Scanner — Server")
    print(f"Dashboard: http://{local_ip}:5000")
    print(f"ESP32 URL: http://{local_ip}:5000/log")
    print("=" * 50)
    socketio.run(app, host='0.0.0.0', port=5000, debug=False)
