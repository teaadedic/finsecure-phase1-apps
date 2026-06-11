"""
FinSecure Banking App - GNS3 Production Version with Wazuh/SIEM Logging
=========================================================================
Deploy on APP-SRV (10.20.0.10, VLAN 70)

Features:
  - Login / Logout with session management
  - Account dashboard with balance
  - Fund transfers (logged as security events)
  - Failed login attempt tracking (triggers SIEM alert after 3 failures)
  - Structured JSON logging to /var/log/banking/bank.log
  - Wazuh-compatible log format

Install & Run:
  sudo mkdir -p /var/log/banking
  pip3 install flask --break-system-packages
  python3 bank_app.py

Ports: 5000 (accessed via DMZ Nginx proxy at 172.16.50.10)
"""

from flask import Flask, request, session, redirect, url_for, render_template_string
import json
import os
import datetime
import logging

# ──────────────────────────────────────────────
# Logging setup — writes JSON lines to file
# ──────────────────────────────────────────────
LOG_DIR = "/var/log/banking"
LOG_FILE = os.path.join(LOG_DIR, "bank.log")
os.makedirs(LOG_DIR, exist_ok=True)

file_handler = logging.FileHandler(LOG_FILE)
file_handler.setLevel(logging.DEBUG)
logger = logging.getLogger("finsecure.bank")
logger.setLevel(logging.DEBUG)
logger.addHandler(file_handler)
# Also log to console so GNS3 terminal shows activity
console_handler = logging.StreamHandler()
logger.addHandler(console_handler)

def log_event(event_type, severity, user, action, result, details="", src_ip=None):
    """Emit a structured JSON log line — Wazuh reads these via localfile config."""
    if src_ip is None:
        try:
            src_ip = request.remote_addr
        except Exception:
            src_ip = "unknown"
    record = {
        "timestamp": datetime.datetime.utcnow().isoformat() + "Z",
        "app": "finsecure-bank",
        "server": "APP-SRV",
        "vlan": 70,
        "src_ip": src_ip,
        "event_type": event_type,
        "severity": severity,
        "user": user,
        "action": action,
        "result": result,
        "details": details
    }
    logger.info(json.dumps(record))

# ──────────────────────────────────────────────
# Demo user database (in-memory)
# ──────────────────────────────────────────────
USERS = {
    "alice": {
        "password": "alice123",
        "full_name": "Alice Johnson",
        "account": "BA39 1990 0123 4567 8910",
        "balance": 12450.00,
        "transactions": [
            {"date": "01.06.2026", "desc": "Salary",          "amount": +2500.00},
            {"date": "31.05.2026", "desc": "Utilities",        "amount": -120.00},
            {"date": "30.05.2026", "desc": "Supermarket",      "amount": -67.50},
            {"date": "28.05.2026", "desc": "Online Transfer",  "amount": -450.00},
            {"date": "25.05.2026", "desc": "Refund",           "amount": +30.00},
        ]
    },
    "bob": {
        "password": "bob123",
        "full_name": "Bob Smith",
        "account": "BA39 2200 9876 5432 1099",
        "balance": 3820.50,
        "transactions": [
            {"date": "02.06.2026", "desc": "Salary",          "amount": +1800.00},
            {"date": "01.06.2026", "desc": "Rent",             "amount": -600.00},
            {"date": "29.05.2026", "desc": "Groceries",        "amount": -85.20},
        ]
    }
}

# Track failed logins per IP for brute-force detection
failed_attempts = {}

app = Flask(__name__)
app.secret_key = "finsecure-demo-secret-2026"

# ──────────────────────────────────────────────
# HTML templates
# ──────────────────────────────────────────────
BASE_STYLE = """
<style>
  *{box-sizing:border-box}
  body{font-family:Arial,sans-serif;background:#0a1628;color:#fff;margin:0}
  .header{background:#1a3a6b;padding:16px 40px;display:flex;align-items:center;justify-content:space-between}
  .header h1{color:#f0b429;margin:0;font-size:1.3em}
  .header-right{display:flex;align-items:center;gap:12px;font-size:13px}
  .badge{background:#28a745;padding:3px 10px;border-radius:12px;font-size:11px}
  .badge-warn{background:#dc3545;padding:3px 10px;border-radius:12px;font-size:11px}
  .container{max-width:900px;margin:40px auto;padding:0 20px}
  .card{background:#1a2744;border-radius:10px;padding:25px;margin:15px 0}
  .balance{font-size:2.2em;color:#f0b429;font-weight:bold}
  .btn{background:#1a3a6b;color:#fff;border:none;padding:10px 22px;border-radius:5px;cursor:pointer;margin:5px;font-size:14px;text-decoration:none;display:inline-block}
  .btn:hover{background:#2a4a7b}
  .btn-danger{background:#7b1a1a}
  .btn-danger:hover{background:#9b2222}
  table{width:100%;border-collapse:collapse;margin-top:10px}
  th{color:#aaa;text-align:left;padding:8px;border-bottom:1px solid #2a3a5b}
  td{padding:8px;border-top:1px solid #2a3a5b}
  .credit{color:#28a745}
  .debit{color:#dc3545}
  .form-group{margin-bottom:14px}
  label{display:block;margin-bottom:4px;color:#aaa;font-size:13px}
  input[type=text],input[type=password],input[type=number],select{
    width:100%;padding:9px 12px;background:#0e1a2e;border:1px solid #2a3a5b;
    border-radius:5px;color:#fff;font-size:14px}
  .alert{padding:12px 18px;border-radius:6px;margin-bottom:15px;font-size:14px}
  .alert-danger{background:#3b0e0e;border:1px solid #7b1a1a;color:#ff6b6b}
  .alert-success{background:#0e3b1a;border:1px solid #1a7b3a;color:#6bff8e}
  .server-tag{font-size:10px;color:#555;text-align:center;margin-top:8px}
</style>
"""

LOGIN_HTML = BASE_STYLE + """
<div class="header">
  <h1>FinSecure Bank</h1>
  <span class="badge">SECURE CONNECTION</span>
</div>
<div class="container" style="max-width:400px">
  <div class="card">
    <h2 style="margin-top:0;color:#f0b429">Online Banking Login</h2>
    {% if error %}<div class="alert alert-danger">{{ error }}</div>{% endif %}
    {% if warning %}<div class="alert alert-danger">⚠ {{ warning }}</div>{% endif %}
    <form method="POST">
      <div class="form-group">
        <label>Username</label>
        <input type="text" name="username" placeholder="Enter username" autocomplete="off" required>
      </div>
      <div class="form-group">
        <label>Password</label>
        <input type="password" name="password" placeholder="Enter password" required>
      </div>
      <button type="submit" class="btn" style="width:100%;margin:0">Login</button>
    </form>
    <p style="font-size:12px;color:#555;margin-top:14px">
      Demo accounts: alice / alice123 &nbsp;|&nbsp; bob / bob123
    </p>
  </div>
  <p class="server-tag">APP-SRV 10.20.0.10 | VLAN 70 | Served via DMZ-SRV 172.16.50.10</p>
</div>
"""

DASHBOARD_HTML = BASE_STYLE + """
<div class="header">
  <h1>FinSecure Bank — Online Banking</h1>
  <div class="header-right">
    <span class="badge">LOGGED IN</span>
    <span style="color:#aaa">{{ user.full_name }}</span>
    <a href="/logout" class="btn btn-danger" style="padding:6px 14px;font-size:12px">Logout</a>
  </div>
</div>
<div class="container">
  <div class="card">
    <h2 style="margin-top:0">Welcome, {{ user.full_name }}</h2>
    <p style="color:#aaa;font-size:13px">Account: <strong style="color:#fff">{{ user.account }}</strong></p>
    <p>Available Balance: <span class="balance">EUR {{ "%.2f"|format(user.balance) }}</span></p>
  </div>
  {% if msg %}<div class="alert alert-success">{{ msg }}</div>{% endif %}
  <div class="card">
    <h3 style="margin-top:0">Quick Actions</h3>
    <a href="/transfer" class="btn">Transfer Funds</a>
    <a href="/dashboard" class="btn">Refresh Balance</a>
    <a href="/logout" class="btn btn-danger">Logout</a>
  </div>
  <div class="card">
    <h3 style="margin-top:0">Recent Transactions</h3>
    <table>
      <tr><th>Date</th><th>Description</th><th>Amount (EUR)</th></tr>
      {% for tx in user.transactions %}
      <tr>
        <td>{{ tx.date }}</td>
        <td>{{ tx.desc }}</td>
        <td class="{{ 'credit' if tx.amount > 0 else 'debit' }}">
          {{ '+' if tx.amount > 0 else '' }}{{ "%.2f"|format(tx.amount) }}
        </td>
      </tr>
      {% endfor %}
    </table>
  </div>
  <p class="server-tag">APP-SRV 10.20.0.10 | VLAN 70 | Logged in as {{ session_user }}</p>
</div>
"""

TRANSFER_HTML = BASE_STYLE + """
<div class="header">
  <h1>FinSecure Bank — Fund Transfer</h1>
  <div class="header-right">
    <span class="badge">SECURE</span>
    <a href="/dashboard" class="btn" style="padding:6px 14px;font-size:12px">Back</a>
  </div>
</div>
<div class="container" style="max-width:500px">
  {% if msg %}<div class="alert alert-success">{{ msg }}</div>{% endif %}
  {% if error %}<div class="alert alert-danger">{{ error }}</div>{% endif %}
  <div class="card">
    <h3 style="margin-top:0">Transfer Funds</h3>
    <p style="color:#aaa;font-size:13px">Your balance: <strong style="color:#f0b429">EUR {{ "%.2f"|format(balance) }}</strong></p>
    <form method="POST">
      <div class="form-group">
        <label>Recipient Account</label>
        <input type="text" name="recipient" placeholder="e.g. BA39 2200 9876 5432 1099" required>
      </div>
      <div class="form-group">
        <label>Amount (EUR)</label>
        <input type="number" name="amount" min="1" max="99999" step="0.01" placeholder="0.00" required>
      </div>
      <div class="form-group">
        <label>Description</label>
        <input type="text" name="description" placeholder="Payment description" required>
      </div>
      <button type="submit" class="btn" style="width:100%;margin:0">Confirm Transfer</button>
    </form>
  </div>
</div>
"""

# ──────────────────────────────────────────────
# Routes
# ──────────────────────────────────────────────
@app.route("/", methods=["GET"])
def index():
    if "username" in session:
        return redirect(url_for("dashboard"))
    return redirect(url_for("login"))

@app.route("/login", methods=["GET", "POST"])
def login():
    error = None
    warning = None
    src_ip = request.remote_addr

    if request.method == "POST":
        username = request.form.get("username", "").strip().lower()
        password = request.form.get("password", "")

        # Track failed attempts per IP
        attempts = failed_attempts.get(src_ip, 0)

        if username in USERS and USERS[username]["password"] == password:
            session["username"] = username
            failed_attempts[src_ip] = 0
            log_event("authentication", "INFO", username, "login", "success",
                      f"User logged in successfully from {src_ip}")
            return redirect(url_for("dashboard"))
        else:
            failed_attempts[src_ip] = attempts + 1
            new_attempts = failed_attempts[src_ip]

            severity = "WARNING" if new_attempts >= 3 else "INFO"
            log_event("authentication", severity, username, "login", "failure",
                      f"Failed login attempt #{new_attempts} for user '{username}' from {src_ip}")

            if new_attempts >= 3:
                warning = f"Multiple failed attempts detected ({new_attempts}). Account may be locked."
                log_event("security_alert", "CRITICAL", username, "brute_force_detected", "alert",
                          f"Brute-force threshold exceeded: {new_attempts} attempts from {src_ip}")
            error = "Invalid username or password."

    return render_template_string(LOGIN_HTML, error=error, warning=warning)

@app.route("/logout")
def logout():
    user = session.get("username", "unknown")
    log_event("authentication", "INFO", user, "logout", "success",
              f"User '{user}' logged out")
    session.clear()
    return redirect(url_for("login"))

@app.route("/dashboard")
def dashboard():
    if "username" not in session:
        return redirect(url_for("login"))
    username = session["username"]
    user = USERS[username]
    log_event("access", "INFO", username, "view_dashboard", "success",
              f"User '{username}' accessed account dashboard")
    return render_template_string(DASHBOARD_HTML, user=user, session_user=username, msg=None)

@app.route("/transfer", methods=["GET", "POST"])
def transfer():
    if "username" not in session:
        return redirect(url_for("login"))
    username = session["username"]
    user = USERS[username]
    msg = None
    error = None

    if request.method == "POST":
        recipient = request.form.get("recipient", "").strip()
        description = request.form.get("description", "").strip()
        try:
            amount = float(request.form.get("amount", 0))
        except ValueError:
            amount = 0

        if amount <= 0:
            error = "Invalid amount."
            log_event("transaction", "WARNING", username, "transfer_attempt", "rejected",
                      f"Invalid amount {amount} to {recipient}")
        elif amount > user["balance"]:
            error = f"Insufficient funds. Balance: EUR {user['balance']:.2f}"
            log_event("transaction", "WARNING", username, "transfer_attempt", "rejected",
                      f"Insufficient funds: requested EUR {amount:.2f}, balance EUR {user['balance']:.2f}")
        else:
            user["balance"] -= amount
            import datetime as dt
            today = dt.date.today().strftime("%d.%m.%Y")
            user["transactions"].insert(0, {
                "date": today,
                "desc": f"Transfer to {recipient}: {description}",
                "amount": -amount
            })
            msg = f"Transfer of EUR {amount:.2f} to {recipient} completed successfully."
            log_event("transaction", "INFO", username, "transfer", "success",
                      f"Transfer EUR {amount:.2f} to account '{recipient}' | desc: '{description}'")

    return render_template_string(TRANSFER_HTML, balance=user["balance"], msg=msg, error=error)

@app.route("/health")
def health():
    log_event("health_check", "DEBUG", "system", "health_check", "ok", "Health endpoint polled")
    return {"status": "ok", "service": "finsecure-bank", "server": "APP-SRV",
            "vlan": 70, "ip": "10.20.0.10", "port": 5000, "log_file": LOG_FILE}

# ──────────────────────────────────────────────
# Start
# ──────────────────────────────────────────────
if __name__ == "__main__":
    log_event("system", "INFO", "system", "startup", "ok",
              "FinSecure Banking App started on 0.0.0.0:5000", src_ip="localhost")
    print("=" * 60)
    print("FinSecure Banking App  —  GNS3 Production + SIEM Logging")
    print("Listening  : http://0.0.0.0:5000")
    print("Via DMZ    : http://172.16.50.10/")
    print("Log file   : " + LOG_FILE)
    print("Demo users : alice/alice123  |  bob/bob123")
    print("=" * 60)
    app.run(host="0.0.0.0", port=5000, debug=False)
