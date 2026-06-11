"""
FinSecure ATM App - GNS3 Production Version with Wazuh/SIEM Logging
=====================================================================
Deploy on APP-SRV (10.20.0.10, VLAN 70)
Simulates ATM-01 (10.50.0.10, VLAN 50) — VPCS cannot run Python.

Features:
  - PIN entry simulation (logs success/failure)
  - Cash withdrawal simulation (logs amount, card, result)
  - Balance inquiry (logged)
  - Card insertion / ejection events
  - Suspicious activity detection (too many wrong PINs → ALERT)
  - Structured JSON logs to /var/log/banking/atm.log

Install & Run:
  sudo mkdir -p /var/log/banking
  pip3 install flask --break-system-packages
  python3 atm_app.py

Port: 8080
"""

from flask import Flask, request, session, render_template_string, jsonify
import json, os, datetime, logging, random

# ──────────────────────────────────────────────
# Logging
# ──────────────────────────────────────────────
LOG_DIR  = "/var/log/banking"
LOG_FILE = os.path.join(LOG_DIR, "atm.log")
os.makedirs(LOG_DIR, exist_ok=True)

logger = logging.getLogger("finsecure.atm")
logger.setLevel(logging.DEBUG)
fh = logging.FileHandler(LOG_FILE)
fh.setLevel(logging.DEBUG)
logger.addHandler(fh)
logger.addHandler(logging.StreamHandler())

def log_event(event_type, severity, card_id, action, result, details=""):
    record = {
        "timestamp": datetime.datetime.utcnow().isoformat() + "Z",
        "app": "finsecure-atm",
        "device": "ATM-01",
        "vlan": 50,
        "atm_ip": "10.50.0.10",
        "hosted_on": "APP-SRV 10.20.0.10:8080",
        "src_ip": request.remote_addr if request else "system",
        "event_type": event_type,
        "severity": severity,
        "card_id": card_id,
        "action": action,
        "result": result,
        "details": details
    }
    logger.info(json.dumps(record))

# ──────────────────────────────────────────────
# Demo card database
# ──────────────────────────────────────────────
CARDS = {
    "4111111111111111": {"pin": "1234", "name": "Alice Johnson", "balance": 12450.00, "daily_limit": 500.00},
    "5500005555555559": {"pin": "5678", "name": "Bob Smith",     "balance": 3820.50, "daily_limit": 300.00},
}

pin_failures = {}   # card_id -> int

app = Flask(__name__)
app.secret_key = "atm-demo-secret-2026"

# ──────────────────────────────────────────────
# HTML
# ──────────────────────────────────────────────
STYLE = """
<style>
  *{box-sizing:border-box;margin:0;padding:0}
  body{background:#1a1a2e;color:#eee;font-family:'Courier New',monospace;
       display:flex;justify-content:center;align-items:center;min-height:100vh}
  .atm{background:#16213e;border:3px solid #0f3460;border-radius:15px;
       padding:28px;width:380px;box-shadow:0 0 40px rgba(15,52,96,.8)}
  .logo{text-align:center;color:#58a6ff;font-size:1.2em;margin-bottom:14px;letter-spacing:2px}
  .screen{background:#0d1117;border:2px solid #30363d;border-radius:8px;
          padding:20px;margin-bottom:18px;min-height:190px}
  .screen h2{color:#58a6ff;text-align:center;margin-bottom:14px;font-size:1em}
  .balance{color:#3fb950;font-size:1.8em;text-align:center;margin:10px 0}
  .info-row{text-align:center;color:#8b949e;font-size:12px;margin:4px 0}
  .btn-grid{display:grid;grid-template-columns:1fr 1fr;gap:10px;margin-bottom:12px}
  .btn{background:#21262d;border:1px solid #30363d;color:#cdd9e5;
       padding:11px;border-radius:6px;cursor:pointer;font-family:inherit;font-size:13px;width:100%}
  .btn:hover{background:#0f3460;border-color:#58a6ff}
  .btn-full{grid-column:span 2}
  .status{color:#3fb950;text-align:center;font-size:11px;margin-top:8px}
  .status-err{color:#f85149}
  .status-warn{color:#e3b341}
  .net-info{text-align:center;color:#333;font-size:10px;margin-top:6px}
  hr{border:none;border-top:1px solid #30363d;margin:10px 0}
  input[type=text],input[type=password],input[type=number]{
    width:100%;padding:8px;background:#0d1117;border:1px solid #30363d;
    color:#fff;border-radius:5px;font-family:inherit;font-size:14px;margin:4px 0}
  .alert{padding:8px;border-radius:4px;margin:8px 0;font-size:12px}
  .alert-err{background:#3b1616;border:1px solid #f85149;color:#f85149}
  .alert-ok{background:#0d2b18;border:1px solid #3fb950;color:#3fb950}
  label{font-size:12px;color:#8b949e;display:block;margin-top:6px}
</style>
"""

HOME_HTML = STYLE + """
<div class="atm">
  <div class="logo">▣ FinSecure ATM ▣</div>
  <div class="screen">
    <h2>WELCOME</h2>
    <p class="info-row">Please insert your card</p>
    <p class="info-row">or enter card number below</p>
    <hr>
    {% if error %}<div class="alert alert-err">{{ error }}</div>{% endif %}
    <form method="POST" action="/atm/card">
      <label>Card Number (16 digits)</label>
      <input type="text" name="card_number" placeholder="4111 1111 1111 1111" maxlength="19" required>
      <button type="submit" class="btn" style="width:100%;margin-top:10px">INSERT CARD</button>
    </form>
    <p class="info-row" style="margin-top:10px;font-size:11px">Demo: 4111111111111111 PIN:1234</p>
  </div>
  <div class="status">ATM-01 | ONLINE | {{ time }}</div>
  <div class="net-info">VLAN 50 | 10.50.0.10 | Hosted: APP-SRV:8080</div>
</div>
"""

PIN_HTML = STYLE + """
<div class="atm">
  <div class="logo">▣ FinSecure ATM ▣</div>
  <div class="screen">
    <h2>CARD ACCEPTED</h2>
    <p class="info-row">Card: **** **** **** {{ card_last4 }}</p>
    <hr>
    {% if error %}<div class="alert alert-err">{{ error }}</div>{% endif %}
    <form method="POST" action="/atm/pin">
      <label>Enter PIN</label>
      <input type="password" name="pin" maxlength="4" placeholder="••••" required>
      <button type="submit" class="btn" style="width:100%;margin-top:10px">CONFIRM PIN</button>
    </form>
  </div>
  <div class="btn-grid">
    <form method="POST" action="/atm/eject" style="grid-column:span 2">
      <button type="submit" class="btn btn-full">EJECT CARD / CANCEL</button>
    </form>
  </div>
  <div class="net-info">VLAN 50 | 10.50.0.10 | Hosted: APP-SRV:8080</div>
</div>
"""

MENU_HTML = STYLE + """
<div class="atm">
  <div class="logo">▣ FinSecure ATM ▣</div>
  <div class="screen">
    <h2>MAIN MENU</h2>
    <p class="info-row">Welcome, {{ name }}</p>
    <p class="balance">EUR {{ "%.2f"|format(balance) }}</p>
    <p class="info-row">Available Balance</p>
    {% if msg %}<div class="alert alert-ok">{{ msg }}</div>{% endif %}
  </div>
  <div class="btn-grid">
    <form method="POST" action="/atm/withdraw">
      <input type="hidden" name="amount" value="50"><button type="submit" class="btn">€ 50</button>
    </form>
    <form method="POST" action="/atm/withdraw">
      <input type="hidden" name="amount" value="100"><button type="submit" class="btn">€ 100</button>
    </form>
    <form method="POST" action="/atm/withdraw">
      <input type="hidden" name="amount" value="200"><button type="submit" class="btn">€ 200</button>
    </form>
    <a href="/atm/balance" style="text-decoration:none"><button class="btn" style="width:100%">BALANCE</button></a>
    <form method="POST" action="/atm/eject" style="grid-column:span 2">
      <button type="submit" class="btn btn-full" style="background:#3b1616">EJECT CARD</button>
    </form>
  </div>
  <div class="net-info">VLAN 50 | 10.50.0.10 | Hosted: APP-SRV:8080</div>
</div>
"""

# ──────────────────────────────────────────────
# Routes
# ──────────────────────────────────────────────
@app.route("/")
def home():
    log_event("access", "INFO", "none", "atm_screen_viewed", "ok", "ATM home screen accessed")
    now = datetime.datetime.now().strftime("%d.%m.%Y %H:%M")
    return render_template_string(HOME_HTML, time=now, error=None)

@app.route("/atm/card", methods=["POST"])
def card_insert():
    raw = request.form.get("card_number", "").replace(" ", "")
    if raw not in CARDS:
        log_event("card_event", "WARNING", raw, "card_insert", "rejected",
                  f"Unknown card number attempted: {raw}")
        now = datetime.datetime.now().strftime("%d.%m.%Y %H:%M")
        return render_template_string(HOME_HTML, time=now, error="Card not recognized. Please try again.")
    session["card_id"] = raw
    log_event("card_event", "INFO", raw, "card_insert", "accepted",
              f"Card inserted: **** **** **** {raw[-4:]}")
    return render_template_string(PIN_HTML, card_last4=raw[-4:], error=None)

@app.route("/atm/pin", methods=["POST"])
def pin_check():
    card_id = session.get("card_id")
    if not card_id:
        return home()
    entered_pin = request.form.get("pin", "")
    card = CARDS.get(card_id, {})
    failures = pin_failures.get(card_id, 0)

    if entered_pin == card.get("pin"):
        pin_failures[card_id] = 0
        session["authenticated"] = True
        log_event("authentication", "INFO", card_id, "pin_verify", "success",
                  f"Correct PIN for card **** {card_id[-4:]}")
        return render_template_string(MENU_HTML,
            name=card["name"], balance=card["balance"], msg=None)
    else:
        pin_failures[card_id] = failures + 1
        new_fail = pin_failures[card_id]
        sev = "CRITICAL" if new_fail >= 3 else "WARNING"
        log_event("authentication", sev, card_id, "pin_verify", "failure",
                  f"Wrong PIN attempt #{new_fail} for card **** {card_id[-4:]}")
        if new_fail >= 3:
            log_event("security_alert", "CRITICAL", card_id, "card_blocked", "alert",
                      f"Card **** {card_id[-4:]} blocked after {new_fail} failed PIN attempts")
            session.clear()
            now = datetime.datetime.now().strftime("%d.%m.%Y %H:%M")
            return render_template_string(HOME_HTML, time=now,
                error="Card blocked after too many wrong PIN attempts. Please contact your bank.")
        return render_template_string(PIN_HTML, card_last4=card_id[-4:],
            error=f"Incorrect PIN. {3 - new_fail} attempt(s) remaining.")

@app.route("/atm/withdraw", methods=["POST"])
def withdraw():
    card_id = session.get("card_id")
    if not card_id or not session.get("authenticated"):
        return home()
    card = CARDS[card_id]
    try:
        amount = float(request.form.get("amount", 0))
    except ValueError:
        amount = 0

    if amount > card["balance"]:
        log_event("transaction", "WARNING", card_id, "withdrawal", "rejected",
                  f"Insufficient funds: requested EUR {amount:.2f}, balance EUR {card['balance']:.2f}")
        return render_template_string(MENU_HTML, name=card["name"], balance=card["balance"],
            msg=f"Insufficient funds for EUR {amount:.2f} withdrawal.")
    if amount > card["daily_limit"]:
        log_event("transaction", "WARNING", card_id, "withdrawal", "rejected",
                  f"Exceeds daily limit: EUR {amount:.2f} > limit EUR {card['daily_limit']:.2f}")
        return render_template_string(MENU_HTML, name=card["name"], balance=card["balance"],
            msg=f"Amount exceeds daily limit of EUR {card['daily_limit']:.2f}.")

    card["balance"] -= amount
    log_event("transaction", "INFO", card_id, "withdrawal", "success",
              f"EUR {amount:.2f} dispensed for card **** {card_id[-4:]}. New balance: EUR {card['balance']:.2f}")
    return render_template_string(MENU_HTML, name=card["name"], balance=card["balance"],
        msg=f"EUR {amount:.2f} dispensed. Please collect your cash.")

@app.route("/atm/balance")
def balance_check():
    card_id = session.get("card_id")
    if not card_id or not session.get("authenticated"):
        return home()
    card = CARDS[card_id]
    log_event("inquiry", "INFO", card_id, "balance_check", "success",
              f"Balance inquiry for card **** {card_id[-4:]}: EUR {card['balance']:.2f}")
    return render_template_string(MENU_HTML, name=card["name"], balance=card["balance"],
        msg=f"Current balance: EUR {card['balance']:.2f}")

@app.route("/atm/eject", methods=["POST"])
def eject():
    card_id = session.get("card_id", "none")
    log_event("card_event", "INFO", card_id, "card_eject", "ok",
              f"Card **** {card_id[-4:] if card_id != 'none' else '????'} ejected by user")
    session.clear()
    return home()

@app.route("/status")
def status():
    return jsonify({
        "atm_id": "ATM-01", "status": "online", "cash_available": 48500,
        "vlan": 50, "atm_ip": "10.50.0.10", "hosted_on": "APP-SRV",
        "port": 8080, "log_file": LOG_FILE
    })

if __name__ == "__main__":
    log_event("system", "INFO", "system", "startup", "ok",
              "ATM App started on 0.0.0.0:8080")
    print("=" * 60)
    print("FinSecure ATM App  —  GNS3 Production + SIEM Logging")
    print("Listening  : http://0.0.0.0:8080")
    print("Log file   : " + LOG_FILE)
    print("Demo cards : 4111111111111111 PIN:1234 | 5500005555555559 PIN:5678")
    print("=" * 60)
    app.run(host="0.0.0.0", port=8080, debug=False)
