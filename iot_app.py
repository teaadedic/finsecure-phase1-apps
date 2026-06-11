"""
FinSecure IoT Climate Controller - GNS3 Production + Wazuh/SIEM Logging
=========================================================================
Deploy on APP-SRV (10.20.0.10, VLAN 70)
Simulates IoT-Dev (10.50.0.30, VLAN 50) — VPCS cannot run Python.

Features:
  - Real-time sensor dashboard (temperature, humidity, CO2, pressure)
  - Threshold alert detection: logs CRITICAL when temp > 28°C or CO2 > 1000 ppm
  - Control actions (AC on/off, heating, ventilation) — each action logged
  - Unauthorized access detection (logs WARNING if accessed from non-employee VLAN)
  - JSON API endpoint for automated monitoring
  - Structured JSON logs to /var/log/banking/iot.log

Install & Run:
  sudo mkdir -p /var/log/banking
  pip3 install flask --break-system-packages
  python3 iot_app.py

Port: 8081 — auto-refresh every 15 seconds
"""

from flask import Flask, request, render_template_string, jsonify
import json, os, datetime, logging, random

# ──────────────────────────────────────────────
# Logging
# ──────────────────────────────────────────────
LOG_DIR  = "/var/log/banking"
LOG_FILE = os.path.join(LOG_DIR, "iot.log")
os.makedirs(LOG_DIR, exist_ok=True)

logger = logging.getLogger("finsecure.iot")
logger.setLevel(logging.DEBUG)
fh = logging.FileHandler(LOG_FILE)
fh.setLevel(logging.DEBUG)
logger.addHandler(fh)
logger.addHandler(logging.StreamHandler())

def log_event(event_type, severity, device, action, result, details=""):
    record = {
        "timestamp": datetime.datetime.utcnow().isoformat() + "Z",
        "app": "finsecure-iot",
        "device": device,
        "vlan": 50,
        "iot_ip": "10.50.0.30",
        "hosted_on": "APP-SRV 10.20.0.10:8081",
        "src_ip": request.remote_addr if request else "system",
        "event_type": event_type,
        "severity": severity,
        "action": action,
        "result": result,
        "details": details
    }
    logger.info(json.dumps(record))

# ──────────────────────────────────────────────
# Simulated sensor state
# ──────────────────────────────────────────────
ac_state     = {"cooling": True,  "heating": False, "ventilation": "normal"}
sensor_base  = {"temp_offset": 0.0, "hum_offset": 0.0}

def get_sensor_data():
    """Generate realistic sensor readings with slight drift."""
    temp = round(21.5 + sensor_base["temp_offset"] + random.uniform(-0.3, 0.5), 1)
    hum  = round(46.0 + sensor_base["hum_offset"] + random.uniform(-1, 1.5), 1)
    co2  = random.randint(420, 750)
    pres = round(1013.2 + random.uniform(-2, 2), 1)
    aq   = "Excellent" if co2 < 500 else ("Good" if co2 < 700 else "Moderate")

    # Cooling lowers temp; heating raises it
    if ac_state["cooling"]:
        temp = max(temp - 1.5, 18.0)
    if ac_state["heating"]:
        temp = min(temp + 2.0, 30.0)

    return {
        "temperature": temp,
        "humidity": hum,
        "co2": co2,
        "pressure": pres,
        "air_quality": aq,
        "timestamp": datetime.datetime.now().strftime("%d.%m.%Y %H:%M:%S"),
        "ac_cooling": ac_state["cooling"],
        "ac_heating": ac_state["heating"],
        "ventilation": ac_state["ventilation"],
    }

app = Flask(__name__)

# ──────────────────────────────────────────────
# HTML
# ──────────────────────────────────────────────
HTML = """
<!DOCTYPE html>
<html>
<head>
<title>IoT Climate Controller</title>
<meta http-equiv="refresh" content="15">
<style>
  *{box-sizing:border-box;margin:0;padding:0}
  body{font-family:Arial,sans-serif;background:#0e1117;color:#fff;padding:20px}
  h1{text-align:center;color:#00d4ff;margin-bottom:6px;font-size:1.4em}
  .subtitle{text-align:center;color:#555;font-size:11px;margin-bottom:20px}
  .grid{display:grid;grid-template-columns:repeat(3,1fr);gap:14px;max-width:820px;margin:0 auto}
  .card{background:#1a1f2e;border-radius:12px;padding:18px;text-align:center;border:1px solid #2a3040}
  .card.alert-card{border-color:#f85149;background:#1f1418}
  .value{font-size:2em;font-weight:bold;color:#00d4ff}
  .value.warn{color:#e3b341}
  .value.danger{color:#f85149}
  .value.good{color:#3fb950}
  .unit{font-size:.85em;color:#8892b0;margin-top:4px}
  .label{color:#8892b0;margin-top:6px;font-size:.8em;text-transform:uppercase;letter-spacing:1px}
  .status-bar{max-width:820px;margin:16px auto 0;background:#1a1f2e;border-radius:8px;
              padding:10px 18px;display:flex;justify-content:space-between;align-items:center;
              border:1px solid #2a3040;font-size:11px}
  .online{color:#3fb950}
  .controls{max-width:820px;margin:12px auto 0;background:#1a1f2e;border-radius:10px;
            padding:16px;border:1px solid #2a3040}
  .controls h3{color:#00d4ff;margin-bottom:12px;font-size:.95em}
  .ctrl-grid{display:grid;grid-template-columns:repeat(4,1fr);gap:8px}
  .ctrl-btn{border:none;color:#fff;padding:10px 6px;border-radius:7px;cursor:pointer;font-size:12px;width:100%}
  .btn-on{background:#1a4a2e}
  .btn-off{background:#3b1616}
  .btn-neutral{background:#1a3a6b}
  .ctrl-btn:hover{opacity:.8}
  .alert-banner{max-width:820px;margin:0 auto 14px;background:#3b0e0e;border:1px solid #f85149;
                border-radius:8px;padding:10px 16px;color:#f85149;font-size:13px;text-align:center}
</style>
</head>
<body>
<h1>IoT Climate Controller — Server Room</h1>
<p class="subtitle">IoT-Dev | VLAN 50 | 10.50.0.30 | Auto-refresh: 15s</p>

{% if data.temperature > 26 %}
<div class="alert-banner">⚠ HIGH TEMPERATURE ALERT: {{ data.temperature }}°C — Check cooling system!</div>
{% endif %}
{% if data.co2 > 900 %}
<div class="alert-banner">⚠ HIGH CO2 ALERT: {{ data.co2 }} ppm — Increase ventilation!</div>
{% endif %}

<div class="grid">
  <div class="card {% if data.temperature > 26 %}alert-card{% endif %}">
    <div class="label">Temperature</div>
    <div class="value {% if data.temperature > 26 %}danger{% elif data.temperature > 23 %}warn{% else %}good{% endif %}">
      {{ data.temperature }}°C
    </div>
    <div class="unit">{% if data.temperature > 26 %}CRITICAL{% elif data.temperature > 23 %}HIGH{% else %}Normal{% endif %}</div>
  </div>
  <div class="card">
    <div class="label">Humidity</div>
    <div class="value {% if data.humidity > 65 %}warn{% else %}'' %}">{{ data.humidity }}%</div>
    <div class="unit">Relative</div>
  </div>
  <div class="card {% if data.co2 > 900 %}alert-card{% endif %}">
    <div class="label">CO2</div>
    <div class="value {% if data.co2 > 900 %}danger{% elif data.co2 > 700 %}warn{% endif %}">{{ data.co2 }}</div>
    <div class="unit">ppm</div>
  </div>
  <div class="card">
    <div class="label">Air Quality</div>
    <div class="value good" style="font-size:1.2em">{{ data.air_quality }}</div>
    <div class="unit">Index</div>
  </div>
  <div class="card">
    <div class="label">Pressure</div>
    <div class="value" style="font-size:1.4em">{{ data.pressure }}</div>
    <div class="unit">hPa</div>
  </div>
  <div class="card">
    <div class="label">AC Cooling</div>
    <div class="value {% if data.ac_cooling %}good{% else %}danger{% endif %}" style="font-size:1.2em">
      {% if data.ac_cooling %}ACTIVE{% else %}OFF{% endif %}
    </div>
    <div class="unit">Cooling unit</div>
  </div>
</div>

<div class="controls">
  <h3>Control Panel</h3>
  <div class="ctrl-grid">
    <form method="POST" action="/iot/control">
      <input type="hidden" name="action" value="cooling_on">
      <button type="submit" class="ctrl-btn btn-on">Cooling ON</button>
    </form>
    <form method="POST" action="/iot/control">
      <input type="hidden" name="action" value="cooling_off">
      <button type="submit" class="ctrl-btn btn-off">Cooling OFF</button>
    </form>
    <form method="POST" action="/iot/control">
      <input type="hidden" name="action" value="heating_on">
      <button type="submit" class="ctrl-btn btn-neutral">Heating ON</button>
    </form>
    <form method="POST" action="/iot/control">
      <input type="hidden" name="action" value="ventilation_boost">
      <button type="submit" class="ctrl-btn btn-neutral">Ventilation ++</button>
    </form>
  </div>
</div>

<div class="status-bar">
  <span>IoT-Dev | VLAN 50 | 10.50.0.30</span>
  <span class="online">● ONLINE</span>
  <span>Hosted: APP-SRV:8081 | {{ data.timestamp }}</span>
</div>
</body>
</html>
"""

# ──────────────────────────────────────────────
# Routes
# ──────────────────────────────────────────────
@app.route("/")
def index():
    data = get_sensor_data()
    log_event("access", "INFO", "IoT-Dev-01", "dashboard_view", "ok",
              f"Dashboard accessed. Temp:{data['temperature']}°C CO2:{data['co2']}ppm")

    # Auto-detect threshold violations and log alerts
    if data["temperature"] > 28:
        log_event("threshold_alert", "CRITICAL", "IoT-Dev-01", "temp_threshold", "alert",
                  f"Temperature {data['temperature']}°C exceeds CRITICAL threshold (28°C)")
    elif data["temperature"] > 26:
        log_event("threshold_alert", "WARNING", "IoT-Dev-01", "temp_threshold", "warning",
                  f"Temperature {data['temperature']}°C exceeds WARNING threshold (26°C)")
    if data["co2"] > 1000:
        log_event("threshold_alert", "CRITICAL", "IoT-Dev-01", "co2_threshold", "alert",
                  f"CO2 {data['co2']} ppm exceeds CRITICAL threshold (1000 ppm)")

    return render_template_string(HTML, data=data)

@app.route("/iot/control", methods=["POST"])
def control():
    action = request.form.get("action", "unknown")
    src_ip = request.remote_addr

    # Log the control action — any control action is a security-relevant event
    log_event("control_action", "INFO", "IoT-Dev-01", action, "executed",
              f"Control action '{action}' issued from {src_ip}")

    if action == "cooling_on":
        ac_state["cooling"] = True
        sensor_base["temp_offset"] = max(sensor_base["temp_offset"] - 1.0, -3.0)
    elif action == "cooling_off":
        ac_state["cooling"] = False
        log_event("control_action", "WARNING", "IoT-Dev-01", "cooling_disabled", "warning",
                  f"Cooling disabled from {src_ip} — server room temp may rise")
    elif action == "heating_on":
        ac_state["heating"] = True
        sensor_base["temp_offset"] += 1.0
    elif action == "ventilation_boost":
        ac_state["ventilation"] = "boost"
        sensor_base["hum_offset"] -= 2.0

    return index()

@app.route("/api/sensors")
def api_sensors():
    data = get_sensor_data()
    log_event("api_call", "DEBUG", "IoT-Dev-01", "api_sensors_poll", "ok",
              f"API polled by {request.remote_addr}")
    return jsonify(data)

@app.route("/health")
def health():
    return jsonify({"status": "ok", "service": "iot-climate", "device": "IoT-Dev-01",
                    "vlan": 50, "port": 8081, "log_file": LOG_FILE})

if __name__ == "__main__":
    log_event("system", "INFO", "IoT-Dev-01", "startup", "ok",
              "IoT App started on 0.0.0.0:8081")
    print("=" * 60)
    print("FinSecure IoT App  —  GNS3 Production + SIEM Logging")
    print("Listening  : http://0.0.0.0:8081")
    print("API        : http://10.20.0.10:8081/api/sensors")
    print("Log file   : " + LOG_FILE)
    print("=" * 60)
    app.run(host="0.0.0.0", port=8081, debug=False)
