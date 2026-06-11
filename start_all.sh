#!/bin/bash
# ============================================================
# FinSecure GNS3 Apps — Start All Services
# Run this on APP-SRV (10.20.0.10, VLAN 70)
# ============================================================
set -e

APP_DIR="/home/ubuntu/banking"
LOG_DIR="/var/log/banking"

echo "============================================================"
echo " FinSecure Banking Apps — Startup Script"
echo "============================================================"

# 1. Create log directory
echo "[1/5] Creating log directory..."
sudo mkdir -p "$LOG_DIR"
sudo chmod 777 "$LOG_DIR"

# 2. Install Flask if not present
echo "[2/5] Checking Flask installation..."
if ! python3 -c "import flask" 2>/dev/null; then
    echo "  Flask not found — installing..."
    pip3 install flask --break-system-packages
else
    echo "  Flask already installed."
fi

# 3. Create app directory
echo "[3/5] Setting up app directory at $APP_DIR..."
mkdir -p "$APP_DIR"
cp bank_app.py atm_app.py iot_app.py "$APP_DIR/" 2>/dev/null || \
  echo "  Note: Copy apps to $APP_DIR if not already there."

cd "$APP_DIR"

# 4. Kill any existing instances
echo "[4/5] Stopping any existing app processes..."
pkill -f bank_app.py 2>/dev/null && echo "  Stopped bank_app" || true
pkill -f atm_app.py  2>/dev/null && echo "  Stopped atm_app"  || true
pkill -f iot_app.py  2>/dev/null && echo "  Stopped iot_app"  || true
sleep 1

# 5. Start all three apps in background
echo "[5/5] Starting all apps..."
nohup python3 bank_app.py > "$LOG_DIR/bank_stdout.log" 2>&1 &
echo "  bank_app.py  started (PID $!) — port 5000"

nohup python3 atm_app.py  > "$LOG_DIR/atm_stdout.log"  2>&1 &
echo "  atm_app.py   started (PID $!) — port 8080"

nohup python3 iot_app.py  > "$LOG_DIR/iot_stdout.log"  2>&1 &
echo "  iot_app.py   started (PID $!) — port 8081"

sleep 2

# Health check
echo ""
echo "============================================================"
echo " Health Checks"
echo "============================================================"
curl -s http://127.0.0.1:5000/health  && echo "" || echo "  bank_app: NOT RESPONDING"
curl -s http://127.0.0.1:8080/status  && echo "" || echo "  atm_app:  NOT RESPONDING"
curl -s http://127.0.0.1:8081/health  && echo "" || echo "  iot_app:  NOT RESPONDING"

echo ""
echo "============================================================"
echo " All apps running. Access points:"
echo "  Banking:  http://10.20.0.10:5000  (via DMZ: http://172.16.50.10/)"
echo "  ATM:      http://10.20.0.10:8080"
echo "  IoT:      http://10.20.0.10:8081"
echo ""
echo " Log files:"
echo "  $LOG_DIR/bank.log"
echo "  $LOG_DIR/atm.log"
echo "  $LOG_DIR/iot.log"
echo "============================================================"
