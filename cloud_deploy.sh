#!/bin/bash
set -e

echo "==========================================="
echo " Deploying NeuroGuard Kernel Driver"
echo "==========================================="

echo "[+] Installing build dependencies..."
sudo apt-get update
sudo apt-get install -y build-essential linux-headers-$(uname -r)

echo "[+] Building NeuroGuard kernel module and tools..."
make clean
make
make tools
make tests

echo "[+] Inserting NeuroGuard module into the kernel..."
# Remove it if already loaded
sudo rmmod neuroguard 2>/dev/null || true
sudo insmod neuroguard.ko

echo "[+] Starting the live anomaly demo!"
echo "-------------------------------------------"
echo "We will run the neuroguard monitor in the background,"
echo "and then run the memory bomb to trigger an anomaly."
echo "-------------------------------------------"

# Ensure the executables are available
chmod +x tools/neuroguard-ctl
chmod +x tests/test_anomaly

# Start the monitor in background
sudo ./tools/neuroguard-ctl monitor &
MONITOR_PID=$!

sleep 2

echo "[+] Running the memory bomb..."
./tests/test_anomaly &
BOMB_PID=$!

sudo ./tools/neuroguard-ctl attach "$BOMB_PID"
sudo ./tools/neuroguard-ctl action "$BOMB_PID" 2

echo "[+] Waiting for anomaly to be detected and process to be killed..."
sleep 10

kill $MONITOR_PID 2>/dev/null || true
kill $BOMB_PID 2>/dev/null || true

echo "-------------------------------------------"
echo "Demo complete! Check the output above to see NeuroGuard catching the anomaly."
echo "To clean up, run: sudo rmmod neuroguard"
