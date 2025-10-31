import socket, time, json, os

GCS_ADDR = ('127.0.0.1', 8002)
CAP_PATH = "logs/m1_capture.json"

if not os.path.exists(CAP_PATH):
    print("Captured M1 not found. Run EU once while GCS is running first.")
    raise SystemExit(1)

with open(CAP_PATH, "r") as f:
    payload = f.read()

sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
print("[*] Replaying captured M1 to GCS every 2 seconds (5 times)...")

for i in range(5):
    sock.sendto(payload.encode(), GCS_ADDR)
    print(f"[Replay #{i+1}] Sent captured M1")
    time.sleep(2)

sock.close()
print("[+] Replay test completed.")
