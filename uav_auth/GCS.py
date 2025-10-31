import json, time, os, logging
from pathlib import Path
from collections import defaultdict, deque
from common import *

EU_ADDR = ('127.0.0.1', 8001)
UAV_ADDR = ('127.0.0.1', 8003)
PORT = 8002

# -------- Logging setup --------
os.makedirs("logs", exist_ok=True)
logging.basicConfig(filename="logs/GCS.log", level=logging.INFO, format="%(asctime)s %(message)s")

# -------- Replay-protection cache --------
RECENT_TSLEN = 50   # how many timestamps to remember
TAU = 10            # allowed timestamp window (seconds)
recent_ts = defaultdict(lambda: deque(maxlen=RECENT_TSLEN))

def is_replay(oid, ts_str):
    """Detect replay/stale timestamps."""
    try:
        ts = float(ts_str)
    except:
        return True
    now = time.time()
    if abs(now - ts) > TAU:  # stale timestamp
        return True
    if ts_str in recent_ts[oid]:  # duplicate timestamp
        return True
    recent_ts[oid].append(ts_str)
    return False

# -------- GCS key setup --------
Pri_GCS, Pub_GCS = generate_ecc_keypair()
Path("gcs_pub.pem").write_text(serialize_pubkey(Pub_GCS))
print("[+] GCS started on port 8002")
print("[+] GCS public key saved as gcs_pub.pem")
logging.info("GCS started and gcs_pub.pem saved")

# Capture path
capture_file = Path("logs/m1_capture.json")

while True:
    data, addr = udp_listen(PORT)
    try:
        M1 = json.loads(data)
    except Exception as e:
        print("[-] GCS: received invalid JSON")
        logging.info(f"Invalid JSON from {addr}: {e}")
        continue

    oid = M1.get('OID_EU', 'UNKNOWN')
    ts1 = M1.get('TS1', '')
    print(f"\n[+] GCS received M1 from {oid} (TS1={ts1})")

    # ---- Replay detection ----
    if is_replay(oid, ts1):
        print("[-] GCS: Replay or stale timestamp detected — rejecting M1")
        logging.info(f"Replay/stale TS for {oid}: {ts1}")
        continue

    # ---- Verify EU3 ----
    try:
        Pub_EU = deserialize_pubkey(M1['Pub_EU'])
    except Exception as e:
        print("[-] GCS: Invalid EU public key")
        continue
    K_GCS_EU = derive_shared_key(Pri_GCS, Pub_EU)
    calc = hash_data(M1['OID_EU'], M1['OID_GCS'], M1['OID_UAV'], K_GCS_EU, M1['TS1'])
    if calc != M1.get('EU3'):
        print("[-] Invalid EU3 hash — reject")
        logging.info(f"Invalid EU3 from {oid}")
        continue

    print("[+] M1 verified successfully")
    logging.info(f"M1 verified OK from {oid}")

    # ---- Save captured M1 for replay attack ----
    if not capture_file.exists():
        with open(capture_file, "w") as f:
            json.dump(M1, f, indent=2)
        print(f"[+] Saved captured M1 to {capture_file}")
        logging.info(f"Captured M1 saved to {capture_file}")

    # ---- Prepare M2 for UAV ----
    if not Path("uav_pub.pem").exists():
        print("[-] uav_pub.pem not found, retrying...")
        time.sleep(0.5)
        continue
    Pub_UAV = deserialize_pubkey(Path("uav_pub.pem").read_text())
    K_GCS_UAV = derive_shared_key(Pri_GCS, Pub_UAV)

    R1 = os.urandom(32).hex()
    TS2 = str(time.time())
    B1 = xor_hex(hash_data(M1['OID_UAV'], TS2), R1)
    B2 = xor_hex(hash_data(M1['OID_EU']), hash_data(M1['OID_UAV'], M1['OID_GCS'], TS2, R1))
    B3 = hash_data(M1['OID_UAV'], M1['OID_GCS'], hash_data(M1['OID_EU']), TS2, R1)

    M2 = {'B1': B1, 'B2': B2, 'B3': B3, 'TS2': TS2, 'K_EU': K_GCS_EU}
    enc = sygncrypt_encrypt(M2, K_GCS_UAV)
    udp_send(enc, UAV_ADDR)
    print("[+] Sent M2 to UAV")
    logging.info(f"Sent M2 to UAV at {UAV_ADDR}")
