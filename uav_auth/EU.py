import time, json
from pathlib import Path
from common import *
import sys, os

os.makedirs("logs", exist_ok=True)
log_path = f"logs/{__file__.split(os.sep)[-1].replace('.py', '.log')}"
sys.stdout = open(log_path, "w", buffering=1)
sys.stderr = sys.stdout
print(f"[LOGGING] Output redirected to {log_path}")

GCS_ADDR = ('127.0.0.1', 8002)
PORT = 8001

print("[EU] Starting External User Node...")
log_memory_usage("EU Start")

# Wait until GCS publishes its public key
while not Path("gcs_pub.pem").exists():
    print("[*] Waiting for gcs_pub.pem ...")
    time.sleep(0.2)

GCS_pub_str = Path("gcs_pub.pem").read_text()
Pub_GCS = deserialize_pubkey(GCS_pub_str)

# ---------------- Step 1: EU keypair generation ----------------
Pri_EU, Pub_EU = generate_ecc_keypair()
Pub_EU_str = serialize_pubkey(Pub_EU)

OID_EU = 'EU001'
OID_GCS = 'GCS001'
OID_UAV = 'UAV001'

# ---------------- Step 2: Shared key derivation ----------------
K_EU = derive_shared_key(Pri_EU, Pub_GCS)
TS1 = str(time.time())
EU3 = hash_data(OID_EU, OID_GCS, OID_UAV, K_EU, TS1)

M1 = {
    'OID_EU': OID_EU,
    'OID_GCS': OID_GCS,
    'OID_UAV': OID_UAV,
    'Pub_EU': Pub_EU_str,
    'TS1': TS1,
    'EU3': EU3
}

print("[+] Sending M1 to GCS")
udp_send(json.dumps(M1), GCS_ADDR)
log_memory_usage("EU After M1")

# ---------------- Step 3: Wait for M3 from UAV ----------------
data, addr = udp_listen(PORT)
print(f"[UDP] EU received {len(data)} bytes from {addr}")
log_memory_usage("EU After Receive")

# ---------------- Step 4: Decrypt and verify M3 ----------------
start = time.time()
M3 = sygncrypt_decrypt(data, K_EU)
end = time.time()
print(f"[Analysis] M3 decryption+parse time: {(end - start)*1000:.3f} ms")

if not M3:
    print("[-] M3 decryption failed or integrity check failed.")
else:
    print("\n[+] EU received M3:", M3)
    R2_star = xor_hex(M3['U1'], hash_data(OID_UAV, M3['TS3']))
    Sess_Key_calc = hash_data(OID_UAV, OID_GCS, hash_data(OID_EU), M3['TS3'], R2_star)
    AUTN_calc = hash_data(Sess_Key_calc, M3['TS3'])
    if AUTN_calc == M3['AUTN']:
        print("[+] Mutual Authentication Success. Session Key:", Sess_Key_calc)
    else:
        print("[-] Authentication failed (AUTN mismatch).")

log_memory_usage("EU End")
print("[EU] Execution completed.")
