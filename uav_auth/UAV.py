import json, os, time
from pathlib import Path
from common import *
import sys, os

os.makedirs("logs", exist_ok=True)
log_path = f"logs/{__file__.split(os.sep)[-1].replace('.py', '.log')}"
sys.stdout = open(log_path, "w", buffering=1)
sys.stderr = sys.stdout
print(f"[LOGGING] Output redirected to {log_path}")

PORT = 8003
EU_ADDR = ('127.0.0.1', 8001)

OID_UAV = 'UAV001'
OID_GCS = 'GCS001'
OID_EU = 'EU001'

print("[UAV] Starting Unmanned Aerial Vehicle node...")
log_memory_usage("UAV Start")

# ---------------- UAV Key Generation ----------------
Pri_UAV, Pub_UAV = generate_ecc_keypair()
Path("uav_pub.pem").write_text(serialize_pubkey(Pub_UAV))
print("[+] UAV started on port 8003, waiting for incoming packets...")
print("[+] UAV public key saved as uav_pub.pem")
log_memory_usage("UAV After KeyGen")

# ---------------- Wait Loop ----------------
while True:
    data, addr = udp_listen(PORT)
    print(f"[UDP] UAV received {len(data)} bytes from {addr}")
    log_memory_usage("UAV After Receive")

    # Derive GCS-UAV shared key (requires gcs_pub.pem)
    if not Path("gcs_pub.pem").exists():
        print("[-] gcs_pub.pem not found yet. Waiting and retrying...")
        time.sleep(0.5)
        continue

    gcs_pub = deserialize_pubkey(Path("gcs_pub.pem").read_text())

    # Derive shared key (prints ECDH time internally)
    K_GCS_UAV = derive_shared_key(Pri_UAV, gcs_pub)

    # ---------------- Step: Decrypt M2 ----------------
    t_start = time.time()
    M2 = sygncrypt_decrypt(data, K_GCS_UAV)
    t_end = time.time()
    print(f"[Analysis] M2 decryption+parse time: {(t_end - t_start)*1000:.3f} ms")

    if not M2:
        print("[-] Failed to decrypt M2 with K_GCS_UAV. Dumping raw content for debug.")
        try:
            print("Raw data (utf8):", data[:200])
        except:
            pass
        continue

    print("\n[+] UAV decrypted M2:", M2)
    log_memory_usage("UAV After M2 Decrypt")

    # ---------------- Step: Verify M2 ----------------
    TS2 = M2.get('TS2')
    B1 = M2.get('B1')
    B2 = M2.get('B2')
    B3 = M2.get('B3')
    K_EU = M2.get('K_EU')  # shared EU-GCS key

    verify_start = time.time()
    R1_recovered = xor_hex(B1, hash_data(OID_UAV, TS2))
    OID_EU_star = xor_hex(B2, hash_data(OID_UAV, OID_GCS, TS2, R1_recovered))
    B3_calc = hash_data(OID_UAV, OID_GCS, OID_EU_star, TS2, R1_recovered)
    verify_end = time.time()

    print(f"[Analysis] M2 verification (hash/XOR) time: {(verify_end - verify_start)*1000:.3f} ms")

    if B3_calc != B3:
        print("[-] Invalid M2 hash (B3 mismatch).")
        continue

    print("[+] M2 verified successfully; OID_EU* =", OID_EU_star, "R1 =", R1_recovered)
    log_memory_usage("UAV After M2 Verify")

    # ---------------- Step: Build and Encrypt M3 ----------------
    R2 = os.urandom(32).hex()
    TS3 = str(time.time())
    Sess_Key = hash_data(OID_UAV, OID_GCS, OID_EU_star, TS3, R2)
    AUTN = hash_data(Sess_Key, TS3)
    U1 = xor_hex(hash_data(OID_UAV, TS3), R2)

    M3 = {'U1': U1, 'AUTN': AUTN, 'TS3': TS3, 'Sess_Key': Sess_Key}

    if not K_EU:
        print("[-] Missing K_EU in M2 (cannot encrypt M3 for EU).")
        continue

    # Sygncryption encryption timing is printed inside common.sygncrypt_encrypt
    enc_M3 = sygncrypt_encrypt(M3, K_EU)

    udp_send(enc_M3, EU_ADDR)
    print("[+] Sent M3 to EU")
    log_memory_usage("UAV After M3 Sent")
    print("--------------------------------------------------")