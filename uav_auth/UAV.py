import json, os, time
from pathlib import Path
from common import *

PORT = 8003
EU_ADDR = ('127.0.0.1', 8001)

# UAV identity
OID_UAV = 'UAV001'
OID_GCS = 'GCS001'
OID_EU = 'EU001'

# Generate UAV keypair and write public key so GCS can use it
Pri_UAV, Pub_UAV = generate_ecc_keypair()
Path("uav_pub.pem").write_text(serialize_pubkey(Pub_UAV))
print("UAV started on port 8003, waiting for incoming packets...")
print("[+] UAV public key saved as uav_pub.pem")

# wait loop
while True:
    data, addr = udp_listen(PORT)
    print(f"[UDP] UAV received {len(data)} bytes from {addr}")

    # We expect data to be hex string (ciphertext)
    # Derive GCS-UAV shared key (we need GCS public key file)
    if not Path("gcs_pub.pem").exists():
        print("[-] gcs_pub.pem not found yet. Waiting and retrying...")
        time.sleep(0.5)
        continue
    gcs_pub = deserialize_pubkey(Path("gcs_pub.pem").read_text())
    K_GCS_UAV = derive_shared_key(Pri_UAV, gcs_pub)

    # Attempt decrypt with K_GCS_UAV
    M2 = sygncrypt_decrypt(data, K_GCS_UAV)
    if not M2:
        print("[-] Failed to decrypt M2 with K_GCS_UAV. Dumping raw content for debug.")
        try:
            print("Raw data (utf8):", data[:200])
        except:
            pass
        continue

    print("\n[+] UAV decrypted M2:", M2)

    # Recover values as per protocol
    TS2 = M2.get('TS2')
    B1 = M2.get('B1')
    B2 = M2.get('B2')
    B3 = M2.get('B3')
    K_EU = M2.get('K_EU')  # GCS included K_EU (EU-GCS key) inside M2 encrypted with K_GCS_UAV

    # verify
    R1_recovered = xor_hex(B1, hash_data(OID_UAV, TS2))
    OID_EU_star = xor_hex(B2, hash_data(OID_UAV, OID_GCS, TS2, R1_recovered))
    B3_calc = hash_data(OID_UAV, OID_GCS, OID_EU_star, TS2, R1_recovered)
    if B3_calc != B3:
        print("[-] Invalid M2 hash (B3 mismatch).")
        continue
    print("[+] M2 verified successfully; OID_EU* =", OID_EU_star, "R1=", R1_recovered)

    # Build M3 (UAV generates R2, computes session key, and encrypts to EU using K_EU)
    R2 = os.urandom(32).hex()
    TS3 = str(time.time())
    Sess_Key = hash_data(OID_UAV, OID_GCS, OID_EU_star, TS3, R2)
    AUTN = hash_data(Sess_Key, TS3)
    U1 = xor_hex(hash_data(OID_UAV, TS3), R2)

    M3 = {'U1': U1, 'AUTN': AUTN, 'TS3': TS3, 'Sess_Key': Sess_Key}
    if not K_EU:
        print("[-] Missing K_EU in M2 (cannot encrypt M3 for EU).")
        continue

    enc_M3 = sygncrypt_encrypt(M3, K_EU)
    udp_send(enc_M3, EU_ADDR)
    print("[+] Sent M3 to EU")
