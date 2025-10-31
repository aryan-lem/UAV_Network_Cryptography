import time, json
from pathlib import Path
from common import *

GCS_ADDR = ('127.0.0.1', 8002)
PORT = 8001

# Load GCS Public Key (must be present after GCS start)
while not Path("gcs_pub.pem").exists():
    print("[*] Waiting for gcs_pub.pem ...")
    time.sleep(0.2)
GCS_pub_str = Path("gcs_pub.pem").read_text()
Pub_GCS = deserialize_pubkey(GCS_pub_str)

# Generate EU key pair
Pri_EU, Pub_EU = generate_ecc_keypair()
Pub_EU_str = serialize_pubkey(Pub_EU)

OID_EU = 'EU001'
OID_GCS = 'GCS001'
OID_UAV = 'UAV001'

# Derive EU-GCS shared key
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

# Wait for M3 on port 8001
data, addr = udp_listen(PORT)
print(f"[UDP] EU received {len(data)} bytes from {addr}")

# M3 should be encrypted with K_EU
M3 = sygncrypt_decrypt(data, K_EU)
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
