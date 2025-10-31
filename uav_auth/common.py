import hashlib, hmac, json, socket
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives import serialization

# ---------------- Utility: Hash + XOR + HMAC ----------------
def hash_data(*args):
    s = ''.join(str(a) for a in args)
    return hashlib.sha256(s.encode()).hexdigest()

def xor_bytes(a: bytes, b: bytes) -> bytes:
    return bytes(x ^ y for x, y in zip(a, b))

def xor_hex(a, b):
    """XOR two hex strings of same length (zero-pad if needed)"""
    la = len(a)
    lb = len(b)
    L = max(la, lb)
    a = a.zfill(L)
    b = b.zfill(L)
    return hex(int(a,16) ^ int(b,16))[2:].zfill(L)

# ---------------- ECC key helpers ----------------
def generate_ecc_keypair():
    priv = ec.generate_private_key(ec.SECP192R1())
    pub = priv.public_key()
    return priv, pub

def derive_shared_key(priv, pub):
    shared = priv.exchange(ec.ECDH(), pub)
    # return hex string
    return hashlib.sha256(shared).hexdigest()

def serialize_pubkey(pub):
    return pub.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo
    ).decode()

def deserialize_pubkey(pem):
    return serialization.load_pem_public_key(pem.encode())

# ---------------- Keystream generator (HMAC-SHA256 counter) ----------------
def _keystream(key_hex: str, length: int) -> bytes:
    # key_hex => bytes key for HMAC
    key = bytes.fromhex(key_hex) if all(c in '0123456789abcdef' for c in key_hex.lower()) else key_hex.encode()
    out = b''
    counter = 0
    while len(out) < length:
        counter_bytes = counter.to_bytes(4, 'big')
        block = hmac.new(key, counter_bytes, hashlib.sha256).digest()
        out += block
        counter += 1
    return out[:length]

# ---------------- Sygncryption (keystream XOR + HMAC tag) ----------------
def sygncrypt_encrypt(msg_dict, key_hex):
    """
    msg_dict -> ciphertext_hex where ciphertext = (xor(plaintext, keystream) || tag)
    tag = HMAC_SHA256(key, ciphertext_bytes)
    Returns a hex string.
    """
    plaintext = json.dumps(msg_dict).encode()
    ks = _keystream(key_hex, len(plaintext))
    ct = xor_bytes(plaintext, ks)
    tag = hmac.new(bytes.fromhex(key_hex) if all(c in '0123456789abcdef' for c in key_hex.lower()) else key_hex.encode(),
                   ct, hashlib.sha256).digest()
    return (ct + tag).hex()

def sygncrypt_decrypt(cipher_hex, key_hex):
    """
    Input: cipher_hex (hex string of ct||tag)
    Returns parsed JSON dict if HMAC verifies, else None
    """
    try:
        blob = bytes.fromhex(cipher_hex)
    except Exception:
        return None
    if len(blob) < 32:
        return None
    ct = blob[:-32]
    tag = blob[-32:]
    mac = hmac.new(bytes.fromhex(key_hex) if all(c in '0123456789abcdef' for c in key_hex.lower()) else key_hex.encode(),
                   ct, hashlib.sha256).digest()
    if not hmac.compare_digest(mac, tag):
        return None
    ks = _keystream(key_hex, len(ct))
    pt = xor_bytes(ct, ks)
    try:
        return json.loads(pt.decode())
    except Exception:
        return None

# ---------------- UDP helpers ----------------
def udp_send(data_str, addr):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    # data_str is regular str (either JSON or hex). We'll send UTF-8 bytes.
    b = data_str.encode()
    s.sendto(b, addr)
    print(f"[UDP] Sent {len(b)} bytes to {addr}")
    s.close()

def udp_listen(port):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(('127.0.0.1', port))
    data, addr = s.recvfrom(65535)
    s.close()
    return data.decode(), addr
