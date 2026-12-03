import hashlib, hmac
from cryptography.hazmat.primitives.asymmetric import rsa, ec
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from Crypto.Cipher import AES, DES3

h = hashlib.md5(b"x").hexdigest()
key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
ek = ec.generate_private_key(ec.SECP256R1())
c = Cipher(algorithms.AES(k), modes.ECB())
mac = hmac.new(k, msg, hashlib.sha256)
legacy = DES3.new(k, DES3.MODE_CBC, iv)
good = AES.new(k, AES.MODE_GCM)
