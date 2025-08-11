from Crypto.PublicKey import RSA
from Crypto.Cipher import AES, PKCS1_OAEP
from Crypto.Random import get_random_bytes
import os

KEYS_DIR = "keys"

def generate_rsa_keys():
    if not os.path.exists(KEYS_DIR):
        os.makedirs(KEYS_DIR)
    key = RSA.generate(2048)
    with open(f"{KEYS_DIR}/private.pem", "wb") as f:
        f.write(key.export_key())
    with open(f"{KEYS_DIR}/public.pem", "wb") as f:
        f.write(key.publickey().export_key())

def encrypt_file(file_data):
    with open(f"{KEYS_DIR}/public.pem", "rb") as f:
        public_key = RSA.import_key(f.read())

    session_key = get_random_bytes(16)
    cipher_rsa = PKCS1_OAEP.new(public_key)
    enc_session_key = cipher_rsa.encrypt(session_key)

    cipher_aes = AES.new(session_key, AES.MODE_EAX)
    ciphertext, tag = cipher_aes.encrypt_and_digest(file_data)

    return enc_session_key, cipher_aes.nonce, tag, ciphertext

def decrypt_file(enc_session_key, nonce, tag, ciphertext):
    with open(f"{KEYS_DIR}/private.pem", "rb") as f:
        private_key = RSA.import_key(f.read())

    cipher_rsa = PKCS1_OAEP.new(private_key)
    session_key = cipher_rsa.decrypt(enc_session_key)

    cipher_aes = AES.new(session_key, AES.MODE_EAX, nonce)
    return cipher_aes.decrypt_and_verify(ciphertext, tag)
