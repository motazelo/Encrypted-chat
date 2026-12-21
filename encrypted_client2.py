import socket
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.backends import default_backend
import os
import base64

HOST = '127.0.0.1'
PORT = 5000
SECRET_KEY = b'supersecretkey123'  
SALT = b'saltvalue' 


def derive_key(secret_key, salt):
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=100000,
        backend=default_backend()
    )
    return kdf.derive(secret_key)


def encrypt(data, key):
    iv = os.urandom(16)  
    cipher = Cipher(algorithms.AES(key), modes.CTR(iv), backend=default_backend())
    encryptor = cipher.encryptor()
    return iv + encryptor.update(data) + encryptor.finalize()


def decrypt(data, key):
    try:
        iv = data[:16]
        ciphertext = data[16:]
        cipher = Cipher(algorithms.AES(key), modes.CTR(iv), backend=default_backend())
        decryptor = cipher.decryptor()
        return decryptor.update(ciphertext) + decryptor.finalize()
    except Exception as e:
        print(f"Decryption error: {e}")
        return None

key = derive_key(SECRET_KEY, SALT)

client_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
client_socket.connect((HOST, PORT))
print(f"Connected to Secure AES Echo Server at {HOST}:{PORT}")

try:
    while True:
       
        message_to_send = input("Client: Enter message to send (or 'exit' to quit): ")
        if message_to_send.lower() == 'exit':
            print("Closing connection...")
            break

      
        encrypted_message = encrypt(message_to_send.encode('utf-8'), key)
        client_socket.send(encrypted_message)

       
        encrypted_data = client_socket.recv(1024)
        if not encrypted_data:
            print("Server disconnected.")
            break

        decrypted_data = decrypt(encrypted_data, key)
        if decrypted_data is None:
            print("Failed to decrypt server's response.")
            continue

        try:
         
            try:
                decrypted_message = decrypted_data.decode('utf-8')
                print(f"Server (decrypted text): {decrypted_message}")
            except UnicodeDecodeError:
                # Fallback to Base64 for binary data
                decrypted_message = base64.b64encode(decrypted_data).decode('utf-8')
                print(f"Server (decrypted binary, Base64): {decrypted_message}")
        except Exception as e:
            print(f"Error processing decrypted data: {e}")
finally:
    client_socket.close()

