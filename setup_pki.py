# setup_pki.py
# Run ONCE, before using the client and server:   python setup_pki.py
#
# It plays the role of the bank's security team and creates:
#   ca_files/      -> the CA's private key (in real life: kept offline in a safe)
#   server_files/  -> what the mainframe holds
#   client_files/  -> what the mobile app holds
#
# Who holds what (and why):
#   CA root certificate   -> client (pre-installed, used to check the server)
#   Server certificate    -> server (sent to the client in every handshake)
#   Server private key    -> server only (signs the DH handshake)
#   Client private key    -> client only (signs every transaction)
#   Truststore            -> server (list of known clients' PUBLIC keys)

import os
from my_pki import (generate_rsa_key, make_ca_certificate, make_certificate,
                    save_private_key, save_cert, public_key_to_pem, save_json)

CA_NAME = "Legacy Bank Root CA"
SERVER_NAME = "Legacy Bank Mainframe"
CLIENT_ID = "mobile_client_001"

HERE = os.path.dirname(os.path.abspath(__file__))      # always create files next to this script
def path(*parts):
    return os.path.join(HERE, *parts)

for folder in ("ca_files", "server_files", "client_files"):
    os.makedirs(path(folder), exist_ok=True)

# 1. The CA: key pair + self-signed root certificate
print("Generating CA key pair (RSA-2048) and root certificate...")
ca_key = generate_rsa_key()
ca_cert = make_ca_certificate(ca_key, CA_NAME)
save_private_key(path("ca_files", "ca_private_key.pem"), ca_key)
save_cert(path("client_files", "ca_root_cert.pem"), ca_cert)          # pre-installed in the app

# 2. The server: key pair + X.509 certificate signed by the CA
print("Generating server key pair (RSA-2048) and certificate...")
server_key = generate_rsa_key()
server_cert = make_certificate(SERVER_NAME, server_key.public_key(), ca_cert, ca_key)
save_private_key(path("server_files", "server_private_key.pem"), server_key)
save_cert(path("server_files", "server_cert.pem"), server_cert)

# 3. The client (transaction signatory): key pair; PUBLIC key goes into the server's truststore
print("Generating client key pair (RSA-2048)...")
client_key = generate_rsa_key()
save_private_key(path("client_files", "client_private_key.pem"), client_key)
save_json(path("server_files", "truststore.json"),
          {CLIENT_ID: public_key_to_pem(client_key.public_key())})

print("\nDone. Files created:")
for folder in ("ca_files", "server_files", "client_files"):
    for name in sorted(os.listdir(path(folder))):
        print(f"  {folder}/{name}")