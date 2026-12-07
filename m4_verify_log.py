# verify_log.py  -  Integrity check of the transaction log (Milestone 4, Task 4.3)
# Run:   python verify_log.py
#
# The auditor's tool. It does NOT trust the log file: it trusts only the CA root
# certificate. It checks the server certificate with the CA, then uses the
# server's public key to check every log entry's hash chain and RSA signature.
# If anything was changed, it reports exactly which entry and writes an
# incident report, as NIS2 Article 23 requires incidents to be reported.

import os
import sys
from datetime import datetime, timedelta
from my_pki import load_cert, check_certificate
from m4_my_log import verify_log, LOG_PATH

HERE = os.path.dirname(os.path.abspath(__file__))
ca_root = load_cert(os.path.join(HERE, "client_files", "ca_root_cert.pem"))
server_cert = load_cert(os.path.join(HERE, "server_files", "server_cert.pem"))
server_public_key = check_certificate(server_cert, ca_root, "Legacy Bank Mainframe")

print("TRANSACTION LOG INTEGRITY CHECK")
print(f"Log file : {LOG_PATH}")
print("Method   : SHA-256 hash chain + RSA-2048 server signature on every entry")
print("Trust    : server public key taken from its X.509 certificate, verified by the CA\n")

results, problems = verify_log(server_public_key)
if not results:
    print("Log is empty - run m4_server_code.py and m4_client_code.py first.")
    sys.exit(0)

print(f"{'#':<4}{'Status':<13}Transaction")
for index, transaction, status in results:
    print(f"{index:<4}{('OK' if status == 'OK' else '** ' + status):<13}{transaction}")

if not problems:
    print(f"\nRESULT: LOG INTEGRITY VERIFIED - {len(results)} entries, hash chain intact, "
          "all signatures valid, head matches.")
    sys.exit(0)

# ---------- Tampering detected ----------
now = datetime.now()
print("\n!!! TAMPERING DETECTED !!!")
for p in problems:
    print("  - " + p)

report_name = f"incident_report_{now.strftime('%Y%m%d_%H%M%S')}.txt"
lines = [
    "LEGACY BANK - SECURITY INCIDENT REPORT (transaction log integrity)",
    f"Detected at      : {now.strftime('%Y-%m-%d %H:%M:%S')}",
    f"Log file         : {LOG_PATH}",
    "Findings:",
    *["  - " + p for p in problems],
    "NIS2 Article 23 reporting deadlines (from detection):",
    f"  Early warning to CSIRT/authority : within 24 hours  -> by {(now + timedelta(hours=24)):%Y-%m-%d %H:%M}",
    f"  Incident notification            : within 72 hours  -> by {(now + timedelta(hours=72)):%Y-%m-%d %H:%M}",
    "  Final report                     : within one month of the incident notification",
]
with open(os.path.join(HERE, report_name), "w") as f:
    f.write("\n".join(lines) + "\n")
print(f"\nIncident report written: {report_name}")
print("NIS2 Art. 23: early warning due within 24 h, incident notification within 72 h.")
sys.exit(1)