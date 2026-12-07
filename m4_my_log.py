# my_log.py  -  Tamper-evident transaction log (Milestone 4, Task 4.3)
#
# Every accepted transaction is written as one line of JSON in
# server_files/transaction_log.jsonl. Each entry is protected in two ways:
#
#   1. HASH CHAIN: each entry stores the SHA-256 hash of the previous entry
#      (prev_hash). Changing, deleting or reordering any entry breaks the chain.
#   2. RSA SIGNATURE: each entry's hash is signed with the server's private key.
#      An attacker who edits an entry and recalculates the hashes still cannot
#      produce a valid signature without the server's private key.
#
# A signed "head" file (log_head.json) stores the number of entries and the
# last hash, so deleting entries from the END of the log is also detected.

import os
import json
import hashlib
from datetime import datetime
from my_pki import sign, verify, canonical_bytes

HERE = os.path.dirname(os.path.abspath(__file__))
LOG_PATH = os.path.join(HERE, "server_files", "transaction_log.jsonl")
HEAD_PATH = os.path.join(HERE, "server_files", "log_head.json")
GENESIS_HASH = "0" * 64            # "previous hash" of the very first entry


def entry_hash(fields):
    """SHA-256 of the entry's fields (in one fixed order)."""
    return hashlib.sha256(canonical_bytes(fields)).hexdigest()


def load_entries():
    if not os.path.exists(LOG_PATH):
        return []
    with open(LOG_PATH) as f:
        return [json.loads(line) for line in f if line.strip()]


def append_entry(server_private_key, record):
    """Add one transaction to the log. Returns (index, entry_hash)."""
    entries = load_entries()
    prev_hash = entries[-1]["entry_hash"] if entries else GENESIS_HASH
    fields = {
        "index": len(entries) + 1,
        "logged_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        **record,                               # client_id, seq, transaction, key_epoch ...
        "prev_hash": prev_hash,
    }
    h = entry_hash(fields)
    signature = sign(server_private_key, h.encode())
    with open(LOG_PATH, "a") as f:
        f.write(json.dumps({**fields, "entry_hash": h, "signature": signature.hex()}) + "\n")

    # Signed head: protects against entries being cut off the end of the file
    head = {"count": fields["index"], "last_hash": h}
    head["signature"] = sign(server_private_key, canonical_bytes(head)).hex()
    with open(HEAD_PATH, "w") as f:
        json.dump(head, f, indent=2)
    return fields["index"], h


def verify_log(server_public_key):
    """Check the whole log. Returns (results, problems):
    results  = one (index, transaction, status) row per entry
    problems = list of text descriptions of any tampering found."""
    entries = load_entries()
    results, problems = [], []
    expected_prev = GENESIS_HASH

    for position, entry in enumerate(entries, start=1):
        fields = {k: v for k, v in entry.items() if k not in ("entry_hash", "signature")}
        issues = []
        if entry.get("index") != position:
            issues.append(f"index is {entry.get('index')}, expected {position} (entry missing or reordered)")
        if entry_hash(fields) != entry.get("entry_hash"):
            issues.append("content does not match its stored hash (entry was modified)")
        if entry.get("prev_hash") != expected_prev:
            issues.append("prev_hash does not match the previous entry (chain broken)")
        if not verify(server_public_key, entry.get("entry_hash", "").encode(),
                      bytes.fromhex(entry.get("signature", ""))):
            issues.append("server RSA signature is INVALID")
        results.append((position, entry.get("transaction", "?"), "OK" if not issues else "TAMPERED"))
        for issue in issues:
            problems.append(f"Entry #{position}: {issue}")
        expected_prev = entry.get("entry_hash")

    # Check the signed head (detects entries deleted from the end)
    if os.path.exists(HEAD_PATH):
        with open(HEAD_PATH) as f:
            head = json.load(f)
        body = {"count": head.get("count"), "last_hash": head.get("last_hash")}
        if not verify(server_public_key, canonical_bytes(body), bytes.fromhex(head.get("signature", ""))):
            problems.append("Log head: signature INVALID (head file was modified)")
        elif head["count"] != len(entries) or (entries and head["last_hash"] != entries[-1].get("entry_hash")):
            problems.append(f"Log head: signed head says {head['count']} entries, "
                            f"file has {len(entries)} (entries deleted or added)")
    elif entries:
        problems.append("Log head file is missing")

    return results, problems