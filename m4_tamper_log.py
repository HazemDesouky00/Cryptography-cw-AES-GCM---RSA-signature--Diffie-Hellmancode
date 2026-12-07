# tamper_log.py  -  Simulates a hacker editing the transaction history (Milestone 4 demo)
# Run:   python tamper_log.py            change the amount in entry #2 to 9999
#        python tamper_log.py 4          change entry #4 instead
#        python tamper_log.py --restore  put the original log back
#
# A backup of the real log is saved first, so the demo can be undone.

import os
import re
import sys
import json
import shutil
from m4_my_log import LOG_PATH

BACKUP = LOG_PATH.replace(".jsonl", ".original.jsonl")

if "--restore" in sys.argv:
    if os.path.exists(BACKUP):
        shutil.copy(BACKUP, LOG_PATH)
        print("Original log restored.")
    else:
        print("No backup found - nothing to restore.")
    sys.exit(0)

target = int(sys.argv[1]) if len(sys.argv) > 1 else 2
with open(LOG_PATH) as f:
    entries = [json.loads(line) for line in f if line.strip()]
if target < 1 or target > len(entries):
    sys.exit(f"Log only has {len(entries)} entries.")

if not os.path.exists(BACKUP):
    shutil.copy(LOG_PATH, BACKUP)

before = entries[target - 1]["transaction"]
after = re.sub(r"\d+", "9999", before, count=1)        # change the first number (the amount)
entries[target - 1]["transaction"] = after
with open(LOG_PATH, "w") as f:
    for e in entries:
        f.write(json.dumps(e) + "\n")

print(f"[HACKER] Edited log entry #{target}")
print(f"         before: {before}")
print(f"         after : {after}")
print("Now run:  python verify_log.py")