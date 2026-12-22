"""Checks a .ots file with the reference OpenTimestamps library.

Usage: python3 -I check_ots.py <statement file> <proof file>
Prints JSON: the attestations found and the message each one commits to.
"""
import hashlib
import json
import sys

from opentimestamps.core.notary import PendingAttestation
from opentimestamps.core.serialize import StreamDeserializationContext
from opentimestamps.core.timestamp import DetachedTimestampFile

statement_path, proof_path = sys.argv[1], sys.argv[2]
with open(statement_path, "rb") as f:
    statement = f.read()
with open(proof_path, "rb") as f:
    detached = DetachedTimestampFile.deserialize(StreamDeserializationContext(f))

out = {
    "digest_matches": detached.file_digest == hashlib.sha256(statement).digest(),
    "attestations": [],
}
for msg, attestation in detached.timestamp.all_attestations():
    out["attestations"].append(
        {
            "message": msg.hex(),
            "pending": isinstance(attestation, PendingAttestation),
            "uri": getattr(attestation, "uri", None),
        }
    )
print(json.dumps(out))
