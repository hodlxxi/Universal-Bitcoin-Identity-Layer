"""Dedicated, operator-enabled Internet Preview entrypoint."""

import json
import os
import sys
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

from app.iac_preview import INTERNET_ORIGIN, PreviewSettings, internet_turn_url, make_internet_preview_server
from app.services.action_authorization import IdentityClass
from app.services.current_entitlement_evidence import CONTRACT_VERSION, CurrentEntitlementEvidenceRecord
from app.services.invite_call_v0 import SyntheticAccounts

SOCKET_PATH = Path("/run/iac-call-beta/preview.sock")


def synthetic_accounts(subjects):
    if (
        type(subjects) is not dict
        or set(subjects) != {"alice", "bob"}
        or any(type(subject) is not str for subject in subjects.values())
        or subjects["alice"] == subjects["bob"]
    ):
        raise ValueError("two distinct synthetic subjects required")
    alice = subjects["alice"]
    now = datetime.now(timezone.utc)
    fixture = CurrentEntitlementEvidenceRecord(
        evidence_id=str(uuid.uuid4()),
        contract_version=CONTRACT_VERSION,
        subject_pubkey=alice,
        identity_class=IdentityClass.FULL,
        current_full_relation_satisfied=True,
        evidence_source="synthetic_iac_fixture",
        evidence_version="1",
        source_evidence_sha256="a" * 64,
        observed_at=now,
        valid_until=now + timedelta(seconds=900),
        created_at=now,
        revoked_at=None,
    )
    return SyntheticAccounts(list(subjects.values()), {alice: fixture})


def main():
    if os.getenv("IAC_INTERNET_PREVIEW") != "1" or os.geteuid() == 0:
        raise ValueError("explicit non-root Internet Preview required")
    credentials = Path(os.environ["CREDENTIALS_DIRECTORY"])
    relay_ipv4 = os.environ["IAC_RELAY_IPV4"]
    enrollment = os.getenv("IAC_MOBILE_ENROLLMENT", "0")
    if enrollment not in ("0", "1"):
        raise ValueError("invalid mobile enrollment activation")
    settings = PreviewSettings(
        INTERNET_ORIGIN,
        internet_turn_url(relay_ipv4),
        (credentials / "turn-secret").read_text(encoding="ascii").strip(),
        internet=True,
        relay_ipv4=relay_ipv4,
        mobile_enrollment=enrollment == "1",
    )
    accounts = synthetic_accounts(json.loads((credentials / "synthetic-subjects").read_text(encoding="ascii")))
    with make_internet_preview_server(
        enabled=True,
        settings=settings,
        accounts=accounts,
        socket_path=SOCKET_PATH,
        proxy_uid=int(os.environ["IAC_PROXY_UID"]),
    ) as server:
        try:
            server.serve_forever()
        finally:
            SOCKET_PATH.unlink(missing_ok=True)


if __name__ == "__main__":
    try:
        main()
    except (KeyError, OSError, ValueError, TypeError):
        sys.exit("Internet Preview startup refused.")
