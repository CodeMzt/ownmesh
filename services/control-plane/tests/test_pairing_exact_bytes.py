"""Exact-byte golden assertions for OwnMesh v1 pairing messages."""

from __future__ import annotations

import re

from support import ADMIN_ORIGIN, make_harness

from app.services import auth

DEVICE_ID = "dev_uid_pair_001"
NONCE = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8"
SSH_PUBLIC = (
    "BGsX0fLhLEJH-Lzm5WOkQPJ3A32BLeszoPShOUXYmMKWT-NC4v4af5uO5-tKfA-eFivOM1drMV7Oy7ZAaDe_UfU"
)
SOURCE_IP = "100.64.0.10"

REGISTER_GOLDEN_NO_SSH = (
    b"OwnMesh v1\n"
    b"https://admin.example.test\n"
    b"register\n"
    b"dev_uid_pair_001\n"
    b"AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8"
)
REGISTER_GOLDEN_WITH_SSH = (
    REGISTER_GOLDEN_NO_SSH
    + b"\nssh-p256:"
    + b"BGsX0fLhLEJH-Lzm5WOkQPJ3A32BLeszoPShOUXYmMKWT-NC4v4af5uO5-tKfA-eFivOM1drMV7Oy7ZAaDe_UfU"
)


def test_register_pairing_message_exact_golden_bytes() -> None:
    assert auth.register_suffix(None) == ""
    assert auth.register_suffix(SSH_PUBLIC) == f"\nssh-p256:{SSH_PUBLIC}"

    no_ssh = auth.pairing_message(ADMIN_ORIGIN, "register", DEVICE_ID, NONCE)
    assert no_ssh == REGISTER_GOLDEN_NO_SSH.decode("ascii")
    assert no_ssh.encode("ascii") == REGISTER_GOLDEN_NO_SSH
    assert not no_ssh.endswith("\n")

    with_ssh = auth.pairing_message(
        ADMIN_ORIGIN,
        "register",
        DEVICE_ID,
        NONCE,
        auth.register_suffix(SSH_PUBLIC),
    )
    assert with_ssh == REGISTER_GOLDEN_WITH_SSH.decode("ascii")
    assert with_ssh.encode("ascii") == REGISTER_GOLDEN_WITH_SSH
    assert not with_ssh.endswith("\n")
    assert len(REGISTER_GOLDEN_WITH_SSH) == len(REGISTER_GOLDEN_NO_SSH) + 1 + len("ssh-p256:") + 87


def test_register_challenge_api_returns_full_exact_bytes(tmp_path) -> None:
    h = make_harness(tmp_path)
    h.seed_device("uid-pair", device_id=DEVICE_ID, kind="client", ipv4=SOURCE_IP)
    login = h.admin_login()
    headers = h.admin_headers(login["csrf"])

    for ssh_public in (None, SSH_PUBLIC):
        payload = {"purpose": "register"}
        if ssh_public is not None:
            payload["sshPublic"] = ssh_public
        response = h.admin.post("/api/v1/pairing/challenge", json=payload, headers=headers)
        assert response.status_code == 200, response.text
        challenge = response.json()
        nonce = challenge["nonce"]
        assert isinstance(nonce, str) and re.fullmatch(r"[A-Za-z0-9_-]{43}", nonce)
        expected = (
            f"OwnMesh v1\n{ADMIN_ORIGIN}\nregister\n{DEVICE_ID}\n{nonce}"
            + (f"\nssh-p256:{ssh_public}" if ssh_public is not None else "")
        )
        assert challenge["message"] == expected
        assert challenge["message"].encode("ascii") == expected.encode("ascii")
        assert not challenge["message"].endswith("\n")
