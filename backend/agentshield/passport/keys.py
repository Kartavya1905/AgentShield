"""Local issuing authority. Ed25519 over canonical JSON with a domain prefix."""

import base64
import binascii
import os
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from agentshield.core.canonical import canonical_json

_DOMAIN = b"agentshield/contract/v1\x00"
DEFAULT_ISSUER = "local-authority"


class Issuer:
    def __init__(self, private_key: Ed25519PrivateKey, issuer_id: str = DEFAULT_ISSUER) -> None:
        self.issuer_id = issuer_id
        self._key = private_key
        self._public = private_key.public_key()

    @classmethod
    def ephemeral(cls, issuer_id: str = DEFAULT_ISSUER) -> "Issuer":
        return cls(Ed25519PrivateKey.generate(), issuer_id)

    @classmethod
    def load_or_create(cls, path: Path, issuer_id: str = DEFAULT_ISSUER) -> "Issuer":
        if path.exists():
            key = serialization.load_pem_private_key(path.read_bytes(), password=None)
            if not isinstance(key, Ed25519PrivateKey):
                raise RuntimeError(f"{path} is not an Ed25519 private key")
            return cls(key, issuer_id)
        key = Ed25519PrivateKey.generate()
        pem = key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
        path.parent.mkdir(parents=True, exist_ok=True)
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as fh:
            fh.write(pem)
        return cls(key, issuer_id)

    def sign(self, payload: dict[str, Any]) -> str:
        raw = self._key.sign(_DOMAIN + canonical_json(payload))
        return base64.urlsafe_b64encode(raw).decode().rstrip("=")

    def verify(self, payload: dict[str, Any], signature: str | None) -> bool:
        if not signature:
            return False
        try:
            raw = base64.urlsafe_b64decode(signature + "=" * (-len(signature) % 4))
            self._public.verify(raw, _DOMAIN + canonical_json(payload))
        except (InvalidSignature, ValueError, binascii.Error):
            return False
        return True
