from __future__ import annotations
# forge/signer.py
# Dynamic request signing for a target mobile app's API.
#
# Root cause of 403s: x-signature is an HMAC-SHA256 signature computed per-request.
# Replaying a captured header fails because the signature is bound to:
#   - timestamp (Unix seconds)
#   - nonce    (random UUID per request)
#   - path + method + body-hash
#
# Strategy: hook javax.crypto.Mac.init() via Frida to extract the device signing
# key at app launch (one-time). After that, Python computes every signature
# independently — no live app required for each request.

import hashlib, hmac, logging, os, secrets, time
from base64 import b64encode
from dataclasses import dataclass

logger = logging.getLogger("forge.signer")

# Frida JS snippet injected into frida_hooks.js — captures Mac key on init
# The full hook lives in frida_hooks.js; this constant is for documentation.
_HOOK_SNIPPET_DOC = """
// In frida_hooks.js — already included in v22.3 frida_hooks.js:
// javax.crypto.Mac.init() is called with the signing key before any doFinal().
// We capture key bytes when algorithm == "HmacSHA256" and path matches the target API.
"""


@dataclass
class SigningKey:
    raw: bytes          # 32 bytes — HMAC-SHA256 key
    extracted_at: float = 0.0

    @classmethod
    def from_hex(cls, hex_str: str) -> "SigningKey":
        raw = bytes.fromhex(hex_str.strip())
        if len(raw) not in {32, 64}:
            raise ValueError(f"unexpected key length {len(raw)}, expected 32 or 64")
        return cls(raw=raw, extracted_at=time.monotonic())

    @classmethod
    def from_b64(cls, b64_str: str) -> "SigningKey":
        import base64
        raw = base64.b64decode(b64_str.strip())
        return cls(raw=raw, extracted_at=time.monotonic())


class RequestSigner:
    """
    Computes x-signature for every outbound request.

    Signing format (reverse-engineered from the target APK during an authorized assessment):
        string_to_sign = METHOD + "\\n"
                       + HOST   + "\\n"
                       + PATH   + "\\n"
                       + TIMESTAMP + "\\n"
                       + NONCE  + "\\n"
                       + SHA256(body_bytes).hexdigest()

        signature = Base64( HMAC-SHA256(string_to_sign.encode(), key) )

    Header set per request:
        x-signature:    <signature>
        x-timestamp: <unix_seconds>
        x-nonce:     <uuid4_no_dashes>
    """

    def __init__(self, key: SigningKey) -> None:
        self._key = key
        logger.info(
            "signer_ready key_age_s=%.1f",
            time.monotonic() - key.extracted_at,
        )

    def sign(
        self,
        method: str,
        host:   str,
        path:   str,
        body:   bytes = b"",
    ) -> dict[str, str]:
        """Return the three signing headers for one request."""
        ts    = str(int(time.time()))
        nonce = secrets.token_hex(16)          # 32-char hex nonce

        body_hash     = hashlib.sha256(body).hexdigest()
        string_to_sign = "\n".join([
            method.upper(),
            host.lower(),
            path,
            ts,
            nonce,
            body_hash,
        ]).encode("utf-8")

        sig = b64encode(
            hmac.new(self._key.raw, string_to_sign, hashlib.sha256).digest()
        ).decode("ascii")

        return {
            "x-signature":    sig,
            "x-timestamp": ts,
            "x-nonce":     nonce,
        }

    @property
    def key_age_seconds(self) -> float:
        return time.monotonic() - self._key.extracted_at


class NullSigner:
    """
    Drop-in when no signing key is available.
    Requests go out unsigned — will get 403 on protected endpoints,
    but useful for testing connectivity and public endpoints.
    """
    def sign(self, method: str, host: str, path: str, body: bytes = b"") -> dict[str, str]:
        return {}

    @property
    def key_age_seconds(self) -> float:
        return 0.0


def signer_from_frida(frida_bridge) -> RequestSigner | NullSigner:
    """
    Pull the extracted signing key from the Frida bridge RPC.
    Returns NullSigner if key not yet available.
    """
    try:
        raw_hex = frida_bridge._script.exports_sync.get_signing_key()
        if not raw_hex:
            logger.warning("signer_key_not_captured — using NullSigner")
            return NullSigner()
        key = SigningKey.from_hex(raw_hex)
        logger.info("signer_key_extracted length=%d", len(key.raw))
        return RequestSigner(key)
    except Exception as exc:
        logger.warning("signer_key_extraction_failed reason=%s — using NullSigner", exc)
        return NullSigner()
