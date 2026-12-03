import base64
import binascii
import secrets
from hashlib import sha256

from ecdsa import BadSignatureError, NIST256p, SigningKey
from ecdsa.der import UnexpectedDER
from ecdsa.util import sigdecode_der, sigencode_der


class PickupSignatures:
    def __init__(self):
        self.signing_key = SigningKey.generate(curve=NIST256p, hashfunc=sha256)
        self.verify_key = self.signing_key.get_verifying_key()
        self.nonce = secrets.randbelow(NIST256p.order - 1) + 1

    def generate_verification_code(self) -> tuple[str, str]:
        session_id = secrets.token_hex(16)
        signature = self.signing_key.sign(
            session_id.encode(), k=self.nonce, sigencode=sigencode_der
        )
        self.nonce = (7 * self.nonce**2 + 19 * self.nonce + 1337) % NIST256p.order
        return session_id, base64.b64encode(signature).decode()

    def verify(self, session_id: str, code: str) -> bool:
        try:
            signature = base64.b64decode(code.strip(), validate=True)
            return self.verify_key.verify(
                signature, session_id.encode(), sigdecode=sigdecode_der
            )
        except (BadSignatureError, ValueError, binascii.Error, UnexpectedDER):
            return False
