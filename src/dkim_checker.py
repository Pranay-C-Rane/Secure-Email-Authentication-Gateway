
import base64
import dkim

from pathlib import Path
from cryptography.hazmat.primitives import serialization


KEY_DIR = Path(__file__).resolve().parent.parent / "keys"


def generate_dkim_keys():
    """Generate an RSA private and public key pair."""

    from cryptography.hazmat.primitives.asymmetric import rsa

    KEY_DIR.mkdir(exist_ok=True)

    private_key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=2048
    )

    public_key = private_key.public_key()

    private_path = KEY_DIR / "private.key"
    public_path = KEY_DIR / "public.key"

    private_path.write_bytes(
        private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption()
        )
    )

    public_path.write_bytes(
        public_key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo
        )
    )

    return private_path, public_path


def sign_email(raw_email, domain="example.com", selector="test"):
    """Sign an email using the local DKIM private key."""

    private_path = KEY_DIR / "private.key"

    if not private_path.exists():
        raise FileNotFoundError("DKIM private key not found.")

    private_key = private_path.read_bytes()

    signature = dkim.sign(
        message=raw_email,
        selector=selector.encode(),
        domain=domain.encode(),
        privkey=private_key,
        signature_algorithm=b"rsa-sha256",
        canonicalize=(b"relaxed", b"simple"),
        include_headers=[
            b"from",
            b"to",
            b"subject",
            b"date",
            b"message-id"
        ]
    )

    return signature + raw_email


def verify_local_dkim(signed_email, domain="example.com",
                      selector="test"):
    """Verify a DKIM signature using a local public key."""

    public_path = KEY_DIR / "public.key"

    if not public_path.exists():
        raise FileNotFoundError("DKIM public key not found.")

    public_key = serialization.load_pem_public_key(
        public_path.read_bytes()
    )

    public_der = public_key.public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo
    )

    public_b64 = base64.b64encode(public_der)

    dns_record = b"v=DKIM1; k=rsa; p=" + public_b64

    def local_dns_lookup(name, timeout=5):
        expected_name = (
            selector + "._domainkey." + domain
        ).encode()

        if name.lower().rstrip(b".") == expected_name.lower():
            return dns_record

        return b""

    return dkim.verify(
        signed_email,
        dnsfunc=local_dns_lookup
    )
