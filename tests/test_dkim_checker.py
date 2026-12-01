
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from src.dkim_checker import (
    generate_dkim_keys,
    sign_email,
    verify_local_dkim
)

# Generate DKIM keys
generate_dkim_keys()

# Create a sample email
raw_email = (
    b"From: sender@example.com\r\n"
    b"To: receiver@example.com\r\n"
    b"Subject: DKIM Security Test\r\n"
    b"Date: Mon, 30 Nov 2026 10:00:00 +0530\r\n"
    b"\r\n"
    b"This is a test email for DKIM authentication.\r\n"
)

# Sign the email
signed_email = sign_email(raw_email)

# Verify the signature
result = verify_local_dkim(signed_email)

print("DKIM Authentication Test")
print("------------------------")
print("Email signed:", signed_email.startswith(b"DKIM-Signature:"))
print("Signature verification:", result)


# Test email modification
modified_email = signed_email.replace(
    b"DKIM Security Test",
    b"Fake Security Test"
)

modified_result = verify_local_dkim(modified_email)

print("\nDKIM Integrity Test")
print("-------------------")
print("Original email:", result)
print("Modified email:", modified_result)

from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent

signed_path = BASE_DIR / "samples" / "signed_sample_email.txt"
signed_email = signed_path.read_bytes()

verification_result = verify_local_dkim(signed_email)

print("\nSigned Email Verification")
print("------------------------")
print("DKIM Valid:", verification_result)