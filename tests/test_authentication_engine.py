
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from src.authentication_engine import analyze_email


BASE_DIR = Path(__file__).resolve().parent.parent

email_path = BASE_DIR / "samples" / "signed_sample_email.txt"

raw_email = email_path.read_bytes()

result = analyze_email(
    raw_email,
    sender_ip="192.0.2.10",
    helo_domain="mail.example.com"
)

print("Authentication Engine Integration Test")
print("---------------------------------------")

print("SPF:", result["spf"]["status"])
print("DKIM:", result["dkim"])
print("DMARC:", result["dmarc"]["dmarc_status"])

assert result["spf"]["status"] == "FAIL"
assert result["dkim"] == "PASS"
assert result["dmarc"]["dmarc_status"] == "PASS"

print("\nAll integration checks passed!")
