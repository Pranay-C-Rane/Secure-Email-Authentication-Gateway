import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from src.dkim_checker import sign_email

BASE_DIR = Path(__file__).resolve().parent.parent

sample_path = BASE_DIR / "samples" / "sample_email.txt"
signed_path = BASE_DIR / "samples" / "signed_sample_email.txt"

raw_email = sample_path.read_bytes()

signed_email = sign_email(
    raw_email,
    domain="example.com",
    selector="test"
)

signed_path.write_bytes(signed_email)

print("DKIM signature generated successfully!")
print("Saved to:", signed_path)
