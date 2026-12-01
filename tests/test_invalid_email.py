
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from src.authentication_engine import analyze_email

try:
    analyze_email(
        b"Subject: Test\n\nHello",
        "192.0.2.10",
        "mail.example.com"
    )

    print("Invalid Email Test: FAILED")

except ValueError as error:
    print("Invalid Email Test: PASSED")
    print("Error:", error)
