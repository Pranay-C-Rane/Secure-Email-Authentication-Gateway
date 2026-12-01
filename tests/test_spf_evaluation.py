
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from src.spf_checker import evaluate_spf


result = evaluate_spf(
    sender_ip="192.0.2.10",
    sender_email="user@example.com",
    helo_domain="mail.example.com"
)

print("SPF Evaluation Test")
print("-------------------")
print("Status:", result["status"])
print("Explanation:", result["explanation"])
