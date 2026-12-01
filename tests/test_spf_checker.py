
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from src.spf_checker import check_spf


domain = "google.com"

result = check_spf(domain)

print("SPF Authentication Check")
print("------------------------")
print("Domain:", domain)
print("Status:", result["status"])
print("SPF Record:", result["record"])
