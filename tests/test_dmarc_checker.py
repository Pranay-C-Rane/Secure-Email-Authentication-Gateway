
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from src.dmarc_checker import check_dmarc


domain = "google.com"

result = check_dmarc(domain)

print("DMARC Authentication Check")
print("--------------------------")
print("Domain:", domain)
print("Status:", result["status"])
print("DMARC Record:", result["record"])
print("Policy:", result["policy"])
