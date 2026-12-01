
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from src.dmarc_checker import evaluate_dmarc


# Test relaxed alignment
result = evaluate_dmarc(
    from_domain="example.com",
    spf_result="pass",
    spf_domain="mail.example.com",
    dkim_result="fail",
    dkim_domain="example.com",
    aspf="r",
    adkim="r"
)

print("DMARC Relaxed Alignment Test")
print("----------------------------")
print("SPF Aligned:", result["spf_aligned"])
print("DKIM Aligned:", result["dkim_aligned"])
print("DMARC Result:", result["dmarc_status"])


# Test strict alignment
strict_result = evaluate_dmarc(
    from_domain="example.com",
    spf_result="pass",
    spf_domain="mail.example.com",
    dkim_result="fail",
    dkim_domain="example.com",
    aspf="s",
    adkim="s"
)

print("\nDMARC Strict Alignment Test")
print("---------------------------")
print("SPF Aligned:", strict_result["spf_aligned"])
print("DMARC Result:", strict_result["dmarc_status"])
