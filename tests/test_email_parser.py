import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from src.email_parser import parse_email_header


sample_header = """From: sender@example.com
To: receiver@example.com
Subject: Security Test
Date: Mon, 30 Nov 2026 10:00:00 +0530
Message-ID: <test123@example.com>
Authentication-Results: mx.example.com;
    spf=pass;
    dkim=pass;
    dmarc=pass
"""

result = parse_email_header(sample_header)

print("Email Header Analysis")
print("---------------------")

for key, value in result.items():
    print(f"{key}: {value}")
