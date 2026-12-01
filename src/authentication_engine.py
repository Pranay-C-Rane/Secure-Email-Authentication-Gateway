
from email.parser import BytesParser
from email import policy
from email.utils import parseaddr

from src.spf_checker import evaluate_spf
from src.dkim_checker import verify_local_dkim
from src.dmarc_checker import evaluate_dmarc


def analyze_email(raw_email, sender_ip, helo_domain):

    if isinstance(raw_email, str):
        raw_email = raw_email.encode("utf-8")

    message = BytesParser(policy=policy.default).parsebytes(raw_email)

    from_header = message.get("From")

    if not from_header:
        raise ValueError("Email From header is missing.")

    sender_email = parseaddr(str(from_header))[1]

    if not sender_email or "@" not in sender_email:
        raise ValueError("Invalid sender email address.")

    from_domain = sender_email.rsplit("@", 1)[1].lower()

    # Extract DKIM signing information
    dkim_header = message.get("DKIM-Signature")

    dkim_domain = None
    dkim_selector = None

    if dkim_header:
        dkim_tags = {}

        for item in str(dkim_header).split(";"):
            if "=" in item:
                key, value = item.strip().split("=", 1)
                dkim_tags[key.strip().lower()] = value.strip()

        dkim_domain = dkim_tags.get("d")
        dkim_selector = dkim_tags.get("s")

    # SPF evaluation
    spf_result = evaluate_spf(
        sender_ip,
        sender_email,
        helo_domain
    )

    # DKIM verification
    dkim_result = False

    if dkim_domain and dkim_selector:
        dkim_result = verify_local_dkim(
            raw_email,
            domain=dkim_domain,
            selector=dkim_selector
        )

    # DMARC evaluation
    dmarc_result = evaluate_dmarc(
        from_domain=from_domain,
        spf_result=spf_result["status"],
        spf_domain=from_domain,
        dkim_result="pass" if dkim_result else "fail",
        dkim_domain=dkim_domain or "",
    )

    return {
        "from_domain": from_domain,
        "spf": spf_result,
        "dkim": "PASS" if dkim_result else "FAIL",
        "dkim_domain": dkim_domain,
        "dmarc": dmarc_result
    }
