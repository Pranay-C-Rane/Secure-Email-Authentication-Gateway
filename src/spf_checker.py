import spf
import dns.resolver


def check_spf(domain):
    """
    Retrieve and inspect the SPF DNS record of a domain.
    """

    try:
        answers = dns.resolver.resolve(domain, "TXT")

        spf_records = []

        for answer in answers:
            record = answer.to_text().strip('"')

            if record.startswith("v=spf1"):
                spf_records.append(record)

        if not spf_records:
            return {
                "status": "NOT FOUND",
                "record": None
            }

        if len(spf_records) > 1:
            return {
                "status": "INVALID",
                "record": spf_records
            }

        return {
            "status": "FOUND",
            "record": spf_records[0]
        }

    except dns.resolver.NXDOMAIN:
        return {
            "status": "DOMAIN NOT FOUND",
            "record": None
        }

    except dns.resolver.NoAnswer:
        return {
            "status": "NO DNS RECORD",
            "record": None
        }

    except dns.exception.DNSException as error:
        return {
            "status": "DNS ERROR",
            "record": str(error)
        }


def evaluate_spf(sender_ip, sender_email, helo_domain):
    """
    Evaluate SPF using the sender IP, email and HELO domain.
    """

    try:
        result, explanation = spf.check2(
            i=sender_ip,
            s=sender_email,
            h=helo_domain
        )

        return {
            "status": result.upper(),
            "explanation": explanation
        }

    except Exception as error:
        return {
            "status": "ERROR",
            "explanation": str(error)
        }
