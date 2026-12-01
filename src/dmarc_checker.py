import tldextract
import dns.resolver


def check_dmarc(domain):
    """
    Retrieve and inspect a domain's DMARC DNS record.
    """

    dmarc_domain = f"_dmarc.{domain}"

    try:
        answers = dns.resolver.resolve(dmarc_domain, "TXT")

        dmarc_records = []

        for answer in answers:
            record = "".join(
                part.decode()
                for part in answer.strings
            )

            if record.startswith("v=DMARC1"):
                dmarc_records.append(record)

        if not dmarc_records:
            return {
                "status": "NOT FOUND",
                "record": None,
                "policy": None
            }

        if len(dmarc_records) > 1:
            return {
                "status": "INVALID",
                "record": dmarc_records,
                "policy": None
            }

        record = dmarc_records[0]

        policy = None

        for part in record.split(";"):
            part = part.strip()

            if part.startswith("p="):
                policy = part[2:]
                break

        return {
            "status": "FOUND",
            "record": record,
            "policy": policy
        }

    except dns.resolver.NXDOMAIN:
        return {
            "status": "DOMAIN NOT FOUND",
            "record": None,
            "policy": None
        }

    except dns.resolver.NoAnswer:
        return {
            "status": "NO DNS RECORD",
            "record": None,
            "policy": None
        }

    except dns.exception.DNSException as error:
        return {
            "status": "DNS ERROR",
            "record": str(error),
            "policy": None
        }

def get_organizational_domain(domain):
    """Extract the organizational domain using the Public Suffix List."""

    extractor = tldextract.TLDExtract(
        suffix_list_urls=(),
        fallback_to_snapshot=True
    )

    result = extractor(domain.lower().strip("."))

    return result.top_domain_under_public_suffix


def evaluate_dmarc(
    from_domain,
    spf_result,
    spf_domain,
    dkim_result,
    dkim_domain,
    aspf="r",
    adkim="r"
):
    """Evaluate DMARC authentication and domain alignment."""

    from_org = get_organizational_domain(from_domain)
    spf_org = get_organizational_domain(spf_domain)
    dkim_org = get_organizational_domain(dkim_domain)

    if not from_org or not spf_org or not dkim_org:
        raise ValueError("Invalid domain supplied for DMARC evaluation.")

    # SPF alignment
    if aspf == "s":
        spf_aligned = spf_domain.lower() == from_domain.lower()
    else:
        spf_aligned = spf_org == from_org

    spf_pass = spf_result.lower() == "pass"

    # DKIM alignment
    if adkim == "s":
        dkim_aligned = dkim_domain.lower() == from_domain.lower()
    else:
        dkim_aligned = dkim_org == from_org

    dkim_pass = dkim_result.lower() == "pass"

    # DMARC requires at least one aligned passing mechanism
    dmarc_status = (
        "PASS"
        if (spf_pass and spf_aligned) or (dkim_pass and dkim_aligned)
        else "FAIL"
    )

    return {
        "spf_aligned": spf_aligned,
        "dkim_aligned": dkim_aligned,
        "dmarc_status": dmarc_status
    }
