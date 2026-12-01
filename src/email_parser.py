
from email import policy
from email.parser import Parser


def parse_email_header(raw_header):
    """
    Parse raw email headers and extract important information.
    """

    if not isinstance(raw_header, str) or not raw_header.strip():
        raise ValueError("Email header cannot be empty.")

    # Parse the raw email header
    message = Parser(policy=policy.default).parsestr(raw_header)

    # Extract authentication results
    authentication_results = message.get_all(
        "Authentication-Results", []
    )

    # Extract email information
    email_data = {
        "from": message.get("From"),
        "to": message.get("To"),
        "subject": message.get("Subject"),
        "date": message.get("Date"),
        "message_id": message.get("Message-ID"),
        "authentication_results": authentication_results
    }

    return email_data
