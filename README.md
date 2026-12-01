# Secure Email Authentication Gateway

A Python-based email authentication analysis system that evaluates email security using **SPF, DKIM, and DMARC**.

## Features

- Extracts email headers such as From, To, and Subject.
- Checks SPF DNS records.
- Evaluates SPF authentication results.
- Generates RSA keys for DKIM signing.
- Signs sample emails and verifies local DKIM signatures.
- Checks DMARC DNS records.
- Evaluates SPF and DKIM domain alignment.
- Combines authentication results into one analysis.
- Provides a Flask-based web interface.
- Detects invalid email input.

## Technologies Used

- Python
- Flask
- DNS (dnspython)
- SPF (pyspf)
- DKIM (dkimpy)
- Cryptography
- tldextract
- HTML and CSS

## Project Structure

```text
Secure-Email-Authentication-Gateway/
│
├── app.py
├── requirements.txt
├── README.md
├── .gitignore
│
├── src/
│   ├── email_parser.py
│   ├── spf_checker.py
│   ├── dkim_checker.py
│   ├── dmarc_checker.py
│   └── authentication_engine.py
│
├── templates/
│   └── index.html
│
├── static/
│   └── style.css
│
├── samples/
│   ├── sample_email.txt
│   └── signed_sample_email.txt
│
├── tests/
│   ├── test_email_parser.py
│   ├── test_spf_checker.py
│   ├── test_spf_evaluation.py
│   ├── test_dkim_checker.py
│   ├── test_dmarc_checker.py
│   ├── test_dmarc_alignment.py
│   ├── test_authentication_engine.py
│   ├── test_invalid_email.py
│   └── sign_sample_email.py
│
└── keys/ 
```

## Installation

1. Clone the repository:

```bash
git clone YOUR_REPOSITORY_URL
```

2. Navigate into the project:

```bash
cd Secure-Email-Authentication-Gateway
```

3. Create a virtual environment:

```bash
python -m venv .venv
```

4. Activate it on Windows:

```powershell
.venv\Scripts\Activate.ps1
```

5. Install dependencies:

```bash
pip install -r requirements.txt
```

## Run the Application

```bash
python app.py
```

Open the application in your browser:

http://127.0.0.1:5000/

## Testing

Run individual tests from the project root:

```bash
python tests/test_email_parser.py
python tests/test_spf_checker.py
python tests/test_spf_evaluation.py
python tests/test_dkim_checker.py
python tests/test_dmarc_checker.py
python tests/test_dmarc_alignment.py
python tests/test_authentication_engine.py
python tests/test_invalid_email.py
```

## Authentication Overview

- **SPF:** Checks whether a sending IP address is authorized by a domain's SPF policy.
- **DKIM:** Verifies an email's cryptographic signature using a public key.
- **DMARC:** Evaluates SPF/DKIM authentication and domain alignment against the From domain.

## Demonstration Scope and Limitations

This project demonstrates authentication checks using DNS lookups and controlled local test data.

- SPF and DMARC DNS records can be queried for publicly configured domains.
- DKIM signing and verification use a locally generated test key pair.
- The demonstration does not publish DNS records or send emails through a real email provider.
- SPF alignment currently uses the From domain as a demonstration substitute because the application does not capture the SMTP envelope MAIL FROM domain.
- Local DKIM verification is intended for the project's test signatures, not arbitrary external DKIM signatures.

Real-world deployment requires control of a sending domain, correct DNS configuration, SMTP integration, and production-grade authentication handling.

## Security Notes

- Private DKIM keys must never be uploaded to GitHub.
- Virtual environments and generated key files are excluded using `.gitignore`.
- Sample domains and IP addresses are used for testing.

## Project Status

Developed as an educational project to understand and demonstrate email authentication using SPF, DKIM, and DMARC.