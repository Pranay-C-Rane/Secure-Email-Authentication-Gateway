
from flask import Flask, render_template, request
from src.email_parser import parse_email_header
from src.authentication_engine import analyze_email

app = Flask(__name__)


@app.route("/", methods=["GET", "POST"])
def home():

    result = None
    error = None

    if request.method == "POST":

        raw_email = request.form.get("email_header", "").strip()
        sender_ip = request.form.get("sender_ip", "").strip()
        helo_domain = request.form.get("helo_domain", "").strip()

        try:
            if not raw_email:
                raise ValueError("Please enter an email header.")

            if not sender_ip or not helo_domain:
                raise ValueError("Sender IP and HELO domain are required.")

            parsed_data = parse_email_header(raw_email)

            analysis = analyze_email(
                raw_email,
                sender_ip,
                helo_domain
            )

            result = {
                "email": parsed_data,
                "authentication": analysis
            }

        except Exception as exc:
            error = str(exc)

    return render_template(
        "index.html",
        result=result,
        error=error
    )


if __name__ == "__main__":
    app.run(debug=False, host="127.0.0.1")
