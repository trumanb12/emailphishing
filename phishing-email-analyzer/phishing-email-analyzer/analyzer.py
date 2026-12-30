"""Phishing email analyzer.

Usage:  python analyzer.py samples/phish_password_reset.eml
"""
import sys
from email import policy
from email.parser import BytesParser
from email.utils import parseaddr
from html.parser import HTMLParser
from urllib.parse import urlparse

# Domains we expect real email from. Lookalikes get compared to these.
TRUSTED_DOMAINS = ["northbank.example", "shopwell.example"]

URGENT_PHRASES = ["urgent", "immediately", "suspended", "within 24 hours",
                  "verify your account", "final notice"]


# ---------------------------------------------------------------
# Helpers (already done). Read these so you can explain them.
# ---------------------------------------------------------------

def load_email(path):
    """Open an .eml file and return a message object."""
    with open(path, "rb") as f:
        return BytesParser(policy=policy.default).parse(f)


def get_domain(address):
    """'Bob <bob@Site.com>' -> 'site.com'. Returns '' if there isn't one."""
    email_address = parseaddr(str(address or ""))[1]
    if "@" not in email_address:
        return ""
    return email_address.split("@")[-1].lower()


def get_url_domain(url):
    """'https://www.site.com/login' -> 'site.com'. Returns '' if not a URL."""
    url = url.strip()
    if "://" not in url:
        url = "https://" + url
    try:
        domain = urlparse(url).hostname or ""
    except ValueError:
        return ""
    if domain.startswith("www."):
        domain = domain[4:]
    # Plain words like "Click here" are not domains
    if "." not in domain or " " in domain:
        return ""
    return domain


def get_body(msg):
    """Return the email's body text (HTML if there is any)."""
    part = msg.get_body(preferencelist=("html", "plain"))
    return part.get_content() if part else ""


class LinkFinder(HTMLParser):
    """Collects (visible text, real URL) for every <a> tag."""

    def __init__(self):
        super().__init__()
        self.links = []
        self.url = None
        self.text = ""

    def handle_starttag(self, tag, attrs):
        if tag == "a":
            self.url = dict(attrs).get("href") or ""
            self.text = ""

    def handle_data(self, data):
        if self.url is not None:
            self.text += data

    def handle_endtag(self, tag):
        if tag == "a" and self.url is not None:
            self.links.append((self.text.strip(), self.url))
            self.url = None


def get_links(msg):
    """Return a list of (visible text, real URL) pairs."""
    finder = LinkFinder()
    finder.feed(get_body(msg))
    return finder.links


# ---------------------------------------------------------------
# Checks (your job). Each returns a list of (points, reason) pairs.
# An empty list means nothing suspicious was found.
# ---------------------------------------------------------------

def check_auth(msg):
    """CHECK 1: Did the sender fail SPF, DKIM or DMARC?

    Add (20, reason) for each one that failed.
    """
    findings = []
    header = str(msg.get("Authentication-Results", "")).lower()
    for name in ["spf", "dkim", "dmarc"]:
        if name + "=fail" in header:
            findings.append((20, name.upper() + " failed"))
    return findings


def check_reply_to(msg):
    """CHECK 2: Do replies go to a different domain than the sender's?

    Add (15, reason) if there is a Reply-To and its domain is different.
    """
    findings = []
    sender = get_domain(msg["From"])
    reply = get_domain(msg["Reply-To"])
    if reply and reply != sender:
        findings.append((15, f"Replies go to {reply}, not {sender}"))
    return findings


def check_links(msg):
    """CHECK 3: Does a link show one site but open another?

    Add (25, reason) for each mismatch. Skip links whose visible text
    isn't a web address, like "Click here".
    """
    findings = []
    for text, url in get_links(msg):
        shown = get_url_domain(text)
        actual = get_url_domain(url)
        if shown and shown != actual:
            findings.append((25, f"Link shows {shown} but opens {actual}"))
    return findings


def check_lookalike(msg):
    """CHECK 4: Is the sender's domain imitating a trusted one?

    Example: n0rthbank.example uses a zero for the letter o.
    Add (40, reason) if undoing swaps like 0->o and 1->l turns an
    untrusted domain into a trusted one.
    """
    findings = []
    sender = get_domain(msg["From"])
    fixed = sender.replace("0", "o").replace("1", "l")
    if sender not in TRUSTED_DOMAINS and fixed in TRUSTED_DOMAINS:
        findings.append((40, f"{sender} looks like {fixed}"))
    return findings


def check_urgency(msg):
    """CHECK 5: Does it pressure the reader?

    Add (5, reason) for each URGENT_PHRASES match in the subject or body.
    """
    findings = []
    text = (str(msg["Subject"]) + " " + get_body(msg)).lower()
    for phrase in URGENT_PHRASES:
        if phrase in text:
            findings.append((5, f"Urgent language: '{phrase}'"))
    return findings


# ---------------------------------------------------------------
# Scoring and report (already done)
# ---------------------------------------------------------------

CHECKS = [check_auth, check_reply_to, check_links, check_lookalike, check_urgency]


def analyze(msg):
    """Run every check. Returns (score out of 100, list of findings)."""
    findings = []
    for check in CHECKS:
        findings.extend(check(msg))
    score = min(100, sum(points for points, reason in findings))
    return score, findings


def get_verdict(score):
    if score >= 60:
        return "HIGH RISK"
    if score >= 30:
        return "SUSPICIOUS"
    return "LOW RISK"


def main():
    if len(sys.argv) != 2:
        print("Usage: python analyzer.py <email.eml>")
        sys.exit(1)

    msg = load_email(sys.argv[1])
    score, findings = analyze(msg)

    print(f"From:    {msg['From']}")
    print(f"Subject: {msg['Subject']}")
    print(f"Score:   {score}/100 - {get_verdict(score)}")
    for points, reason in findings:
        print(f"  +{points:<3} {reason}")
    if not findings:
        print("  No red flags found.")


if __name__ == "__main__":
    main()
