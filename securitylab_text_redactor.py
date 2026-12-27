"""Text Redactor - mask sensitive data before sharing logs or screenshots."""
import re
from collections import Counter

PATTERNS = [
    ("EMAIL",   re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")),
    ("CARD",    re.compile(r"\b(?:\d[ -]?){13,16}\b")),
    ("API_KEY", re.compile(r"\b(?:sk|pk|api|key|token)[-_][A-Za-z0-9\-_]{12,}\b", re.I)),
    ("IP",      re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")),
    ("PHONE",   re.compile(r"(?<!\d)(?:\+91[\s-]?)?[6-9]\d{9}(?!\d)")),
]

def mask_value(label: str, value: str) -> str:
    if label == "EMAIL":
        name, _, domain = value.partition("@")
        return f"{name[:2]}***@{domain}"
    if label == "CARD":
        digits = re.sub(r"\D", "", value)
        return f"**** **** **** {digits[-4:]}"
    if label == "PHONE":
        return value[:3] + "*****" + value[-2:]
    if label == "IP":
        return value.rsplit(".", 1)[0] + ".*"
    return value[:4] + "***[REDACTED]"

def redact(text: str):
    counts = Counter()
    for label, pattern in PATTERNS:
        def repl(m, label=label):
            counts[label] += 1
            return mask_value(label, m.group(0))
        text = pattern.sub(repl, text)
    return text, counts

def main():
    print("=== Text Redactor ===\n")
    log = ("User shabd.vyas@example.com logged in from 192.168.1.42, phone +91 9876543210, "
           "paid with card 4242 4242 4242 4242, key sk-live-9f8e7d6c5b4a3210 used.")
    print("Before:\n ", log)
    cleaned, counts = redact(log)
    print("\nAfter:\n ", cleaned)
    print("\nRedactions:", dict(counts), "| total:", sum(counts.values()))
    print("\nLesson: redact before pasting logs into chats, tickets or screenshots.")

if __name__ == "__main__":
    main()
