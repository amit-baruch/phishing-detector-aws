from __future__ import annotations

import argparse
import json
from datetime import datetime, timezone
from pathlib import Path

from inspector import analyze_email

def main() -> None:
    parser = argparse.ArgumentParser(description="Scan an email text file for phishing indicators.")
    parser.add_argument("email_file", help="Path to the text file containing the email content")
    args = parser.parse_args()

    path = Path(args.email_file)
    if not path.exists():
        print(f"Error: File not found -> {path}")
        raise SystemExit(1)

    raw_text = path.read_text(encoding="utf-8")
    result = analyze_email(raw_text)

    print("=== Email Phishing Scan Summary ===")
    print(f"File:        {path}")
    print(f"Sender:      {result['sender']}")
    print(f"Subject:     {result['subject']}")
    print(f"Verdict:     {result['verdict']}")
    print(f"Risk Score:  {result['risk_score']} ({result['risk_level']})")
    print("\nDetected Indicators:")

    if result["findings"]:
        for idx, item in enumerate(result["findings"], start=1):
            print(f"  {idx}. [{item['category']}] {item['message']} (+{item['points']} pts)")
    else:
        print("  None")


if __name__ == "__main__":
    main()