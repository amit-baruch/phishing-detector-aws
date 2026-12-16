from __future__ import annotations

import argparse
import json
from datetime import datetime, timezone
from pathlib import Path

from inspector import analyze_email


HISTORY_FILE = Path("scan_history.json")


def append_history(file_path: str, result: dict) -> None:
    history: list[dict] = []
    if HISTORY_FILE.exists():
        try:
            history = json.loads(HISTORY_FILE.read_text(encoding="utf-8"))
        except json.JSONDecodeError:
            history = []

    entry = {
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "file": file_path,
        "sender": result["sender"],
        "subject": result["subject"],
        "verdict": result["verdict"],
        "risk_score": result["risk_score"],
        "risk_level": result["risk_level"],
        "is_phishing": result["is_phishing"],
        "findings_count": len(result["findings"]),
    }
    history.append(entry)
    HISTORY_FILE.write_text(json.dumps(history, indent=2, ensure_ascii=False), encoding="utf-8")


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
    append_history(str(path), result)

    print("=== Email Phishing Scan Summary ===")
    print(f"File:        {path}")
    print(f"Sender:      {result['sender']}")
    print(f"Subject:     {result['subject']}")
    print(f"Verdict:     {result['verdict']}")
    print(f"Risk Score:  {result['risk_score']}/100 ({result['risk_level']})")
    print("\nDetected Indicators:")

    if result["findings"]:
        for idx, item in enumerate(result["findings"], start=1):
            print(f"  {idx}. [{item['category']}] {item['message']} (+{item['points']} pts)")
    else:
        print("  None")


if __name__ == "__main__":
    main()