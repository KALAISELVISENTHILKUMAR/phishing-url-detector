"""
cli.py
------
Command-line interface for checking a single URL.

Usage:
    python cli.py "http://example.com/login"
"""

import sys
from detector.model import PhishModel


def main():
    if len(sys.argv) < 2:
        print('Usage: python cli.py "<url>"')
        sys.exit(1)

    url = sys.argv[1]
    model = PhishModel()

    try:
        result = model.predict(url)
    except FileNotFoundError as e:
        print(str(e))
        sys.exit(1)

    verdict = "PHISHING" if result["is_phishing"] else "LEGITIMATE"
    print(f"URL: {result['url']}")
    print(f"Prediction: {verdict} (confidence: {result['confidence']:.1%})")

    if result["reasons"]:
        print("Risk factors:")
        for reason in result["reasons"]:
            print(f"  - {reason}")
    else:
        print("No obvious risk factors detected.")


if __name__ == "__main__":
    main()
