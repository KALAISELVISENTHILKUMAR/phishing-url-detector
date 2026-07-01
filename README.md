# PhishGuard — Phishing URL Detector 🛡️

PhishGuard is a machine-learning + heuristic based tool that analyzes a URL
and predicts whether it is **legitimate** or **phishing**. It ships with:

- A **feature-extraction engine** that pulls 20+ lexical/structural signals
  out of any URL (IP-based host, `@` symbols, excessive subdomains, URL
  length, HTTPS usage, suspicious keywords, hyphens, etc.)
- A **Random Forest classifier** trained on a labeled sample dataset
- A **CLI** for quick single-URL checks
- A **Flask web app** with a simple UI for interactive checks
- **Unit tests** for the feature extractor

This is an educational/defensive security project — it does **not** send
any network requests to the URL being checked. All analysis is done purely
on the URL string itself (lexical/structural analysis), so it's safe to run
against untrusted links.

---

## 🚀 Features

| Feature | Description |
|---|---|
| IP address detection | Flags URLs that use a raw IP instead of a domain |
| `@` symbol detection | Common trick to hide the real destination |
| URL length | Phishing URLs tend to be abnormally long |
| Subdomain count | Excess subdomains (`login.secure.paypal.verify.xyz.com`) |
| HTTPS check | Absence of HTTPS is a mild risk signal |
| Suspicious keywords | "verify", "login", "update", "secure", "account", etc. |
| Hyphen count in domain | Phishing domains often use many hyphens |
| URL shortener detection | bit.ly, tinyurl, etc. |
| Digit ratio in domain | High digit ratio is suspicious |
| Double slash redirect | `//` appearing after position 7 |

---

## 📂 Project Structure

```
phishing-url-detector/
├── app.py                  # Flask web app
├── cli.py                  # Command-line interface
├── train_model.py          # Trains and saves the ML model
├── requirements.txt
├── detector/
│   ├── __init__.py
│   ├── features.py         # Feature extraction logic
│   └── model.py            # Model load/predict wrapper
├── data/
│   └── sample_urls.csv     # Labeled sample dataset (url, label)
├── templates/
│   └── index.html          # Web UI
├── static/
│   └── style.css
├── tests/
│   └── test_features.py    # Unit tests
├── .gitignore
└── LICENSE
```

---

## 🔧 Installation

```bash
git clone https://github.com/<your-username>/phishing-url-detector.git
cd phishing-url-detector
pip install -r requirements.txt
```

## 🏋️ Train the model

```bash
python train_model.py
```

This reads `data/sample_urls.csv`, extracts features, trains a
`RandomForestClassifier`, and saves it to `detector/phish_model.joblib`.

## 🖥️ Command-line usage

```bash
python cli.py "http://paypal-secure-login.verify-account.tk/update"
```

Output:
```
URL: http://paypal-secure-login.verify-account.tk/update
Prediction: PHISHING (confidence: 91.4%)
Risk factors:
  - No HTTPS
  - Suspicious keyword: 'verify'
  - Suspicious keyword: 'secure'
  - Suspicious keyword: 'login'
  - Suspicious keyword: 'update'
  - Uncommon top-level domain
```

## 🌐 Run the web app

```bash
python app.py
```

Then open `http://127.0.0.1:5000` in your browser and paste any URL to
check it.

## 🧪 Run tests

```bash
python -m pytest tests/
```

---

## 📊 Dataset

`data/sample_urls.csv` contains a small hand-curated set of legitimate and
phishing-style URLs for demonstration/training purposes. For production use,
swap in a larger labeled dataset such as PhishTank or OpenPhish exports
(both are public feeds you can download separately).

## ⚠️ Disclaimer

This project is for **educational purposes**. It performs static/lexical
analysis only and should not be relied upon as the sole line of defense
against phishing. Always combine automated tools with user awareness
training and enterprise-grade email/web security gateways.

## 📄 License

MIT License — see [LICENSE](LICENSE).
