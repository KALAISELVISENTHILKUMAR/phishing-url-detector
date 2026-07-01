import sys
import os

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from detector.features import extract_features, explain


def test_legit_url_features():
    feats = extract_features("https://www.google.com")
    assert feats["has_https"] == 1
    assert feats["has_ip"] == 0
    assert feats["has_at_symbol"] == 0


def test_ip_based_url_detected():
    feats = extract_features("http://192.168.1.1/login")
    assert feats["has_ip"] == 1


def test_at_symbol_detected():
    feats = extract_features("http://google.com@malicious.com/login")
    assert feats["has_at_symbol"] == 1


def test_suspicious_keywords_counted():
    feats = extract_features(
        "http://secure-login-verify-account.tk/update"
    )
    assert feats["num_suspicious_keywords"] >= 3


def test_shortener_detected():
    feats = extract_features("http://bit.ly/3xJ29aQ")
    assert feats["is_shortener"] == 1


def test_uncommon_tld_detected():
    feats = extract_features("http://free-gift-cards.xyz/claim")
    assert feats["has_uncommon_tld"] == 1


def test_explain_returns_reasons_for_phishy_url():
    reasons = explain("http://192.168.0.1/paypal-secure-login-verify.tk")
    assert len(reasons) > 0
    assert any("IP" in r for r in reasons)


def test_explain_returns_few_reasons_for_clean_url():
    reasons = explain("https://www.python.org/downloads")
    assert isinstance(reasons, list)
