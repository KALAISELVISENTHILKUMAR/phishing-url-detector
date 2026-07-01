"""
app.py
------
Flask web application providing a simple UI to check whether a URL looks
like phishing. All analysis is local/lexical — no request is ever made to
the submitted URL.
"""

from flask import Flask, render_template, request
from detector.model import PhishModel

app = Flask(__name__)
model = PhishModel()


@app.route("/", methods=["GET", "POST"])
def index():
    result = None
    error = None

    if request.method == "POST":
        url = request.form.get("url", "").strip()
        if not url:
            error = "Please enter a URL."
        else:
            try:
                result = model.predict(url)
            except FileNotFoundError:
                error = (
                    "Model not trained yet. Run `python train_model.py` "
                    "first, then restart the app."
                )

    return render_template("index.html", result=result, error=error)


@app.route("/api/check", methods=["POST"])
def api_check():
    """JSON API endpoint: POST {"url": "..."} -> prediction result."""
    data = request.get_json(silent=True) or {}
    url = data.get("url", "").strip()
    if not url:
        return {"error": "Missing 'url' field"}, 400
    try:
        result = model.predict(url)
    except FileNotFoundError:
        return {"error": "Model not trained. Run train_model.py first."}, 503
    return result


if __name__ == "__main__":
    app.run(debug=True)
