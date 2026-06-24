"""
app.py - Flask Web Server
--------------------------
Connects the HTML UI to the analyzer backend.
Runs a local web server on http://localhost:5000
"""

from flask import Flask, render_template, request, jsonify
from analyzer import analyze

app = Flask(__name__)

@app.route("/")
def home():
    # Serves the main HTML page
    return render_template("index.html")

@app.route("/analyze", methods=["POST"])
def analyze_url():
    # Gets URL from the form submission
    data = request.get_json()
    url = data.get("url", "").strip()

    if not url:
        return jsonify({"error": "No URL provided"})

    # Add https:// if missing
    # Add https:// if missing (but not for file:// URLs)
    if not url.startswith("http://") and not url.startswith("https://") and not url.startswith("file://"):
        url = "https://" + url

    # Run the analyzer
    report = analyze(url)

    # Build response
    response = {
        "url": url,
        "final_verdict": report["final_verdict"],
        "modules": report["modules"]
    }

    return jsonify(response)

if __name__ == "__main__":
    # debug=True means server restarts automatically when you change code
    app.run(debug=True, port=5000)