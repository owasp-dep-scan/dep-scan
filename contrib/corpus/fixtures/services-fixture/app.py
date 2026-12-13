from flask import Flask, request

import requests

app = Flask(__name__)


@app.route("/public", methods=["GET"])
def public():
    query = request.args.get("q", "")
    response = requests.get(
        "https://api.example.com/search", params={"q": query}, timeout=5
    )
    return response.text


@app.route("/internal", methods=["GET"])
def internal():
    response = requests.get("https://internal.example.com/data", timeout=5)
    return response.text


@app.route("/healthz", methods=["GET"])
def healthz():
    return "ok"
