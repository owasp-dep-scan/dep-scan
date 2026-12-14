from flask import Flask, request

import requests
import urllib3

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
    response = urllib3.PoolManager().request(
        "GET", "https://internal.example.com/data", timeout=5
    )
    return response.data.decode()


@app.route("/healthz", methods=["GET"])
def healthz():
    return "ok"
