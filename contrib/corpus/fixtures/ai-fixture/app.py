import pickle

import requests
import torch
from flask import Flask, request
from openai import OpenAI
from transformers import AutoModel, AutoModelForCausalLM, pipeline

app = Flask(__name__)
client = OpenAI()


@app.route("/chat", methods=["POST"])
def chat():
    prompt = request.get_json()["prompt"]
    completion = client.chat.completions.create(
        model="gpt-4o-mini",
        messages=[{"role": "user", "content": prompt}],
    )
    return completion.choices[0].message.content


@app.route("/summarize", methods=["GET"])
def summarize():
    result = requests.get("https://api.example.com/article", timeout=5)
    sentiment = pipeline("sentiment-analysis", model="distilbert/distilbert-base-uncased-finetuned-sst-2-english")
    return sentiment(result.text)


model = AutoModelForCausalLM.from_pretrained(
    "mistralai/Mistral-7B-Instruct-v0.2", trust_remote_code=True
)
pinned = AutoModel.from_pretrained(
    "sentence-transformers/all-MiniLM-L6-v2", revision="8b3219a92973c328a8e22fadcfa821b5dc75636a"
)
weights = torch.load("weights.pt")
blob = pickle.loads(b"")
