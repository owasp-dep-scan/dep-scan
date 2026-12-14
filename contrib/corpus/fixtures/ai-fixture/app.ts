import express from "express";
import OpenAI from "openai";

const app = express();
const client = new OpenAI();

app.post("/draw", async (req, res) => {
  const completion = await client.chat.completions.create({
    model: "gpt-4o-mini",
    messages: [{ role: "user", content: req.body.prompt }],
  });
  res.send(completion.choices[0]?.message?.content ?? "");
});
