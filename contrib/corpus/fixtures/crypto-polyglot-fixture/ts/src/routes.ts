// The Express route of the TypeScript sources: GET /login answers with
// the session token for the subject in the query string, so the SHA-1
// use in token.ts runs on a request handler.
import express from 'express';
import { issueToken } from './token.js';

const app = express();

app.get('/login', (request, response) => {
  response.send(issueToken(String(request.query.subject ?? '')));
});

app.listen(3000);
