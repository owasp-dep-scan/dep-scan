// The transport the fixture's client uses: the agent accepts every
// server certificate, which is the misuse this file is labelled for.
'use strict';

const https = require('node:https');

function insecureAgent() {
  return new https.Agent({ rejectUnauthorized: false });
}

module.exports = { insecureAgent };
