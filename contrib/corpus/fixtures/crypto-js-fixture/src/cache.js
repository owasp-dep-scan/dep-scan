// The cache key of the fixture. The key hashes the request's query
// string with MD5. The hash only spreads keys across cache buckets and
// never protects data, so the use is a non-security one, but it is still
// a weak-hash occurrence and the label records it as one.
'use strict';

const crypto = require('node:crypto');

function buildKey(query) {
  return crypto.createHash('md5').update(query).digest('hex');
}

module.exports = { buildKey };
