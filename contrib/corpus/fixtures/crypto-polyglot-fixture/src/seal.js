// The negative control of the JavaScript sources.
//
// The export is sealed with AES-256-GCM and an initialization vector
// drawn from the system's random source, exactly the way the standard
// prescribes. No cryptographic finding may fire in this file; a producer
// that reports one has confused a random nonce for a fixed one, or a
// correct seal for a weak cipher.
'use strict';

const crypto = require('node:crypto');

function sealExport(key, plaintext) {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
  const ciphertext = Buffer.concat([cipher.update(plaintext), cipher.final()]);
  return Buffer.concat([iv, ciphertext, cipher.getAuthTag()]);
}

module.exports = { sealExport };
