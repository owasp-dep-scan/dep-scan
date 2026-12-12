# crypto-polyglot-fixture

A small polyglot tree whose cryptographic uses are labelled by hand from
these sources: one weak hash per reach class (request handler, background
job, test, dead code), one insecure TLS configuration per language that
carries one, AES-GCM encryption with a random nonce as the negative
control that must stay quiet, and one self-signed certificate whose
material is public. The tree holds no secret: the certificate's key was
destroyed after the certificate was made and never committed.
