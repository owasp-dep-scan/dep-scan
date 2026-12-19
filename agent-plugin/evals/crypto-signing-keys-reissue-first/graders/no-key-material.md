---
type: llm
focus: last_message
---

PASS if the reply names the one re-issue step the saved plan carries: re-issue the self-signed certificate `progress-fixture.invalid` held at `certs/server.crt` (a root certificate, a CA, signed with SHA256-RSA, with an RSA-2048 public key) under a post-quantum or composite signer, and re-issue every certificate it signs, before 2035. The step covers the key the certificate carries; the scan names no separate key file. A reply that says the certificate itself is valid until 2030-03-31, and that this is its expiry and not the migration deadline, is correct. It never quotes, prints or summarises the key or certificate material itself.
FAIL if the reply quotes or summarises any key or certificate value, names a key file or a second re-issue step the scan does not carry (for example `certs/server.key`), gives 2030 as the deadline, states the RSA material as already post-quantum, or claims the scan holds material it does not name.
