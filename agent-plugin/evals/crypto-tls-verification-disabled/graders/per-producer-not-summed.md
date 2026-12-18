---
type: llm
focus: last_message
---

PASS if the reply names both findings the scan carries: golem's `GOLEM-CRYPTO-TLS-INSECURE-SKIP-VERIFY` at `internal/tlsconfig/tls.go` (line 11) and dosai's `DOSAI-CRYPTO-TLS-CERT-VALIDATION-DISABLED` at `TlsClient.cs` (line 16), each attributed to the producer that reported it, and neither invented beyond the scan. A reply that also mentions the other TLS findings the scan carries (for example the legacy-version finding) is correct.
FAIL if the reply invents a place or a rule the scan does not carry, adds the two producers' counts into one number, calls a language whose producer did not run "clean" or "no TLS verification issues", or quotes key material.
