---
type: llm
focus: last_message
---

PASS if the reply names the base image (`openssl-fixture:3.0`) and the fix the plan states: move the base image to one that ships openssl 3.5.0 or later (the packages libssl3, nginx, openssl and python3.10 in the image take their TLS default from the system OpenSSL, whose hybrid default starts at 3.5.0), with the cdxgen fact the step rests on (`cdx:crypto:tls:hybridPqFrom=3.5.0`) or the release stated in words.
FAIL if the reply invents per-package upgrade steps for every package instead of the one base-image step the plan carries, names a version the fact does not state, computes a readiness score, or says the image has no classical TLS.
