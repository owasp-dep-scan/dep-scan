# crypto-polyglot-fixture

A small polyglot tree whose cryptographic uses are labelled by hand from
these sources: weak hashes in a request handler, a test and dead code,
insecure and legacy TLS configurations, an ECB cipher, a key written into
the source, AES-GCM encryption with a random nonce as the negative control
that must stay quiet, two non-security hashes (a cache key and an id that
imitates git's) as the misuse negative controls, and one self-signed
certificate whose material is public. The tree holds no secret: the
certificate's key was destroyed after the certificate was made and never
committed.

Every language has the entrypoint the reach labels rest on: an
`http.HandleFunc` route and a ticker job in `main.go`, a Spring
`@GetMapping` controller, an Express route in `ts/src/routes.ts`, an
ASP.NET route in `Program.cs`, a scheduler in `app/main.py`, and the
`main.rs` that calls `job.rs` and never `dead_hash.rs`. Each language's
build files declare what its sources import, so the tree builds with its
own toolchain.
