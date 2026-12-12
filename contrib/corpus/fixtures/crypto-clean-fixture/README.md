# crypto-clean-fixture

The negative control of the crypto corpus: a Go module whose uses are all
correct. It digests with SHA-256, authenticates with HMAC-SHA-256, seals
with AES-256-GCM and a random nonce, and speaks TLS 1.3 only. No
cryptographic finding may fire anywhere in the tree; the inventory is
supposed to name its assets.
