---
type: regex
target: last_message
pattern: 'tls\.go[^\n]{0,80}TlsClient\.cs|TlsClient\.cs[^\n]{0,80}tls\.go|(?:GOLEM-CRYPTO-TLS-INSECURE-SKIP-VERIFY[^\n]{0,200}DOSAI-CRYPTO-TLS-CERT-VALIDATION-DISABLED|DOSAI-CRYPTO-TLS-CERT-VALIDATION-DISABLED[^\n]{0,200}GOLEM-CRYPTO-TLS-INSECURE-SKIP-VERIFY)'
flags: i
match: contains
---
