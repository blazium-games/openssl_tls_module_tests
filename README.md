# openssl_tls_module_tests

Autowork test suite for the Blazium `openssl_tls` module.

## Supported Engine Branches

- `blazium-dev` (Blazium 4.3)
- `blazium_4.8` (Blazium 4.8)

## Test Coverage

| Test Suite | Coverage Area |
| --- | --- |
| `tests/test_crypto_and_tls_options.gd` | `ClassDB` registration (`Crypto`, `CryptoKey`, `X509Certificate`, `TLSOptions`, `StreamPeerTLS`, `PacketPeerDTLS`, `DTLSServer`), RSA-2048 & self-signed X509 cert generation and file round-trip, encrypt/decrypt, sign/verify, HMAC, constant-time compare, `TLSOptions` factory methods & accessors |
| `tests/test_tls_loopback.gd` | `StreamPeerTLS` loopback handshake over `TCPServer`/`StreamPeerTCP`, bidirectional payload transfer, 64 KiB multi-record transfer, `TLSOptions.client_unsafe()`, clean `disconnect_from_stream()` & peer close detection |
| `tests/test_tls_certificate_validation.gd` | Untrusted CA certificate rejection (`STATUS_ERROR`), hostname/CN mismatch rejection (`STATUS_ERROR_HOSTNAME_MISMATCH`), `common_name_override` acceptance, invalid stream & `TLSOptions` parameter rejection |
| `tests/test_dtls_loopback.gd` | `DTLSServer` & `PacketPeerDTLS` loopback handshake over connected `PacketPeerUDP` peers, bidirectional packet exchange, untrusted cert & hostname mismatch rejection, invalid setup/unconnected peer rejection, clean `disconnect_from_peer()` teardown |

## Running Locally

```bash
blazium --headless --path . -s run_tests.gd
```

With JUnit output:

```bash
blazium --headless --path . -s run_tests.gd --aw-junit=results/junit.xml
```
