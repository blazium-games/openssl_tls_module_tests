# openssl_tls_module_tests

<p align="center"><img src=".github/readme/card.png" width="100%" alt="OpenSSL TLS module tests for Blazium Engine"></p>

**OpenSSL TLS:** OpenSSL as the engine's TLS and DTLS backend.

Main classes: `PacketPeerOpenSSLDTLS`, `DTLSServerOpenSSL`.

## Watch it run

<a href="https://github.com/blazium-games/blazium-assets/blob/main/Marketing/Videos/modules/module-openssl-tls-walkthrough.mp4"><img src=".github/readme/results.png" width="100%" alt="The OpenSSL TLS tests running on Blazium 0.9.83"></a>

Recorded on 2026-12-19 with the released Blazium 0.9.83 editor for Windows (Godot 4.8 line): **18 tests, 212 checks, none failing.** [Watch the walkthrough](https://github.com/blazium-games/blazium-assets/blob/main/Marketing/Videos/modules/module-openssl-tls-walkthrough.mp4) (28 s). It shows the test files, the code of one test and the real run, with nothing typed by hand.

Run the same tests yourself from this folder. The [Blazium CLI](https://blazium.app/download/cli) downloads the exact editor version and gives you its path, so you test on the same build as the recording:

```bash
blazium-cli install 0.9.83
"$(blazium-cli editors path 0.9.83)" --headless --path . -s run_tests.gd
```

In PowerShell:

```powershell
blazium-cli install 0.9.83
& (blazium-cli editors path 0.9.83) --headless --path . -s run_tests.gd
```

To try another build, install it by version number (`blazium-cli install <version>`) and pass that number to `editors path`. `blazium-cli editors` lists what you have installed.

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
