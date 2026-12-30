# oidc-caep-risc-go

A confidential OpenID Connect relying party for a traditional Go application, and a CAEP and RISC receiver on one Shared Signals poll stream. Authorization Code with PKCE (S256) is required. Client authentication is `client_secret_basic`, `client_secret_post`, or `private_key_jwt`. A public client (`none`) is refused.

`signals` defaults to on. `signals: false` turns CAEP and RISC off: the receiver does not start, transmitter metadata is not required, and the authorization request does not include `ssf.read` or `ssf.manage`. `DEFAULT_SCOPES` still names those two scopes. They are removed after that default is applied. The shipped demo omits `signals`, so they stay on.

The license is the MIT License in `LICENSE`. A release happens when the library's files changed since the last release's tag: `release.yml` takes one patch above the highest published version, publishes it, and creates the matching tag and GitHub Release. A change to tests, the demo, or the docs releases nothing. To choose a version or start a new minor, raise `VERSION`; the version is stamped in CI and is not committed, so the manifests can trail what is published. `develop` and `main` are the branches the test workflow runs.

Go 1.27. JOSE is `github.com/lestrrat-go/jwx/v4` v4.9.0 (core only: no extension module is imported) wherever it has a released algorithm, behind two tables: `jwsProviders` (`joseprovider.go`, shared word for word apart from the package line with saml2-sp-go, wsfed-caep-go and gnap-caep-risc-go) and `jweProviders` (`jweprovider.go`). A row is `standard` (jwx) or `iya` (this library's code, dispatched before jwx is called; nothing is written into jwx's process-wide registries, and `TestJOSELeavesTheJWXRegistryAlone` and `TestJWELeavesTheJWXRegistriesAlone` hold that). HMAC is `crypto/hmac`, outside the shared table. jwx's indirect requirements are `lestrrat-go/dsig` v1.5.1 and the pre-release `option/v3` v3.0.0-alpha1 (MIT, no cryptography). ES256K is an iya row on decred `secp256k1` until jwx core has ES256K without a process-wide registration. Base64url is decoded by `joseDecode` (the alphabet only, then strict), and the JWE header is parsed with `joseObject`, which refuses a repeated member name and trailing data. A row moves to standard only when a released jwx version supports it and its vectors pass; the `...IyaRowsAndWhatTheyWaitFor` tests list the iya rows. The policy (allow-lists, key by `kid`, key fit, RSA ≥ 2048, HMAC secret length, no HMAC on a SET, crit/zip refusals, the uniform JWE error, strict base64url) stays in the callers. The rest of the cryptography is the standard library, plus `github.com/cloudflare/circl` (Ed448, SLH-DSA, ML-KEM-512, X448 HPKE) and decred `secp256k1` (ES256K signing, `secp256k1ecdsa.Sign`).

## Layout

| Path | What it is |
|---|---|
| package `oidc` | The library. `FromFile`, `Authorize`, `Complete`. |
| `*_test.go` | `go test ./...`. A stub provider and a stub transmitter. No live iya-sts. `trust_chain_test.go`: the install script writes the whole chain to `tlsCa`'s path; the library trusts an HTTPS provider through that file, checks the host name, and refuses a forged leaf before the real CAs. |
| `demo` | `demo/main.go` and `demo/public/`. Config is `demo/oidc.json`. Message pages (errors, a failed sign-in) go through `message()`, an `html/template`, never string concatenation; `demo/main_test.go` checks it escapes the problem text. |
| `scripts` | `configure_iya_sts.py` registers the confidential client (with `oauthIdTokenSignedResponseAlg` RS256, matching the default allow-list) and writes the listener CA trust chain to the file `tlsCa` names. `--pep` (bare means local) also registers the embedded PEP; the certificate CN is the service account's name. `trust_chain.py` holds `save_trust_chain()` and refreshes that file. `live_iya_sts.py` is the live sign-in, separate from the unit suite. |
| `docs/remote-pep.md` | How to configure and call the embedded PEP. |
| `Dockerfile`, `docker-compose.yml` | The demo image. Compose uses host networking. |

## Usage

```go
rp, err := oidc.FromFile("oidc.json")
request, err := rp.Authorize()
who, err := rp.CompleteSession(query, request, sessionID) // or Complete, without the cache
access, err := rp.SessionAccessToken(sessionID)
```

Keep the transaction (`State`, nonce, code verifier, `ACRValues`) until the browser returns. Tokens stay in this process.

## The client profile (issue #17)

Shared with the six sibling libraries: same JSON keys, same defaults. `applySettings` (`config.go`) is the one place the defaults and the redirect rule live; `ResolveConfig` and `Create` both call it, so a client created directly gets what a file gets. Keys: `par` and `dpop` (`auto`/`always`/`never`), `dpopKey`, `idTokenSigningAlgs` (default `["RS256"]`, intersected with what the provider advertises, `none` never), `idTokenSignedResponseAlg` (one pinned alg), `requireIdTokenTypAndAtHash` (default true), `acrValues`, `clockToleranceSec` 30, `maxIdTokenAgeSec` 600. Redirect URIs: https, or http on `localhost`, `127.0.0.1`, `[::1]`; `allowInsecure` does not widen that, and `AuthorizeOptions.RedirectURI` is checked too. `require_pushed_authorization_requests` forces PAR.

DPoP is `dpop.go`: an ES256 key generated in memory, or `dpopKey` of any type `signkeys.go` signs with except Ed448 (rcbj/iya-sts#2708) with `dpopAlg`, checked against `dpop_signing_alg_values_supported`, proofs on PAR and token requests (`postForm`) and on resource calls (`resourceSend`: UserInfo, `ResourceRequest`, the SSF receiver with `ReceiverOptions.Client`), one retry on `use_dpop_nonce`, the latest nonce per origin. `token()` refuses a `token_type` that does not match whether a proof was sent.

The session cache is `sessions.go`: `CompleteSession`, `SessionAccessToken` (refresh at 30 s or less left; a failed refresh deletes the entry, error code `session`), `RemoveSession`, a replaceable `SessionStore`. The demo uses it, and its receiver passes `Client: rp`. Since #70 (`docs/token-cache.md` is the one description of every option and default): everything goes through `sessionCache` in `sessions.go`, over a byte `CacheStore` (`cache_store.go`; `MemoryCacheStore` has CAS and the size bound) with `cacheCodec` (`cache_crypto.go`: AES-256-GCM envelopes, AAD `iya-token-cache/v1`|namespace|slot|kid, HMAC slot keys, `CacheKeyProvider`), or over an application `SessionStore` (plaintext, SHA-256 slots, one warning, no index). `MemorySessionStore` is a `MemoryCacheStore` plus a `RandomCacheKeyProvider`. Lifetimes (`sessionIdleTimeoutSec`, `sessionAbsoluteLifetimeSec`) are checked in `readSession`; the refresh writes by `swap` (CAS) and re-reads after `invalid_grant`. The subject/sid/email index is in the store (`oidc-index`), and the receiver clears it through `RevokeCachedSessions` for `CacheRevocationEvents` when `ReceiverOptions.Cache` (default `Client`) is set. `redact.go` gives every secret-holding type `Format`/`String`/`GoString`; JSON is not redacted on purpose. `HardenProcess`/`LockMemory` (`hardening*.go`) are opt-in. `token_cache_test.go` holds all of it.

A `pep` section is off unless present (`pep.go`, `docs/remote-pep.md`). **The PEP is compiled only with the build tag `iyapep`**: `pep.go` and `demo/pep.go` carry it, `pep_off.go` and `demo/pep_off.go` are the build without it (a `pep` section is refused at load, naming the tag), and `pep_hook.go` is all the rest of the library sees of the PEP, so no other file imports `iya-pep-go`. A new use of the PEP goes through `embeddedPEP` in `pep_hook.go`, or `go list -deps .` without the tag starts naming iya-pep-go. `Create` builds `github.com/rcbj/iya-pep-go` and calls `Start`. `Decide` with no section is Unavailable, HTTP 403, never a Permit and never an error. The assertion key is refused when its RFC 7638 thumbprint (`PEMThumbprint`) matches the relying-party key or the DPoP key. This library has no Shared Signals TLS client key. The receiver adds `pep-policies-changed` when the PEP wants events, PATCHes a reused stream, and Add Subject / Remove Subject are on unless `ssf.addSubjects` is false. The demo's `/attribute-protected` and `/orders/{id}` ask the PEP. `go.mod` requires the module by its released version (`v0.1.0`), never by a commit; the test stage runs `go test ./...` without the tag and with `-tags iyapep`, the demo stage builds with the tag, and the PEP tests do not skip.

The stub provider in `rp_test.go` has a knob per rule (`dpopAlgs`, `asNonce`, `rsNonce`, `acr`, `noTyp`, `noAtHash`, `iatAhead`, `expiresIn`, `forceType`, `refreshFails`, `requirePAR`, `idAlgs`) and verifies DPoP proofs; `profile_test.go` holds the tests for each point. The stub transmitter checks DPoP when `dpopToken` is set.

## Tests

```bash
docker build --target test .
```

The `test` stage runs `go test ./...` and `go test -tags iyapep ./...` in `golang:1.27-bookworm`. GitHub Actions uses that command. Do not run the Go toolchain on the host. The demo image does not run the suite.

The stub tests do not start iya-sts. `python3 scripts/live_iya_sts.py` does. It starts iya-sts when `IYA_STS_URL` is unset, copies this checkout to a scratch build context without `demo/generated`, builds the demo image from it as a fresh clone would be, runs the install script against that copy (which writes the `tlsCa` chain), builds the image again (which bakes the chain in), checks the image's `/app/demo/generated/idp-ca.pem` equals the saved chain, starts the demo with no CA mount and `TLS_CA_REFRESH=0` (only the client secret is mounted), signs in, and requires a credential-change event and a session-revoked event on `GET /live-status`. The second event ends the local session. It never binds port 3000 or 8081. Secrets reach `docker run` as `-e NAME`, never `-e NAME=value`. The nightly workflow runs the unit suite and this script. `.github/workflows/nightly.yml` runs at 07:18 UTC (`18 7 * * *`) and on `workflow_dispatch`. `IYA_STS_IMAGE` starts a fresh container from an image already built; without it or `IYA_STS_URL` the script clones and builds iya-sts `main`. `LIVE_STS_PORT` defaults to 18559 and `LIVE_DEMO_PORT` to 18659; the script refuses 3000, 8081, and 18481 through 18495. Registration runs `scripts/configure_iya_sts.py` with the host's stdlib python3, never Go. Always use a fresh iya-sts: a second registration of the same client fails.

## The iya-sts trust chain (`tlsCa`)

`tlsCa` in `demo/oidc.json` names the iya-sts TLS listener CA trust chain the library trusts. The default is `generated/idp-ca.pem`, relative to `demo/`. The value may also be `file:<path>`, `env:<NAME>`, or the PEM itself. The library adds every certificate in it to the system trust store (`x509.CertPool.AppendCertsFromPEM` reads every PEM block, so the whole chain works and the root alone does too), keeps Go's normal chain verification, and checks the host name against the certificate's SANs (DNS name or IP literal). There is no pin shortcut: a forged leaf sent in front of the real CA certificates is refused.

`scripts/configure_iya_sts.py`, the install script, writes that file on every run. It saves the whole chain iya-sts publishes at `GET /tls/server-certificate` (leaf, TLS Issuing CA, Intermediate, Root), or the chain from the TLS handshake when that path does not answer. It prints the path, the trust anchor's subject and its SHA-256 fingerprint. Compare the anchor with the Root CA on iya-sts's PKI page.

The demo image build copies that file into the image at `/app/demo/generated/idp-ca.pem`, so the image trusts that iya-sts with no bind mount and no fetch. Run the install script before you build the image. Rebuild the image after running the install script against a different iya-sts. `.dockerignore` admits only that file from `demo/generated`; the client secret and a generated test-user password stay out of the image. A build with no chain file yet (a fresh clone, CI) still succeeds; the image then has no `tlsCa` file.

The mechanism is `COPY demo demo` in the final stage, after the Go binary is built, plus `.dockerignore`'s `demo/generated/*` and `!demo/generated/idp-ca.pem`. Do not replace it with a COPY that names the file or globs for it: when the file is absent, both BuildKit and the classic builder fail. A directory COPY of `demo/` (which always exists) succeeds in both. A new chain changes only that last layer; the binary is not rebuilt.

The container entrypoint also refreshes the file from the provider at start, because a development iya-sts makes a new CA when it restarts. A failed refresh keeps the file from the build. `TLS_CA_REFRESH=0` turns the refresh off. `python3 scripts/trust_chain.py --config demo/oidc.json` refreshes it by hand.

When the install script creates the test user and iya-sts generates its password, the password is written to `demo/generated/<user>.password` (created 0600), not printed; only that path is. No script prints the client secret, the path of the file that holds it, or a plan built from it: `--dry-run` shows `<client secret>`, and the client-secret file is created 0600.

## Demo

`docker-compose.yml` sets `network_mode: host`. The process binds `PORT`, default 3000. `ENV PORT=3000` in the image keeps an unset value on 3000, and the health check calls `http://127.0.0.1:$PORT/healthz` (not `$$PORT`, which the shell expands to its process ID).

```sh
docker compose up --build
```

`GET /healthz` returns `ok`. `GET /` is the page. `GET /login` redirects to the provider. `GET /callback` completes the sign-in. `POST /logout` ends the local session. `GET /live-status` reports the sign-in and the Shared Signals events this process has accepted. It does not include tokens.

A loopback redirect follows `PORT` in the running server and in `scripts/configure_iya_sts.py`. Any other host is left as written. An explicit `--public-url` or a non-empty `PUBLIC_URL` replaces the origin and keeps the path. The running container's `PORT` wins over the shell's when the script registers the application. `pollIntervalMs` is a millisecond pause, not a port.

Open `http://127.0.0.1:$PORT` after the provider is up. Do not bind port 3000 or 8081 while another demo or iya-sts is already using them.

## Signature algorithms

HMAC ID tokens (HS256/384/512, only when named) need a client secret of at least the hash's output, 32/48/64 octets (RFC 7518 section 3.2): `hmacSecretLongEnough` in `idtoken.go` refuses a shorter one with the `signature` error before any MAC is computed, counting octets, and `TestHMACIDTokenNeedsASecretAsLongAsTheHash` covers one octet short and exactly long enough. Node and C do the same. A client registered with a short secret must be given a new one.

`sigalgs.go` holds the iya rows' arithmetic (Ed448, SLH-DSA, the composite ML-DSA verification) (shared, word for word apart from the package line, with the other Go auth libraries). `jwkFitsAlg` decides which JWKs may verify an algorithm. A new algorithm goes on the allow-list only with a vector in `testdata/sig-interop` that verifies; `sig_vectors_test.go` fails otherwise. README *Signature algorithms* (also the docs site's home page, which pages.yml builds from README) is the one list: a table naming every algorithm, with the notes on composites, keys, refusals, the HMAC secret minimum, the hash-claim table, runtime and interop vectors; keep it in step with `algSpecs` and `SupportedJWSAlgs`, and `TestEveryListedJWSAlgorithmHasAPassingVector` holds it. The ID token hash claims (`at_hash`, `c_hash`, `s_hash`) take their hash from the explicit table `idTokenClaimHashes`, never from the digits in the algorithm name; `hashclaim_test.go` tests every row.

README *Signature algorithms* also has `### Signed by the library`, then *Encryption algorithms* and the *Other cryptography* line (#58, updated by #60). #60: the library signs the `private_key_jwt` assertion (`ApplyClientAuth` → `compactJWS` → `SignJWS`, key from `loadSigningKey` in `rp.go`'s `Create`, `privateKeyAlg` checked against the key and `token_endpoint_auth_signing_alg_values_supported`, `privateKeyKid`) and DPoP proofs (`dpopKey.proof`) with every algorithm iya-sts accepts: `signkeys.go` (shared, apart from the package line, with gnap-caep-risc-go) loads PKCS #8/SEC 1/PKCS #1/private JWK keys, refuses RSA < 2048, curves other than P-256/384/521/secp256k1 (by OID) and X25519/X448, and signs RS*/PS*/ES*/ES256K/EdDSA/ML-DSA/SLH-DSA/the seven composites. It decrypts JWE ID Tokens and UserInfo (`jwe.go`, `jwe_rp.go`: RSA-OAEP-256, ECDH-ES(+KW), ML-KEM(+KW) with KMAC256, every HPKE suite iya-sts offers; CBC only with `allowCbcJwe`; nested JWS required; one uniform error) with `encryptionKeys`; `EncryptionJWKS` and `GenerateEncryptionKey` serve registration. `TestJWEVectors` (vectors in `testdata/outbound/jwe`), `TestSignVerifyEveryOfferedAlgorithm` and `oidc_signing_test.go` hold it; `OUTBOUND_ARTIFACTS=<dir>` writes iya-sts harness input (run it locally, CI cannot). With `-tags iyapep` iya-pep-go signs the PEP's own assertion and proofs (ES256 or RS256). It builds no request object. Change those sections when any of this code changes.

## Releases

A Go module publishes through its tag. A release happens when the library's files changed since the last release's tag: `release.yml` takes one patch above the highest published version, publishes it, and creates the matching tag and GitHub Release. A change to tests, the demo, or the docs releases nothing. To choose a version or start a new minor, raise `VERSION`; the version is stamped in CI and is not committed, so the manifests can trail what is published. `release.yml` then asks the module proxy to fetch the version.

## Notes another agent kept about this repository

On rcbj's workstation the Grok agent records what it learns about this repository outside the repository: topic files under `~/.grok/memory-v2/` (the iya-sts and id-proto-debugger workspaces hold most of the library and iya-pep notes) and the full text of its sessions in `~/.grok/sessions/session_search.sqlite` (table `session_docs`). Before deciding something was never recorded, search them: `grep -ril TERM ~/.grok/memory-v2/workspaces/*/topics ~/.grok/memory-v2/global/topics`. They may be out of date; check what they say against this repository.
