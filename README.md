# oidc-caep-risc-go

A confidential OpenID Connect relying party for a traditional Go application, and a CAEP and RISC receiver on one Shared Signals poll stream. Authorization Code with PKCE (S256) is required. Client authentication is `client_secret_basic`, `client_secret_post`, or `private_key_jwt`. A public client (`tokenEndpointAuthMethod` `"none"`) is refused. The library uses the Go standard library for HTTP, JSON and most signatures, plus `cloudflare/circl` and `decred/dcrd` secp256k1 for the algorithms the standard library lacks; see [Signature algorithms](#signature-algorithms) for what it verifies and signs, and [Encryption algorithms](#encryption-algorithms).

JSON configuration keys match the Python library `oidc-caep-risc`. `signals` omitted or `true` keeps CAEP and RISC on. `signals: false` does not start the receiver, does not require transmitter metadata, and drops `ssf.read` and `ssf.manage` from the scope list after the default scopes are applied. `DEFAULT_SCOPES` still names those two scopes. The shipped demo leaves `signals` on (the key is omitted).

The license is MIT. A release happens when the library's files changed since the last release's tag: `release.yml` takes one patch above the highest published version, publishes it, and creates the matching tag and GitHub Release. A change to tests, the demo, or the docs releases nothing. To choose a version or start a new minor, raise `VERSION`; the version is stamped in CI and is not committed, so the manifests can trail what is published.

The defaults follow one client profile, shared with the other six libraries: PKCE S256, `state`, `nonce`, RFC 9207 `iss`, PAR when the provider offers it, DPoP when the provider offers ES256, RS256 ID tokens, a required `typ` and `at_hash`, `acr` enforced when requested, and a per-session token cache. See *Settings and defaults*.

## Usage

```go
package main

import "github.com/rcbj/oidc-caep-risc-go"

func main() {
    rp, err := oidc.FromFile("oidc.json")
    if err != nil {
        panic(err)
    }
    request, err := rp.Authorize()
    if err != nil {
        panic(err)
    }
    // redirect the browser to request.URL; keep State, Nonce, and CodeVerifier
    who, err := rp.Complete(query, request)
    _ = who
}
```

Tokens stay in this process. Keep the transaction until the browser returns (`State`, `Nonce`, `CodeVerifier`, `RedirectURI`, `ACRValues`).

## Settings and defaults

The same defaults and rules apply whether the client is loaded with `FromFile` / `ResolveConfig` or created directly with `Create`. `Create` works on a copy of the map it is given.

| Key | Default | Meaning |
|---|---|---|
| `par` | `auto` | `auto` pushes the authorization request when the provider has a PAR endpoint; `always` fails at creation without one; `never` does not push. When the provider's metadata says `require_pushed_authorization_requests: true`, `never` fails at creation and `auto` always pushes. |
| `dpop` | `auto` | DPoP (RFC 9449). `auto` uses it when the provider's `dpop_signing_alg_values_supported` lists the key's algorithm (ES256 for the generated key); `always` fails at creation when it does not; `never` sends no proofs. A configured `dpopKey` or `dpopAlg` the provider does not list fails at creation under `auto` too. |
| `dpopKey` | none | The DPoP private key: PEM or a private JWK (inline, `file:`, `env:`, or a path in a configuration file), of any type listed under [Signed by the library](#signed-by-the-library) except Ed448 (refused until [rcbj/iya-sts#2708](https://github.com/rcbj/iya-sts/issues/2708)). Without it the client generates a P-256 key when it is created and holds it in memory only. Name one when several processes share sign-ins. |
| `dpopAlg` | the key's | The DPoP algorithm, among those the key signs (an RSA key: `RS*`/`PS*`). |
| `privateKey`, `privateKeyAlg`, `privateKeyKid` | the key's algorithm; the JWK's `kid` | The `private_key_jwt` key (PEM or private JWK), the assertion's `alg` (must fit the key and, when the provider lists `token_endpoint_auth_signing_alg_values_supported`, be on it; without it the key decides: RSA `RS256`, EC its curve's `ES*`, an AKP key its `alg`), and the `kid` the assertion header carries (none unless set or the JWK has one). |
| `encryptionKeys` | none | The client's private encryption keys: a JWK Set or a list of private JWKs (inline, or `file:`/`env:`/a path to a JWK Set), each with a `kid` and `use` `enc` or none. With them an encrypted (five-part) ID Token or UserInfo response is decrypted; see [Encryption algorithms](#encryption-algorithms). `EncryptionJWKS()` is the public set to register; `GenerateEncryptionKey(alg, kid)` makes one. |
| `allowCbcJwe` | `false` | Admit `A128CBC-HS256`, `A192CBC-HS384` and `A256CBC-HS512` content encryption (iya-sts's `crypto.allowCbcJwe`). |
| `idTokenEncryptedResponseAlg`/`Enc`, `userinfoEncryptedResponseAlg`/`Enc` | none | When set, the registered pair the JWE must use. |
| `idTokenSigningAlgs` | `["RS256"]` | The ID token algorithm allow-list. Each algorithm must also be advertised by the provider (the others are dropped; none left fails at creation). `none` is never accepted. A symmetric algorithm (`HS256`...) is accepted only when it is named here, and the client secret must be at least 32/48/64 octets for HS256/384/512. The algorithms are listed under [Signature algorithms](#signature-algorithms). |
| `idTokenSignedResponseAlg` | none | One pinned algorithm; it replaces the allow-list and must be advertised. |
| `requireIdTokenTypAndAtHash` | `true` | The ID token header must carry `typ` `JWT` or `application/jwt` (any case), and when the token response carries an access token the ID token must carry a matching `at_hash`. `false` checks each only when present. |
| `acrValues` | none | A list (or a space-separated string). When set, or when `AuthorizeOptions.ACRValues` is given, the request carries `acr_values`, the transaction keeps them (`Transaction.ACRValues`), and the ID token from the code exchange must carry an `acr` that is one of them. A refresh does not re-check `acr`. |
| `clockToleranceSec` | `30` | Clock skew allowed on `exp`, `nbf`, `iat` and `auth_time`. An `iat` more than this in the future is refused. |
| `maxIdTokenAgeSec` | `600` | The oldest `iat` accepted. |
| `redirectUri`, `postLogoutRedirectUri` | | `https`, or `http` on a loopback host (`localhost`, `127.0.0.1`, `[::1]`). `allowInsecure` does not relax this. `AuthorizeOptions.RedirectURI` is held to the same rule. |

### DPoP

With DPoP on, a proof (`typ` `dpop+jwt`, the public key as `jwk`, `jti`, `htm`, `htu` without query or fragment, `iat`) goes on every request to the PAR endpoint and the token endpoint (code, refresh and client-credentials grants), and `dpop_jkt` goes on the authorization request (in the PAR body when PAR is used). The token response's `token_type` must then be `DPoP` (any case); without a proof it must be `Bearer`. A mismatch is refused.

`UserInfo`, `ResourceRequest(method, url, accessToken, tokenType, headers, body)` and every call the Shared Signals receiver makes to the transmitter (with `ReceiverOptions.Client`) send a DPoP-bound token as `Authorization: DPoP <token>` with a proof carrying `ath`. A 400 `use_dpop_nonce` from the authorization server, or a 401 with `WWW-Authenticate: DPoP error="use_dpop_nonce"` from a resource server, is retried once with the `DPoP-Nonce` the response gave; the latest nonce is kept per server origin and sent on the next proof. `DPoPEnabled()` and `DPoPThumbprint()` report the state.

### The session token cache

```go
login, err := rp.CompleteSession(query, request, sessionID) // "" makes a handle: login.Session
access, err := rp.SessionAccessToken(sessionID)             // Access{AccessToken, TokenType, ...}
err = rp.RemoveSession(sessionID)                           // sign-out
```

`CompleteSession` is `Complete` that also keeps the sign-in's tokens under a session identifier the application chooses. `SessionAccessToken` returns the cached access token while it has more than 30 seconds left; otherwise it refreshes (with a DPoP proof when DPoP is on), stores the new tokens and returns them. A failed refresh removes the entry and returns an `OidcError` with `Code` `session`. `RemoveSession` clears an entry; a receiver created with `ReceiverOptions{Client: rp}` clears the entry of every session an event ends (a CAEP `session-revoked`). The default store is `MemorySessionStore`; `rp.SetSessionStore(store)` replaces it with any `SessionStore` (`Get`, `Set`, `Delete`), for example one shared across processes.

### The Shared Signals receiver

`ReceiverOptions{Client: rp, Scope: "ssf.manage"}` makes every transmitter call with `rp`'s client-credentials token for that scope, as a DPoP-bound token with proofs when DPoP is on. `Headers` still works when `Client` is nil.

## The embedded remote PEP

A `pep` section, present only when you want one, builds [`iya-pep-go`](https://github.com/rcbj/iya-pep-go) inside this process. `Decide` returns Unavailable when the section is absent, when no policy is held, when iya-sts cannot be reached, or when the engine faults. That is a refusal: `HTTPStatus` is 200 only for a Permit and 403 otherwise. It does not return an error for those failures. A missing sign-in is a Deny and the PDP is not asked.

```go
import "github.com/rcbj/iya-pep-go"

decision := rp.Decide(login, pep.Access{}.Of("read", "order", id), userinfo)
if decision.IsPermit() {
    // carry out decision.Obligations(), then serve the page
}
_ = decision.HTTPStatus()
```

The PEP's key is its own. This library refuses a `pep.assertionKey` whose thumbprint equals the `private_key_jwt` key or the DPoP key. It holds no Shared Signals TLS client key. `docs/remote-pep.md` is the setup: `scripts/configure_iya_sts.py --pep` (a bare `--pep` is local), the catalogue row, and the demo's `GET /attribute-protected` and `GET /orders/42`.

**The PEP is optional, and compiled only with the `iyapep` build tag** (`go build -tags iyapep`), as Rust's library has an optional `pep` feature. Without the tag nothing links `github.com/rcbj/iya-pep-go`, `rp.Pep()`, `rp.Decide` and `rp.DecideSession` do not exist, and a configuration with a `pep` section is refused at load: `pep is configured, and this build has no embedded PEP: build with -tags iyapep (github.com/rcbj/iya-pep-go)`. `go.mod` requires the module by its released version (`v0.1.0`), never by a commit. The Docker test stage runs the suite without the tag and with it, the demo image is built with it, and the PEP tests do not skip.

## Signature algorithms

What the library verifies, then what it signs itself. What it encrypts is under [Encryption algorithms](#encryption-algorithms).

### Verified

`VerifyCompactJWS` (Security Event Tokens) and the ID token validator (ID tokens and signed UserInfo responses) verify exactly these. The ID token allow-list `idTokenSigningAlgs` defaults to `["RS256"]`; every name on it must also be advertised by the provider.

| Algorithm | Kind | Verified on | Notes |
|---|---|---|---|
| `RS256` | RSA PKCS#1 v1.5, SHA-256 | Security Event Tokens, ID tokens, signed UserInfo | RSA key of at least 2048 bits |
| `RS384` | RSA PKCS#1 v1.5, SHA-384 | Security Event Tokens, ID tokens, signed UserInfo | RSA key of at least 2048 bits |
| `RS512` | RSA PKCS#1 v1.5, SHA-512 | Security Event Tokens, ID tokens, signed UserInfo | RSA key of at least 2048 bits |
| `PS256` | RSA-PSS, SHA-256 | Security Event Tokens, ID tokens, signed UserInfo | RSA key of at least 2048 bits |
| `PS384` | RSA-PSS, SHA-384 | Security Event Tokens, ID tokens, signed UserInfo | RSA key of at least 2048 bits |
| `PS512` | RSA-PSS, SHA-512 | Security Event Tokens, ID tokens, signed UserInfo | RSA key of at least 2048 bits |
| `ES256` | ECDSA P-256, SHA-256 | Security Event Tokens, ID tokens, signed UserInfo | fixed-width `r || s`; key `crv` P-256 |
| `ES384` | ECDSA P-384, SHA-384 | Security Event Tokens, ID tokens, signed UserInfo | fixed-width `r || s`; key `crv` P-384 |
| `ES512` | ECDSA P-521, SHA-512 | Security Event Tokens, ID tokens, signed UserInfo | fixed-width `r || s`; key `crv` P-521 |
| `ES256K` | ECDSA secp256k1, SHA-256 | Security Event Tokens, ID tokens, signed UserInfo | RFC 8812; key `crv` secp256k1 |
| `EdDSA` | EdDSA on Ed25519 and Ed448 | Security Event Tokens, ID tokens, signed UserInfo | RFC 8037; the key's `crv` decides, and a key is used only for its own curve |
| `Ed25519` | EdDSA on Ed25519 (fully specified, RFC 9864) | Security Event Tokens, ID tokens, signed UserInfo | OKP key, `crv` Ed25519 |
| `ML-DSA-44` | ML-DSA (FIPS 204, pure) | Security Event Tokens, ID tokens, signed UserInfo | `AKP` key (RFC 9964) whose `alg` names it |
| `ML-DSA-65` | ML-DSA (FIPS 204, pure) | Security Event Tokens, ID tokens, signed UserInfo | `AKP` key whose `alg` names it |
| `ML-DSA-87` | ML-DSA (FIPS 204, pure) | Security Event Tokens, ID tokens, signed UserInfo | `AKP` key whose `alg` names it |
| `SLH-DSA-SHA2-128s` | SLH-DSA (FIPS 205, pure) | Security Event Tokens, ID tokens, signed UserInfo | `AKP` key whose `alg` names it |
| `SLH-DSA-SHAKE-128s` | SLH-DSA (FIPS 205, pure) | Security Event Tokens, ID tokens, signed UserInfo | `AKP` key whose `alg` names it |
| `ML-DSA-44-ES256` | composite ML-DSA + ECDSA P-256 | Security Event Tokens, ID tokens, signed UserInfo | -07, and -03 encodings |
| `ML-DSA-65-ES256` | composite ML-DSA + ECDSA P-256 | Security Event Tokens, ID tokens, signed UserInfo | -07, and -03 encodings |
| `ML-DSA-65-ES384` | composite ML-DSA + ECDSA P-384 | Security Event Tokens, ID tokens, signed UserInfo | -07, and -03 encodings |
| `ML-DSA-87-ES384` | composite ML-DSA + ECDSA P-384 | Security Event Tokens, ID tokens, signed UserInfo | -07, and -03 encodings |
| `ML-DSA-44-Ed25519` | composite ML-DSA + Ed25519 | Security Event Tokens, ID tokens, signed UserInfo | -07, and -03 encodings |
| `ML-DSA-65-Ed25519` | composite ML-DSA + Ed25519 | Security Event Tokens, ID tokens, signed UserInfo | -03 name |
| `ML-DSA-87-Ed448` | composite ML-DSA + Ed448 | Security Event Tokens, ID tokens, signed UserInfo | -03 name |
| `HS256` | HMAC SHA-256 | ID tokens, signed UserInfo (only when named in `idTokenSigningAlgs`) | client secret of at least 32 octets |
| `HS384` | HMAC SHA-384 | ID tokens, signed UserInfo (only when named in `idTokenSigningAlgs`) | client secret of at least 48 octets |
| `HS512` | HMAC SHA-512 | ID tokens, signed UserInfo (only when named in `idTokenSigningAlgs`) | client secret of at least 64 octets |

- **Composites.** draft-ietf-jose-pq-composite-sigs: the -07 encoding and the -03 raw encodings (ECDSA `x || y` keys and `r || s` signatures) are both accepted, and both halves must verify. ML-DSA-65-Ed25519 and ML-DSA-87-Ed448 are -03 names. ML-DSA-44/65/87 are registered (RFC 9964); SLH-DSA and the composite names are draft names.
- **Keys.** A key is chosen by `kid` when the token names one, and must fit the algorithm: an EC key's `crv` is its curve, an OKP key's `crv` its curve, an AKP key's `alg` names it, and a key's own `alg` and `use` (when present) must agree. An RSA key under 2048 bits is refused.
- **Refused.** `none`, always. HS256/384/512 on a Security Event Token (a transmitter signs with its private key), and on ID tokens unless `idTokenSigningAlgs` names them.
- **HMAC client secret.** For HS256/384/512 the client secret is the key and must be at least the hash's output: 32, 48 or 64 octets (RFC 7518 section 3.2), counted in octets. A shorter one makes every such ID token fail with the `signature` error before any MAC is computed, so a client registered with a short secret must be given a new one.
- **`at_hash`, `c_hash`, `s_hash`.** The hash comes from an explicit per-algorithm table (`idTokenClaimHashes` in `idtoken.go`), never from the digits in the name: SHA-256/384/512 for RS/PS/ES/HS by their size, SHA-256 for ES256K, SHA-512 for EdDSA on either curve and for `Ed25519`, ML-DSA-44 SHA-256, ML-DSA-65 SHA-384, ML-DSA-87 SHA-512, SLH-DSA SHA-256, ML-DSA-44-ES256 and ML-DSA-65-ES256 SHA-256, ML-DSA-65-ES384 and ML-DSA-87-ES384 SHA-384, the Ed25519 composites SHA-512, ML-DSA-87-Ed448 SHAKE256 with 114 octets of output.
- **Runtime.** Go 1.27 or later (`go.mod`): RSA, ECDSA, Ed25519, HMAC and ML-DSA (`crypto/mldsa`) are the standard library's. Ed448 and SLH-DSA come from [`github.com/cloudflare/circl`](https://github.com/cloudflare/circl) v1.6.5 (BSD-3-Clause), secp256k1 from [`github.com/decred/dcrd/dcrec/secp256k1/v4`](https://github.com/decred/dcrd) v4.4.1 (ISC); the standard library has neither.
- **Interop.** `testdata/sig-interop` holds vectors produced by iya-sts's own signer (data only). `sig_vectors_test.go` runs every one through the Security Event Token receiver and the ID token signature check, and `TestEveryListedJWSAlgorithmHasAPassingVector` fails when an algorithm on an allow-list has no vector that verifies.

### Signed by the library

The library signs two things: the `private_key_jwt` client assertion and the DPoP proof. It builds no request object (JAR): with PAR it pushes the plain authorization parameters as a form, and the authorization request carries `client_id` and `request_uri` only. It signs nothing for Shared Signals. The `iyapep` build tag adds only the embedded PEP's own signatures (last row).

| What is signed | Algorithms offered | Default | Key types / sizes | How it is chosen (config option) |
|---|---|---|---|---|
| `private_key_jwt` client assertion (RFC 7523: header `alg`, `typ` `JWT`, `kid` when `privateKeyKid` is set or the private JWK has one; `iss` = `sub` = the client ID, `aud` = the provider's `issuer`, a random UUID v4 `jti`, `iat`, `exp` 60 s later). Sent to the token endpoint (code, refresh, client credentials) and the PAR endpoint. (`ApplyClientAuth` → `compactJWS` → `SignJWS`, `clientauth.go`/`keys.go`; key from `loadSigningKey` in `rp.go`'s `Create`) | `RS256`, `RS384`, `RS512` (RSASSA-PKCS1-v1_5), `PS256`, `PS384`, `PS512` (RSASSA-PSS, salt the hash length), `ES256`, `ES384`, `ES512`, `ES256K` (ECDSA, fixed-width `r \|\| s`), `EdDSA` (Ed25519 or Ed448, the key's curve), `ML-DSA-44`, `ML-DSA-65`, `ML-DSA-87` (pure, empty context, hedged), `SLH-DSA-SHA2-128s`, `SLH-DSA-SHAKE-128s` (pure, empty context, randomized), `ML-DSA-44-ES256`, `ML-DSA-65-ES256`, `ML-DSA-65-ES384`, `ML-DSA-87-ES384`, `ML-DSA-44-Ed25519` (draft-ietf-jose-pq-composite-sigs-07 encoding: `0x04 \|\| x \|\| y` key, DER ECDSA half), `ML-DSA-65-Ed25519`, `ML-DSA-87-Ed448` (-03 names) | the key's: RSA `RS256`, EC P-256/384/521 `ES256`/`ES384`/`ES512`, secp256k1 `ES256K`, Ed25519 and Ed448 `EdDSA`, an AKP key its own `alg` | PEM PKCS #8 (chosen by the algorithm OID: RSA, EC P-256/P-384/P-521/secp256k1, Ed25519, Ed448, ML-DSA-44/65/87 per RFC 9881, SLH-DSA-SHA2-128s/SHAKE-128s per RFC 9909, the RFC 10073 composite OIDs), PKCS #1 (`RSA PRIVATE KEY`), SEC 1 (`EC PRIVATE KEY`), or a private JWK (JSON string or object; `AKP` with `alg` and `priv`: the 32-octet ML-DSA seed, the 64-octet SLH-DSA key, or a composite's seed followed by the traditional key). RSA under 2048 bits is refused (send 3072: iya-sts product mode); EC curves are named by OID, so secp256k1 signs `ES256K` and brainpool, P-224 and other curves are refused; X25519/X448 keys are refused (`parseSigningKey`, `signkeys.go`). HS256/384/512 are not offered here (that is `client_secret_jwt`). | `tokenEndpointAuthMethod: "private_key_jwt"`, `privateKey`, `privateKeyAlg` (checked against the key and against the provider's `token_endpoint_auth_signing_alg_values_supported` when present), `privateKeyKid`. A mismatch fails at creation. |
| DPoP proof (RFC 9449: `typ` `dpop+jwt`, `jwk` (public only; an `AKP` key as `{"kty","alg","pub"}`), `jti`, `htm`, `htu`, `iat`, the origin's latest `nonce`, and `ath` on resource requests) (`dpopKey.proof`, `dpop.go`) | The same list, except `EdDSA` on Ed448: iya-sts refuses it until [rcbj/iya-sts#2708](https://github.com/rcbj/iya-sts/issues/2708), so an Ed448 `dpopKey` is refused at creation with an error naming the issue | `ES256` (the generated P-256 key); with `dpopKey` the key's algorithm | The generated EC P-256 key, held in memory; or `dpopKey` as for the assertion key | `dpop`, `dpopKey`, `dpopAlg`; the algorithm must be in the provider's `dpop_signing_alg_values_supported`. `dpop_jkt` is the RFC 7638 thumbprint (an AKP key over `alg`, `kty`, `pub`). |
| The embedded PEP's RFC 7523 assertion and its DPoP proofs (build tag `iyapep`; signed by `github.com/rcbj/iya-pep-go`, not by this library's code) | `ES256` for an EC P-256 key, `RS256` for an RSA key | follows the key | EC P-256, or RSA of 2048 bits or more | `pep.assertionKey`. Creation refuses the `private_key_jwt` key or the DPoP key here (JWK thumbprint). [docs/remote-pep.md](docs/remote-pep.md) has the detail. |

- **Interop:** `signkeys_test.go` signs with every offered algorithm and verifies with the library's own verifier (`TestSignVerifyEveryOfferedAlgorithm` fails if an offered algorithm has no passing test), and OpenSSL 3.5 keys in `testdata/signing-keys` load. `oidc_signing_test.go` makes a client assertion and DPoP proofs (with and without `ath`) for every algorithm; with `OUTBOUND_ARTIFACTS=<dir>` it writes them in the input format of iya-sts's harness (`sig-interop-vectors/outbound/tools/sts-verify.mjs`, image `iya-sts:outbound-5a5d6aa`), which accepts every one in development and product mode (`ES256K` only in development; product needs the realm to list it). CI cannot run the harness (the image is BUSL-1.1).

## Encryption algorithms

The library decrypts; it encrypts nothing. With `encryptionKeys` set, an ID Token (from the token endpoint, including a refresh) or a UserInfo response (`application/jwt`) that is a five-part compact JWE is decrypted (`openNested` in `jwe_rp.go`, `decryptJWE` in `jwe.go`) and must hold a signed JWT (signed, then encrypted: OpenID Connect Core 16.14), which then goes through the ordinary ID Token / UserInfo validation; an unsigned inner token is refused. Without `encryptionKeys` a JWE is refused. Every cryptographic failure (wrong key, tag, key wrap, padding, KEM ciphertext) is the one error "cannot be decrypted with this client's keys", whatever the cause. The key is chosen by the header's `kid` and the key's fit for the `alg` (RSA for RSA-OAEP-256, EC for ECDH-ES*, an `AKP` key whose `alg` is exactly the JWE `alg` for ML-KEM and the post-quantum HPKE suites, an EC/OKP key on the suite's curve for the classical HPKE suites). TLS is the platform's: Go's `crypto/tls` through `net/http`, TLS 1.2 or later when `tlsCa` names the provider's chain.

| Direction | What | Key management (`alg`) | Content encryption (`enc`) | Refused | Config |
|---|---|---|---|---|---|
| Decrypt | ID Token, UserInfo response | `RSA-OAEP-256` (RSA ≥ 2048); `ECDH-ES`, `ECDH-ES+A128KW`, `ECDH-ES+A192KW`, `ECDH-ES+A256KW` (P-256/384/521, RFC 7518 Concat KDF, `apu`/`apv` honoured); `ML-KEM-512`, `ML-KEM-768`, `ML-KEM-1024` (direct) and `ML-KEM-512+A128KW`, `ML-KEM-768+A192KW`, `ML-KEM-1024+A256KW` (draft-ietf-jose-pqc-kem-05 as iya-sts implements it: header `ek`, KMAC256 with AlgorithmID `enc` (direct) or `alg` (key wrap), 64-octet `d \|\| z` seed as `priv`); `HPKE-0` … `HPKE-16` Integrated and `HPKE-0-KE` … `HPKE-16-KE` except `HPKE-4-KE` and `HPKE-6-KE` (draft-ietf-jose-hpke-encrypt-22; X-Wing `HPKE-10`/`-11`, MLKEM768-P256 `HPKE-8`/`-9`, MLKEM1024-P384 `HPKE-12`/`-13`, ML-KEM `HPKE-14`/`-15`/`-16` with SHAKE256, DHKEM P-256/384/521, X25519, X448) | `A128GCM`, `A192GCM`, `A256GCM`; `A128CBC-HS256`, `A192CBC-HS384`, `A256CBC-HS512` only with `allowCbcJwe` (none for Integrated HPKE) | `RSA1_5`, `RSA-OAEP` (SHA-1), `dir`, `A*KW`, `A*GCMKW`, `PBES2-*`; `zip`; `crit`; CBC without `allowCbcJwe`; an alg/enc other than a registered `*EncryptedResponseAlg`/`Enc`; an unsigned inner token | `encryptionKeys`, `allowCbcJwe`, `idTokenEncryptedResponseAlg`/`Enc`, `userinfoEncryptedResponseAlg`/`Enc` |
| Encrypt | nothing | — | — | — | — |

- **Every HPKE suite iya-sts offers is supported**; none is missing. `HPKE-4-KE` and `HPKE-6-KE` do not exist (draft -22 removed them). Go's `crypto/hpke` does DHKEM(P-256/384/521, X25519), ML-KEM-768/1024 and the three hybrids with SHAKE256; ML-KEM-512 (`HPKE-14`, `ML-KEM-512*`) is `github.com/cloudflare/circl`'s FIPS 203 ML-KEM-512 with the draft-ietf-hpke-pq one-stage SHAKE256 key schedule written in `jwe.go`; DHKEM(X448) (`HPKE-5`, `HPKE-6`) is circl's HPKE. The hybrid suites (`HPKE-8` … `HPKE-13`) follow drafts whose names and layouts may change.
- **Registering with iya-sts:** make the keys (`GenerateEncryptionKey(alg, kid)`, one key per alg: iya-sts takes the first key that fits and ignores `kid`), put the private set in `encryptionKeys`, and register `EncryptionJWKS()` as the client's `jwks` together with `id_token_encrypted_response_alg`/`_enc` and `userinfo_encrypted_response_alg`/`_enc`. The ML-KEM and HPKE algs are accepted at registration and used only when the realm has **`keys.offerKemEncryption`** on (default off); iya-sts then never sends the token in clear if the key is missing. In product mode iya-sts sends CBC only with `crypto.allowCbcJwe`.
- **Interop:** `testdata/outbound/jwe` holds iya-sts's own JWE vectors (data only); `TestJWEVectors` decrypts every valid one, fails every wrong-key twin with the uniform error, and fails if an accepted `alg` or `enc` has no passing vector; `TestNestedIDTokenDecryptsThenVerifies` opens the X-Wing-encrypted ML-DSA-65 ID Token and verifies it.

**Other cryptography:** KMAC256 (NIST SP 800-185, for ML-KEM), the RFC 7518 Concat KDF and RFC 3394 AES Key Unwrap in `jwe.go`; PKCE `S256` only (`CodeChallengeS256`; the provider must list `S256` if it lists any method); DPoP `ath` = base64url(SHA-256(access token)); the DPoP key's JWK thumbprint (RFC 7638, SHA-256), sent as `dpop_jkt`; `state`, `nonce`, the PKCE verifier and a generated session handle are 32 octets from `crypto/rand`, base64url (`RandomToken`); the assertion and DPoP `jti` are random UUID v4s; authorization codes already redeemed are remembered for 10 minutes by their SHA-256 (hex), not in clear; `state`, `nonce` and the hash claims are compared in constant time (`hmac.Equal`); HMAC ID tokens are checked with `crypto/hmac` (see [Verified](#verified)). The library sets no cookie: the demo's session cookie is the demo's.

## Goroutine safety

- **Share one `*RelyingParty` across every request goroutine.** `Authorize`, `Complete`, `CompleteSession`, `SessionAccessToken`, `Session`, `RemoveSession`, `UserInfo`, `Refresh`, `ClientCredentials`, `ResourceRequest` and `Decide` may run at once. A callback's code is spent once, whichever goroutine delivers it first.
- **Configure before serving.** `SetSessionStore` is called once, before the first sign-in; changing the store while requests run is not supported.
- **Sign-out wins over a refresh.** `SessionAccessToken` and `RemoveSession` take the same per-session lock, so a refresh in flight finishes first and a removed session is never written back. A refresh also re-reads the store before it writes, so a session that another process removed from a shared store stays removed.
- **Fetches are single-flight.** Concurrent `ClientCredentials` calls make one grant, and concurrent ID Token checks that need the provider's keys fetch the key set once; a refetch after an unknown `kid` serves every caller waiting on it.
- **A `SessionStore` must be safe for concurrent use**; `MemorySessionStore` is. The library keeps one `Login` per call: what `Session` or `Complete` returns is the caller's own copy.
- **Share one `*SignalsReceiver`.** `Track`, `Untrack`, `PollOnce`, `Stream`, `Verify` and `Stop` may run at once with the background poll. Register handlers with `On` before `Start`. A handler and `OnEndSessions` run on the poll goroutine; take your own lock for state they share with request handlers.
- **The provider's metadata is read once, by `Create`.** There is no metadata refresh to race requests.

## Tests

```bash
docker build --target test .
```

The suite runs in a container.

The tests build an in-process stub provider and a stub transmitter. `concurrency_test.go` and `demo/concurrency_test.go` (`TestConcurrency…`) start goroutines together and repeat: sixteen users signing in at once, a code spent once, a sign-out during a refresh, single-flight grants and key fetches, the session store under concurrent use, a session-revoked for one user ending only theirs, track and untrack of one person, poll against stop, and the demo's `/live-status` for eight users at once. The image runs the whole suite under `go test -race`, with and without `-tags iyapep`. They do not need a live iya-sts. `trust_chain_test.go` runs the install script and `scripts/trust_chain.py` against an HTTPS stub on a four-certificate chain shaped like iya-sts's, and checks the library trusts it through the saved file, verifies the host name, and refuses a forged leaf.

`python3 scripts/live_iya_sts.py` is the live half. It starts iya-sts when `IYA_STS_URL` is unset, copies this checkout to a scratch build context without `demo/generated`, builds the demo image from it as a fresh clone would be, runs the install script against that copy (which writes the `tlsCa` chain), builds the image again (which bakes the chain in), checks the image's `/app/demo/generated/idp-ca.pem` equals the saved chain, starts the demo with no CA mount and `TLS_CA_REFRESH=0` (only the client secret is mounted), signs in, and requires a credential-change event and a session-revoked event on `GET /live-status`. The second event ends the local session. It never binds port 3000 or 8081. Secrets reach `docker run` as `-e NAME`, never `-e NAME=value`. The nightly workflow runs the unit suite and this script. `.github/workflows/nightly.yml` runs at 07:18 UTC (`18 7 * * *`) and on `workflow_dispatch`. `IYA_STS_IMAGE` starts a fresh container from an image already built; without it or `IYA_STS_URL` the script clones and builds iya-sts `main`. `LIVE_STS_PORT` defaults to 18559 and `LIVE_DEMO_PORT` to 18659; the script refuses 3000, 8081, and 18481 through 18495. Registration runs `scripts/configure_iya_sts.py` with the host's stdlib python3, never Go. Always use a fresh iya-sts: a second registration of the same client fails.

## Layout

| Path | What it is |
|---|---|
| `*.go` | The library, package `oidc`. Module `github.com/rcbj/oidc-caep-risc-go`. |
| `*_test.go` | `go test` ports of the Python relying-party and Shared Signals tests. |
| `demo` | `demo/main.go`. Config is `demo/oidc.json`. Its message pages are drawn with `html/template` (`demo/main_test.go`). |
| `scripts/configure_iya_sts.py` | Registers the confidential client on iya-sts (with `id_token_signed_response_alg` RS256, the library's default allow-list) and writes the listener CA trust chain to the file `tlsCa` names. Loopback redirects follow the running container's `PORT`, then the shell `PORT`. |
| `scripts/live_iya_sts.py` | The live sign-in against iya-sts, separate from the unit suite. |
| `Dockerfile`, `docker-compose.yml` | The demo image. Compose uses host networking. |

## The iya-sts trust chain (`tlsCa`)

`tlsCa` in `demo/oidc.json` names the iya-sts TLS listener CA trust chain the library trusts. The default is `generated/idp-ca.pem`, relative to `demo/`. The value may also be `file:<path>`, `env:<NAME>`, or the PEM itself. The library adds every certificate in it to the system trust store (`x509.CertPool.AppendCertsFromPEM` reads every PEM block, so the whole chain works and the root alone does too), keeps Go's normal chain verification, and checks the host name against the certificate's SANs (DNS name or IP literal). There is no pin shortcut: a forged leaf sent in front of the real CA certificates is refused.

`scripts/configure_iya_sts.py`, the install script, writes that file on every run. It saves the whole chain iya-sts publishes at `GET /tls/server-certificate` (leaf, TLS Issuing CA, Intermediate, Root), or the chain from the TLS handshake when that path does not answer. It prints the path, the trust anchor's subject and its SHA-256 fingerprint. Compare the anchor with the Root CA on iya-sts's PKI page.

The demo image build copies that file into the image at `/app/demo/generated/idp-ca.pem`, so the image trusts that iya-sts with no bind mount and no fetch. Run the install script before you build the image. Rebuild the image after running the install script against a different iya-sts. `.dockerignore` admits only that file from `demo/generated`; the client secret and a generated test-user password stay out of the image. A build with no chain file yet (a fresh clone, CI) still succeeds; the image then has no `tlsCa` file.

The mechanism is `COPY demo demo` in the final stage, after the Go binary is built, plus `.dockerignore`'s `demo/generated/*` and `!demo/generated/idp-ca.pem`. Do not replace it with a COPY that names the file or globs for it: when the file is absent, both BuildKit and the classic builder fail. A directory COPY of `demo/` (which always exists) succeeds in both. A new chain changes only that last layer; the binary is not rebuilt.

The container entrypoint also refreshes the file from the provider at start, because a development iya-sts makes a new CA when it restarts. A failed refresh keeps the file from the build. `TLS_CA_REFRESH=0` turns the refresh off. `python3 scripts/trust_chain.py --config demo/oidc.json` refreshes it by hand.

When the install script creates the test user and iya-sts generates its password, the password is written to `demo/generated/<user>.password` (created 0600), not printed; only that path is. No script prints the client secret, the path of the file that holds it, or a plan built from it: `--dry-run` shows `<client secret>`, and the client-secret file is created 0600.

## Demo

The signed-in home page has three tabs: **Identity**, **CAEP & RISC events** (**Ask for a verification event**), and **Policy enforcement** (four panes: Decisions, Cached policy, The PEP, and Control plane). [docs/remote-pep.md](docs/remote-pep.md) describes them.

`PORT` defaults to 3000. A loopback redirect and post-logout URL follow `PORT`. Any other host is left as written. An explicit `PUBLIC_URL` or `--public-url` replaces the origin and keeps the path. The default `http://localhost:3000` is not an explicit public URL.

```sh
docker compose up --build
```

`GET /healthz` returns `ok`. `GET /` is the page; it asks the library's session cache for the session's access token (`SessionAccessToken`, refreshing it when needed) and ends the session when that is refused. `GET /login` starts `Authorize` and redirects. `GET /callback` completes the code exchange. `POST /logout` signs the local session out. `GET /live-status` is JSON for the sign-in and the Shared Signals events this process has accepted. It does not include tokens.

`docker-compose.yml` sets `network_mode: host`. The image sets `ENV PORT=3000`. The health check calls `http://127.0.0.1:$PORT/healthz` (it said `$$PORT` until 2026-11-02, which the shell expands to its process ID). The running container's `PORT` wins over the shell's when `scripts/configure_iya_sts.py` registers the application.

Demo JSON uses `file:` and the configuration's own placeholders. It does not contain a generated secret or key.
