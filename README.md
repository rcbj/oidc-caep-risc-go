# oidc-caep-risc-go

A confidential OpenID Connect relying party for a traditional Go application, and a CAEP and RISC receiver on one Shared Signals poll stream. Authorization Code with PKCE (S256) is required. Client authentication is `client_secret_basic`, `client_secret_post`, or `private_key_jwt`. A public client (`tokenEndpointAuthMethod` `"none"`) is refused. The library uses the Go standard library for HTTP, JSON and most signatures, plus `cloudflare/circl` and `decred/dcrd` secp256k1 for the algorithms the standard library lacks; see [Signature algorithms](docs/algorithms.md#signature-algorithms) for what it verifies and signs, and [Encryption algorithms](docs/algorithms.md#encryption-algorithms).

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
| `dpopKey` | none | The DPoP private key: PEM or a private JWK (inline, `file:`, `env:`, or a path in a configuration file), of any type listed under [Signed by the library](docs/algorithms.md#signed-by-the-library) except Ed448 (refused until [rcbj/iya-sts#2708](https://github.com/rcbj/iya-sts/issues/2708)). Without it the client generates a P-256 key when it is created and holds it in memory only. Name one when several processes share sign-ins. |
| `dpopAlg` | the key's | The DPoP algorithm, among those the key signs (an RSA key: `RS*`/`PS*`). Post-quantum proofs make large headers: see [Request size](docs/algorithms.md#request-size-with-post-quantum-dpop). |
| `privateKey`, `privateKeyAlg`, `privateKeyKid` | the key's algorithm; the JWK's `kid` | The `private_key_jwt` key (PEM or private JWK), the assertion's `alg` (must fit the key and, when the provider lists `token_endpoint_auth_signing_alg_values_supported`, be on it; without it the key decides: RSA `RS256`, EC its curve's `ES*`, an AKP key its `alg`), and the `kid` the assertion header carries (none unless set or the JWK has one). |
| `encryptionKeys` | none | The client's private encryption keys: a JWK Set or a list of private JWKs (inline, or `file:`/`env:`/a path to a JWK Set), each with a `kid` and `use` `enc` or none. With them an encrypted (five-part) ID Token or UserInfo response is decrypted; see [Encryption algorithms](docs/algorithms.md#encryption-algorithms). `EncryptionJWKS()` is the public set to register; `GenerateEncryptionKey(alg, kid)` makes one. |
| `allowCbcJwe` | `false` | Admit `A128CBC-HS256`, `A192CBC-HS384` and `A256CBC-HS512` content encryption (iya-sts's `crypto.allowCbcJwe`). |
| `idTokenEncryptedResponseAlg`/`Enc`, `userinfoEncryptedResponseAlg`/`Enc` | none | When set, the registered pair the JWE must use. |
| `idTokenSigningAlgs` | `["RS256"]` | The ID token algorithm allow-list. Each algorithm must also be advertised by the provider (the others are dropped; none left fails at creation). `none` is never accepted. A symmetric algorithm (`HS256`...) is accepted only when it is named here, and the client secret must be at least 32/48/64 octets for HS256/384/512. The algorithms are listed under [Signature algorithms](docs/algorithms.md#signature-algorithms). |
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

`CompleteSession` is `Complete` that also keeps the sign-in's tokens under a session identifier the application chooses. `SessionAccessToken` returns the cached access token while it has more than 30 seconds left; otherwise it refreshes (with a DPoP proof when DPoP is on), stores the new tokens and returns them. A failed refresh removes the entry and returns an `OidcError` with `Code` `session`. `RemoveSession` clears an entry.

With no configuration, the default `MemorySessionStore` encrypts every entry with AES-256-GCM under a random key held only in memory, keys it by an HMAC of the session identifier, expires entries at the read (`sessionIdleTimeoutSec`, default 24 hours; `sessionAbsoluteLifetimeSec`, default 30 days; `0` turns one off), runs one refresh per session at a time and writes the result by compare-and-set. `rp.SetCacheStore(store, provider)` puts the cache in an application store shared across processes, encrypted under the application's keys (`NewStaticCacheKeyProvider`, or its own `CacheKeyProvider`, for example over a KMS); `rp.SetSessionStore(store)` still takes any `SessionStore` (`Get`, `Set`, `Delete`), which holds entries in the clear and logs one warning. A receiver created with `ReceiverOptions{Client: rp}` (or `Cache: rp`) removes, through the store, the entries of the subject of a CAEP `session-revoked`, `credential-change` or `token-claims-change`, or a RISC `sessions-revoked`, `account-disabled`, `account-purged`, `credential-compromise` or `identifier-changed`. Tokens, secrets and keys print as `[redacted]`. Every option and default: [docs/token-cache.md](docs/token-cache.md).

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

## Signature and encryption algorithms

What this library verifies, what it signs, and what it encrypts or decrypts is in [Signature and encryption algorithms](docs/algorithms.md).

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
| `scripts/configure_iya_sts.py` | Registers the confidential client on iya-sts (with `id_token_signed_response_alg` RS256, the library's default allow-list) and writes the listener CA trust chain to the file `tlsCa` names. Loopback redirects follow the running container's `PORT`, then the shell `PORT`. Each `/admin-api` operation the index (`GET /admin-api`) marks for a transaction (`roles/add-member`, `users/set-password`) is sent with an `Iya-Transaction-ID`, created just before with the script's own token and used once, so the script runs against a product-mode iya-sts (`transactions.enforce` on). An iya-sts that cannot create one for a program (before rcbj/iya-sts#2761) gets the call without it; if that call is then refused with `transaction_required`, the script stops and says to run a newer iya-sts or set the realm's `transactions.enforce` to `warn`. The identifier is never printed. Run again against a registered application, it adds the list values through `applications/add` and sets the single-valued `oauthIdTokenSignedResponseAlg` through `applications/set`. |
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
