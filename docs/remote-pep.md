<!--
SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
SPDX-License-Identifier: MIT
-->

# Using the iya-sts Remote PEP

This library can ask iya-sts whether a signed-in person may do something to a resource, through an embedded **Remote PEP** (Policy Enforcement Point). The PEP itself is [`iya-pep-go`](https://github.com/rcbj/iya-pep-go), module `github.com/rcbj/iya-pep-go`, package `pep`. This library builds it from the `pep` section, turns the OpenID Connect sign-in into the PEP's subject, and hands it policy-change events from its Shared Signals stream. The design is [iya-sts #1206](https://github.com/rcbj/iya-sts/issues/1206).

The PEP never permits by default. A decision is a Permit, a Deny, or Unavailable. Unavailable (no policy held yet, iya-sts unreachable, a bad answer, an engine fault) is a refusal. `Decision.HTTPStatus` is 200 only for a Permit and 403 for anything else. `Decide` does not return an error for a PEP failure. With no `pep` section it returns Unavailable (`no pep section is configured`), not an error.

The section is off unless it is present. A section without `mode` is `local`.

## Choosing a mode

| | `central` | `local` |
|---|---|---|
| Who decides | iya-sts, per request (`POST /access/v1/evaluation`) | this process, over the policies it has pulled |
| Latency | one HTTPS round trip per decision | none after the first pull |
| When iya-sts is down | every decision is Unavailable | decisions continue with the policies held |
| Policy changes | at once | on `pep-policies-changed`, or the next poll |
| Decision records | written by iya-sts | sent by the PEP to iya-sts's audit log |

`local` is the default. Pick `central` when a decision must reflect a change immediately. Both modes answer the same request the same way: `local` maps it through the realm's catalogue as iya-sts does.

## Before you start: set up iya-sts

You need an iya-sts that supports an embedded PEP. `$API` is `https://<host>/admin-api` (or `https://<host>/realm/<realm>/admin-api`) and `$TOKEN` is a token with write access.

**For the demo, one command does the registration:** `python3 scripts/configure_iya_sts.py --pep` (a bare `--pep` is `local`; `--pep central` selects central). The certificate's CN is the service account's name, never `localhost`.

### 1. Register the application

Register the confidential OpenID Connect client as usual. `scripts/configure_iya_sts.py` does it for the demo. The client's id is the `application` the PEP is bound to when the section omits `application`.

### 2. Create the PEP's service account

The PEP signs in as its own service account, not as a person and not as the application. The demo account is `pep-oidc-caep-risc-go-demo` (override with `--pep-name`), a member of `remote-peps`, with no password.

### 3. Make the PEP's key, certify it and bind the PEP

Generate the key where the application runs. Only the certificate request leaves the machine. The install script runs `openssl genpkey` (P-256) and `openssl req -subj /CN=<account name>`, writes the key at mode 0600, and never prints it. The demo path in the section is `demo/generated/pep-key.pem`. `.dockerignore` keeps that file out of the image.

The key must be the PEP's own. This library refuses a `pep.assertionKey` whose RFC 7638 thumbprint equals the `private_key_jwt` key or the DPoP key. The messages are `pep.assertionKey is the private_key_jwt key; the PEP needs a key of its own` and `pep.assertionKey is the DPoP key; the PEP needs a key of its own`. This library holds no Shared Signals TLS client key, so those two are the comparison. Thumbprints come from `pep.PEMThumbprint`. Do not reimplement them.

### 4. Declare the claims your policy reads

The PEP sends claims only through the realm's AuthZEN catalogue. A claim with no row is not sent. The install script adds `subject.acr` → `urn:example:acr`.

### 5. Write the policy

When the application enforces fine-grained authorization, that policy decides. Otherwise the realm root decides. The demo's own policy permits `read` on an `order` when `acr` is present, permits `read` on `attribute-protected` when the directory attribute `attr1` is `abc123`, and denies everything else. A policy this script did not write is left alone.

### 6. Let the event through

If the application restricts its streams with `ssfAllowedEvents`, add `urn:iya:sts:secevent:event-type:pep-policies-changed`. Otherwise a `local` PEP hears of a change only at its fallback poll.

## The dependency: optional, and pinned

**The PEP is compiled only with the `iyapep` build tag**, the Go counterpart of the Rust library's optional `pep` feature:

```bash
go build -tags iyapep ./...      # with the embedded PEP
go build ./...                   # without: nothing links iya-pep-go
```

- **Without the tag** this library does not import `github.com/rcbj/iya-pep-go`, so an application that does not want the PEP does not link it (`go list -deps` names no `iya-pep-go` package). `rp.Pep()`, `rp.Decide` and `rp.DecideSession` exist only with the tag. A configuration with a `pep` section is refused when it is loaded, never ignored, because ignoring it would leave the pages it guards unguarded: `pep is configured, and this build has no embedded PEP: build with -tags iyapep (github.com/rcbj/iya-pep-go)`.
- **One `-tags iyapep` enables it in every rcbj Go library at once**, since a Go build tag is not scoped to a module.
- **The module is required by its released version.** `go.mod` names a tagged release of iya-pep-go (`v0.1.0`), never a commit or a branch; `go.sum` holds its hash. There is no `replace` to a local path. To move it:

```bash
GOPROXY=https://proxy.golang.org,direct go get github.com/rcbj/iya-pep-go@<version>
```

- **The images include it.** The Docker test stage runs `go test ./...` and then `go test -tags iyapep ./...`, and the demo image is built with the tag. A missing module fails the build, and the PEP tests do not skip.

The `pep` section is read with `pep.PepConfig.FromMap`, which takes the section as this library holds it (`map[string]any`). JSON members are camelCase, and an unknown member is refused (`pep.<key> is not a setting`).

## Configure

```json
"pep": {
  "name": "pep-oidc-caep-risc-go-demo",
  "mode": "local",
  "assertionKey": "demo/generated/pep-key.pem"
}
```

| Member | Default | What it is |
|---|---|---|
| `name` | required | The PEP's service account, 1–128 characters of `[A-Za-z0-9._-]`. |
| `mode` | `local` | `local` decides in process. `central` asks iya-sts for every decision. |
| `assertionKey` | required | Path of the PEP's private key file. The PEM is not copied into the section. |
| `pdpUrl` | the provider's issuer | iya-sts, including `/realm/<id>` when the issuer has it. The metadata issuer wins over the configured issuer. |
| `application` | `clientId` | The application the PEP is bound to. |
| `clientId` | `sts-remote-pep` | The client the PEP's assertion is presented through. |
| `signals` | the library's `signals` | When the section omits it, this library sets the PEP's flag from its own (on unless `signals` is false). The stored section is not rewritten. |
| `pollIntervalMs` | 15000 | `local`: poll while the stream does not carry the event. |
| `fallbackPollMs` | 300000 | `local`: poll while the stream carries the event. |
| `heartbeatIntervalMs` | 30000 | How often the PEP reports to iya-sts. |
| `permitCacheMs` | 0, at most 60000 | `central` only. A legal 0 stays 0. A policy-change event clears the cache. |
| `decisionRecords` | `true` | `local`: send each decision to the audit log. |
| `tlsCa` | the library's PEM `tlsCa` | Inherited only when the library's value contains `-----BEGIN` and the section names none. A path is not copied, and the stored section stays as written. |
| `timeoutMs` | 10000 | Per request to iya-sts. |

With the `iyapep` tag, `Create` and `FromFile` build the PEP after the DPoP key exists and call `Start`. `Start` returns even when the PDP is down. `Close` stops it. `signals: false` still allows a PEP; the receiver does not ask the stream for policy changes unless `pep.signals` is true. `local`, and `central` with `permitCacheMs` greater than 0, want the event either way.

`ssf.addSubjects` defaults to on, including when signals are off. `false` turns Add Subject and Remove Subject off. Any other value is refused: `ssf.addSubjects must be true or false`. The flag is copied into the resolved `ssf` object only when signals are on and a transmitter is set.

## Decide

```go
import "github.com/rcbj/iya-pep-go"

access := pep.Access{}.Of("read", "order", id)
decision := rp.Decide(login, access, userinfo)
if decision.IsPermit() {
    // carry out decision.Obligations(), then serve the page
}
status := decision.HTTPStatus() // 200 or 403
```

`DecideSession(sessionID, access)` uses the sign-in kept for that session. A store error is Unavailable. A session that is gone is a Deny (`no signed-in session`) and the PDP is not asked.

Whether the person is signed in at all is the application's question, asked first. The demo answers that with 401, heading `Sign in first`. No PEP, or a page that cannot build an access, is 403, heading `Not allowed`, body `No decision could be asked for.`

The subject id is the `username` claim, then `preferred_username`, then `sub`. Properties are the ID token claims with UserInfo laid over them, handed to the PEP as a map (`pep.Subject.UserOf`). A claim that cannot be written as JSON makes the decision Unavailable (`the sign-in's claims cannot be sent`), never a Permit decided without it. Only claims the catalogue declares are sent. The demo shows the username from UserInfo (`username`, then `preferred_username`, then `sub`), not `sub` alone.

`GET /attribute-protected` is `read` on resource type `attribute-protected`, id `attr1`. `GET /orders/<id>` is `read` on `order`; any other method is `write`. An empty id or an id that contains `/` is 404. The navigation links `/`, `/attribute-protected`, and `/orders/42`.

### Obligations

A Permit can carry obligations the application must carry out before it grants the access. An obligation type not listed in `supportedObligations` turns the Permit into a Deny. Advice can be ignored.

## Receive policy-change events

`local`, and `central` with `permitCacheMs` greater than 0, want `urn:iya:sts:secevent:event-type:pep-policies-changed` (`pep.PoliciesChangedEvent`). `NewSignalsReceiver` with `ReceiverOptions.Client` set to the relying party adds that type to `events_requested`. On a stream that already exists it PATCHes the missing types. A refused PATCH is logged (the warning contains `answered 403` when that is the status) and the receiver still starts. The delivered list wins over the requested list. If `events_requested` is not a list, the delivered list is used; if neither is a list, the stream is left unchanged and treated as carrying the event. The handler calls the PEP's `OnPolicyEventMap` with the event payload. An event for another PEP name is ignored inside the package. The event is a hint: the PEP pulls with its own credential.

The same receiver adds and removes subjects, on by default. A person is `iss_sub` (the transmitter's issuer and the session's person, the OIDC `sub`) when both are known, otherwise `email` lowercased. A person with no issuer is not added and does not fall through to email. Add Subject sends `verified: true`. A refusal is logged once and does not fail the sign-in; the subject is marked added only after success, so a later sign-in can try again. Remove Subject runs when that subject was accepted and no other live session still has it. The application itself is added at start as `{"format":"opaque","id":"<application>"}` and is never removed.

The receiver reports the stream to the PEP: `requested` when the stream carries the event, `excluded` when its lists do not, and `down` after a failed poll and on `Stop`. A later successful poll restores the remembered state. `pep.signals` false means the PEP polls on its own (`EventStream` `none`); it does not turn the policy-event request off when the mode wants events.

## Credentials

The client secret (or the `private_key_jwt` key) and the DPoP key belong to the application. The PEP uses neither.

The PEP's service account has no password and is a member of `remote-peps`. Its key is `pep.assertionKey`. iya-pep-go signs an assertion with that key and uses the resulting tokens for registration, heartbeat, the catalogue, the policy pull, the PIP, audit, and (in `central`) evaluation.

`scripts/configure_iya_sts.py` uses `ADMIN_API_CLIENT_SECRET` (or `STS_ADMIN_API_CLIENT_SECRET`) for an `admin:read admin:write` token. Against a product-mode iya-sts (`transactions.enforce` on) it sends an `Iya-Transaction-ID`, created with that token, on each operation the `/admin-api` index marks (`roles/add-member`, `users/set-password`); this needs an iya-sts with rcbj/iya-sts#2761, or the realm's `transactions.enforce` set to `warn`. Defining the realm attribute `attr1` uses a second token, `admin:read admin:security`. A Security Administrator refusal is reported and is not fatal. The demo never sees either secret.

`tlsCa` is the iya-sts listener CA chain. When it is a PEM and the `pep` section names no `tlsCa` of its own, the PEP inherits it for its own calls. The configuration file's section is not rewritten with that PEM.

`GET /live-status` adds `username`, `sub`, `acr`, and `pep` (the PEP's `Status`, or null). It still reports `signedIn`, `subject`, `receiver`, and `events`, and it does not include a token. `subject` is the same display name as `username`.

## Operate it

- **Health.** `rp.Pep().Status()` reports whether the PEP is registered and running, whether it holds a policy (`HoldsPolicy`, `SyncToken`), its decision counters and its current problems (`LastError`). It holds no secret, so it is safe on a health page; the demo's `GET /live-status` carries it under `pep`.
- **In the console.** The PEP appears under **Protocols → XACML → Remote PEPs** with its kind (`embedded`), application, mode, protocol version and whether its stream carries policy-change events. The application's page lists the PEPs bound to it.
- **Rotating the key.** Generate a new key, certify it with `issue-pep-credential` (add `revokePrevious: true` to retire the old one), replace the file, and call `rp.Pep().ReloadKey()`, or wait: the file is checked every 30 seconds. The tokens bound to the old key are dropped.
- **Audit.** In `local` mode each decision becomes an audit row in iya-sts (`authzen.remote.decision`). In `central` mode iya-sts records its own.
- **Stopping.** `rp.Close()` stops the PEP and sends the decision records still queued.

## Troubleshooting

| What you see | Likely cause |
|---|---|
| The configuration is refused: `this build has no embedded PEP` | The binary was built without `-tags iyapep`. Rebuild with the tag, or remove the `pep` section. |
| Every decision Unavailable, `Status().Registered` false, a problem mentioning 403 | The PEP's entry has no binding, or is bound to another application (iya-sts `STS-XACML-0338`, `0339`). Repeat step 3 with the right `application`. |
| Unavailable, and a problem naming the token endpoint (`invalid_grant`) | The key is not certified for this account, or the account is not in `remote-peps` (steps 2 and 3). |
| Unavailable with "no policy" (`local`) | The first pull has not succeeded. Check `Status().LastError`: a 403 on the policy pull (`STS-XACML-0343`) means the PEP is not registered as an embedded `local` PEP bound to that application. |
| A registration refused with 400 (`STS-XACML-0340`) | The iya-sts release does not support this PEP's protocol version. Upgrade iya-sts, or move to a newer iya-pep-go release. |
| A Deny saying the evaluation was refused | A resource, action or context property you sent has no catalogue row (step 4). Subject claims without a row are dropped, not refused. |
| A Deny although the policy should permit | The policy reads a claim that has no catalogue row, so it never arrives (step 4). Or a Permit carried an obligation type missing from `supportedObligations`. |
| Policy changes take minutes to apply (`local`) | The stream does not carry the event, so only the `fallbackPollMs` poll brings the change. Check the console's *policy-change events* column, `ssfAllowedEvents` (step 6), and the receiver's log for a refused stream update. |
| The configuration is refused for the assertion key | It is the `private_key_jwt` key or the DPoP key. The PEP needs a key of its own. |

## The demo

The signed-in home page has three tabs: **Identity**, **CAEP & RISC events**, and **Policy enforcement**. On the events tab the button is **Ask for a verification event**. The policy tab is four collapsible panes: Decisions (how many, allowed, denied, unavailable, stopped by an obligation, and the mean and slowest time), Cached policy, The PEP, and Control plane. Denied counts refusals. With no PEP configured the tab says there is no policy enforcement point.

The demo image is built with `-tags iyapep`. When `demo/oidc.json` has a `pep` section, the demo asks the PEP before it serves two pages:

- `GET /orders/<id>` is `read` on an `order` (any other method is `write`, which the demo's policy denies). The demo's policy permits it when the sign-in carried an `acr`.
- `GET /attribute-protected` is `read` on `attribute-protected`, id `attr1`. The policy permits it when the person's directory attribute `attr1` is `abc123`, which the PEP asks iya-sts's PIP for: it is not in the ID token.

Each answers 401 (`Sign in first`) without a sign-in, then the decision's `HTTPStatus()`: 200 on a Permit, and 403 on a Deny and on Unavailable. With no PEP to ask, it is 403 (`No decision could be asked for.`). A demo built without the tag has no PEP, and its two pages are always 403.

Set it up in one command:

```bash
python3 scripts/configure_iya_sts.py --pep local    # a bare --pep is local; or --pep central
docker compose up --build
```

This registers the client as without `--pep`, then does steps 2 to 6:
- the service account `pep-oidc-caep-risc-go-demo` (`--pep-name`) in `remote-peps`;
- a P-256 key in `demo/generated/pep-key.pem`, made with `openssl` (0600, never printed, never in the image), certified from its own request with the PEP bound to the demo's application;
- the catalogue row `subject.acr` → `urn:example:acr`;
- the demo application's own policy;
- `pep-policies-changed` added to `ssfAllowedEvents` only if the application restricts it.

It writes the `pep` section (`name`, `mode`, `assertionKey`) into `demo/oidc.json`. With a test user, it also gives that user `attr1=abc123`; defining the realm's custom attribute `attr1` uses a second token carrying `admin:security`, and a refusal is reported, not fatal. Run it again with `--pep central` to switch modes: the account and the key are kept and the binding is set again. Rebuild the image after the script writes the section.

`demo/main_test.go` holds the navigation and the 401 and 404 answers of the two pages. `pep_test.go` holds the library's side with a stub provider and a stub transmitter.

## See also

- [`iya-pep-go`'s README](https://github.com/rcbj/iya-pep-go#readme): the package's own API and every configuration member, with its range.
- iya-sts's [Remote PEP page](https://rcbj.github.io/iya-sts/v1.2.0/remote-pep.html), *An embedded PEP's application*: the service's side of the binding, registration and the scoped pull.
- iya-sts's [CAEP events page](https://rcbj.github.io/iya-sts/v1.2.0/caep-events.html): the `pep-policies-changed` event.
- The Rust library's [remote PEP page](https://github.com/rcbj/oidc-caep-risc-rust/blob/develop/docs/remote-pep.md), the reference this one follows.
