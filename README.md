# go-server-common

Common things used by servers in Go.

## HTTP Host validation

Use `hostguard.New(publicURL, bindAddress, port)` before starting an HTTP
listener. It returns an immutable policy or a configuration error. Wrap the
handler with `policy.Middleware` **outside routing, authentication, and CSRF**,
so even GET, HEAD, OPTIONS, and unauthenticated routes reject unknown Hosts:

```go
policy, err := hostguard.New("https://mail.example.com:8443", "127.0.0.1", 8080)
if err != nil {
    return err
}
handler := policy.Middleware(
    csrf.MiddlewareOrigins(policy.Origins()...)(authenticatedRoutes),
)
```

The policy validates the literal `http.Request.Host`, ignoring `Forwarded`,
`X-Forwarded-Host`, and all other proxy headers. Rejected requests receive HTTP
421. This prevents a DNS-rebound foreign hostname from reaching an otherwise
unauthenticated loopback listener. It does not replace authentication or CSRF.

Allowed authorities are the configured public URL's host and effective port,
plus `localhost`, `127.0.0.1`, `::1`, and a concrete bind host at the listener
port. DNS names are case insensitive, IP spellings are canonicalized, and an
omitted request port is accepted only for an allowed port 80 or 443. Custom
ports must be explicit. Names must be ASCII DNS names (use punycode for IDNs);
trailing dots, IPv6 zones, malformed authorities, and unbracketed request IPv6
are rejected. Bind addresses are bare names or IPs, without a port or brackets.
Public URLs must use HTTP or HTTPS without credentials; URL paths do not affect
Host or origin validation.

Empty, `0.0.0.0`, and `::` wildcard bind addresses require an explicit public
URL and are not themselves added to the allowlist. Existing deployments that
use alternate DNS aliases must configure the actual public URL. Reverse
proxies must preserve that public Host (including custom ports), or send an
allowed local authority. Forwarding headers cannot extend the allowlist.

`policy.Origins()` supplies canonical browser origins to
`csrf.MiddlewareOrigins`: HTTP origins for direct local access and the public
URL's HTTP or HTTPS origin for proxy access. For direct TLS, configure its public HTTPS URL and explicitly add HTTPS
origins for any local aliases to the CSRF list; generated local origins assume
an HTTP listener. Host validation checks the destination on all
methods; CSRF separately checks the source of unsafe requests, retaining its
existing native-client behavior. Additional cross-origin clients can be added
to CSRF's origin list independently; doing so does not permit their Host.

## Trusted proxy client addresses (`clientip`)

`clientip.New(cidrs...)` parses an explicit allowlist of trusted proxy networks;
empty configuration trusts nobody. Wrap routes with `policy.Middleware` before
client attribution or device authorization. Retain the outer Host/CSRF policies.
Only a trusted immediate socket peer can supply `X-Forwarded-For`. The middleware
walks the list right to left through trusted proxies, and
uses the first untrusted hop (or the leftmost address when all are trusted).
It clones the request and rewrites `RemoteAddr`, preserving the socket port.
Forwarded headers from untrusted peers are ignored; malformed or zoned consumed
hops, chains requiring over 32 trusted hops, or headers over 8192 bytes from trusted
peers receive 400. Unused prefixes are ignored. Missing headers preserve
the socket address. Zoned socket peers are never trusted. Zero and nil policies
trust nobody. `Forwarded`, `X-Real-IP`, and forwarded Host are ignored.

Expose the CIDRs through an opt-in deployment setting, for example repeatable
`-trusted-proxy CIDR`. Trust only controlled proxies that overwrite the header
or append their observed peer. For a single nginx proxy, configure
`proxy_set_header X-Forwarded-For $remote_addr;` and trust only its socket CIDR.
Do not trust arbitrary networks or infer trust from `-public-url`. Without this
middleware, every device requester behind a proxy shares that proxy's bucket.
An observed address and a client-supplied User-Agent are not proof of identity.

## Device authorization (`devicegrant`)

`devicegrant` implements RFC 8628 with single-use SQLite grants; the
`devicegrant/client` subpackage depends only on the standard library. Include
`devicegrant.DDL` in an app's versioned migrations. Configure a `Server` with
`DB`, an explicit `ClientIDs` allowlist, `VerificationURI`, `ValidateScope` and
`Mint`. Scope validation uses the supplied transaction to check app resources.
Minting must use **only the supplied transaction**: token insertion and device
row deletion commit together, so a failed mint can be retried and a successful
code never yields a second token. Device rows contain SHA-256 hashes, never raw
device codes or bearer secrets. Default expiry is ten minutes, poll interval five
seconds, and at most ten **pending** grants globally, with at most three per
requester (configurable with `MaxPending`/`MaxPerRequester`). IPv4 and IPv4-mapped
IPv6 addresses share a bucket; IPv6 uses a /64 bucket. The displayed requester
retains the actual address. Existing schema-v1 rows use the same normalization.
`MaxRetained` independently caps all unexpired rows (default 100), including
approved and denied decisions. Admission returns 429 rather than evicting grants.
Approval or denial frees pending capacity immediately; denied grants remain until
polled or expired so the CLI receives `access_denied`. Expired rows are deleted
on a successful new authorization. Capacity checks and insertion share one SQLite
write transaction, including across processes.

Install `devicegrant.AdmissionDDL` as a **new** app migration, then configure
`RateLimits: &devicegrant.AuthorizationRateLimits{}`. This enables persistent
issuance quotas: 30 global and 6 per requester per one-minute window by default.
`Global`, `PerRequester` and `Window` override these defaults (nonpositive counts
and windows below one second use defaults). Windows start with the first issuance
in each bucket; two quotas can occur close together across a boundary. Counters
commit only with successful grant issuance, survive restarts, and are not refunded
by polling or decisions. Inactive buckets are removed on successful issuance.
Nil `RateLimits` preserves schema-v1 compatibility but provides no issuance rate
limit. Enabling it without the migration fails closed with 500. This bounds issued
grants, not failed-request or polling traffic: configure HTTP limits at ingress.

Optional management handlers `Pending` (GET, JSON array of `Request`) and
`ClearPending` (POST, `{"cleared":N}`) must be mounted behind **full-access
authentication**, with CSRF protection on cancellation, never bearer access.
For example, use GET `/api/v1/oauth/device/pending` and POST
`/api/v1/oauth/device/clear-pending`. Clearing deletes all live pending grants
atomically, preserves approved exchanges, and lets polling clients receive
`invalid_grant`. It also deletes live denied rows, reclaiming retained capacity;
`cleared` counts all removed rows. These handlers do not authenticate requests
themselves. Clearing does not refund issuance quotas.
An anonymous endpoint with finite capacity remains susceptible to distributed
flooding; owner recovery and proxy rate limits mitigate rather than guarantee
availability.
The schema-v1 DDL is immutable; future schema additions use separate migrations.
A granted scope is revalidated at exchange time. An app returning
`ErrInvalidGrant` for a removed resource consumes the grant without minting.

Device grants require at least one granted resource scope by default. Apps whose
API tokens are unscoped can set `devicegrant.Server.AllowEmptyScope = true` to
allow empty-scope consent. `ValidateScope` still runs on approval and exchange,
including for an empty slice; the opt-in never bypasses app policy. The token's
OAuth `scope` is empty in that case. Scoped apps need no configuration change.

Mount `Authorize` and `Poll` on POST `/api/v1/oauth/device_authorization` and
`/api/v1/oauth/token`. Exempt these two routes from Basic authentication, but
refuse requests carrying bearer credentials, and retain the app's Host policy,
request body limit and recovery middleware. CLI POSTs carry no Origin/Referer;
normal CSRF middleware permits these non-browser requests. Do not exempt
browser requests from CSRF checks. Mount `Approval` on GET/POST
`/api/v1/oauth/device/{user_code}` behind **full-access authentication only**,
never bearer authentication. Approval POSTs need the usual CSRF protection.
The approval UI must show the code, name, requested scope/lifetime, creation
age, and requester (observed client IP and client-supplied User-Agent)
before allowing the user to edit scope/lifetime and approve or deny. A complete
verification URL pre-fills the code; it must never approve automatically.

Token responses include an optional `slug` extension for revocation. There are
no refresh tokens, discovery metadata, or dynamic client registration. The
client's `Login` receives the app's own `*http.Client`, both endpoint URLs,
request parameters, and a callback to display the code/URL. It waits between
polls, adds five seconds on `slow_down`, and stops at expiry, cancellation, or a
terminal typed `*client.Error`. Preserve the caller's HTTPS, proxy and redirect
policies. Never log device codes or access tokens.

## Terminal output (`termsafe`)

Use `termsafe.String(text)` for diagnostics and `termsafe.Copy(dst, src)` for
streamed terminal text. Both visibly escape terminal controls and Unicode bidi
controls, preserve TAB, LF, CRLF and ordinary Unicode, and escape malformed UTF-8
bytes individually. Controls use JSON-compatible Unicode escapes so valid JSON
retains its values. Escaping is idempotent.

The package does not detect terminals. Callers decide when to escape human-readable
output; use `io.Copy` for downloads and redirected output that must retain its
original bytes. Streaming failures propagate, and buffered text is flushed even
when a read fails.

## License

Copyright 2026 Mikael Ståldal.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
