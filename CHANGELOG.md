# Changelog

## Unreleased

The full sign-in flow: `Rakomi\Client`. Breaking for `Discovery`: endpoints on another origin and a key set that
carries private key material are refused.

- `Rakomi\Client` with `discover()`, `buildAuthorizationRequest()` (PKCE S256, state, nonce), `validateCallback()`
  (constant-time state, RFC 9207 `iss`), `exchangeCode()` (ID token verification with the nonce), `refreshToken()`
  (rotation required; one immediate retry of a lost answer, then `auth/refresh_outcome_unknown`; a request that was
  never sent keeps its token), `revokeToken()` (RFC 7009), `buildEndSessionUrl()` and `verifyAccessToken()` (RS256,
  PS256, ES256; the key's own algorithm; exact `iss`; `aud`; `typ` `at+jwt`).
- Every failure is a `Rakomi\RakomiException` with a stable `$errorCode`. `DiscoveryException` is one of them: it is still a
  `\RuntimeException`, and its message, code and previous exception are as before.
- `cache`, an optional PSR-16 cache (`Psr\SimpleCache\CacheInterface`) that shares the issuer's metadata and keys between PHP
  processes, off by default. An entry passes the same checks as a fetched document, and a token or a secret is never
  stored. Whoever can write to the cache can replace the keys: see the README.
- `Rakomi\Transport` for an HTTP client of your own; the built-in one is `Rakomi\CurlTransport`.
- Breaking: `Discovery::discover()` refuses a document whose `jwks_uri` or any `*_endpoint` other than
  `authorization_endpoint` and `end_session_endpoint` is not on the origin (scheme, host, port) the document was read
  from, so a client secret, a code or a token never goes to another host.
- Requires `ext-openssl`.
- Breaking: `Discovery::discover()` refuses the whole key set when any key carries a private or secret member
  (`d`, `p`, `q`, `dp`, `dq`, `qi`, `oth` or `k`; RFC 7517 section 4, RFC 7518 sections 6.2.2, 6.3.2 and 6.4), with
  `A key of the key set carries the private member "d".` Before, such a key was returned as it was.
- The issuer in the document must equal the one you asked for, character for character (RFC 8414 section 3.3,
  OpenID Connect Discovery 1.0 section 4.3); tests now pin this for a trailing slash, the case of the scheme and
  host, and an explicit default port.

## 0.2.5

Security: discovery errors carry no URL in their trace, and the deadline wins over a failed key set request.

- An `Error` your fetcher throws (a `TypeError`, say) is a failed request like any exception: the
  `DiscoveryException` raised names only its class and does not keep it as the previous exception. Before, it
  left `discover()` as it was, with its message.
- The `DiscoveryException` that `discover()` and `discoveryUrls()` raise is created where you called them from
  the message and code alone, and no earlier exception is passed to a call on the way, so its trace holds no
  requested URL, no URL read from a document and no document as a call argument, not even inside an exception
  (where PHP keeps arguments in traces, `zend.exception_ignore_args` off). On PHP 8.2 and later, every
  parameter that takes the issuer, a URL or a document is `#[\SensitiveParameter]`, so the issuer you pass is
  hidden from traces as well.
- The class name of what your fetcher throws is shown cut to 80 characters ("…" appended), with bytes that are
  not UTF-8 replaced and control, format and separator characters (U+202E, say) escaped as `\uxxxx`, as for
  any other shown value.
- A key set request that fails after the deadline raises the timeout error, as a discovery URL already did.
  Before, it raised the request's own failure (an HTTP status, say).
- A `DiscoveryException` from your fetcher with a code from 100 to 999 (before: 100 to 599) is shown as that
  HTTP status, the bound every Rakomi SDK uses; a code outside it is not kept as the error's code.

## 0.2.4

Security: an exception from your own fetcher never reaches the discovery error.

- Whatever the fetcher passed to `Discovery::discover()` throws, for a discovery URL or for the `jwks_uri`, the
  `DiscoveryException` raised names only the exception's class (or the HTTP status, for a `DiscoveryException`
  with a code from 100 to 599) and does not keep it as the previous exception. Before, the message of a
  `DiscoveryException` from the fetcher was shown as it was and kept as the previous exception, so a URL or host
  it quoted reached the error, and any other exception left `discover()` as it was.
- Any `Exception` from the fetcher is a failed request: discovery moves on to the next URL, as for a
  `DiscoveryException`.
- The failure that ends discovery never carries a previous exception, also with the built-in fetcher.

## 0.2.3

Security hardening of discovery: the same order of checks and the same escaping in every Rakomi SDK.

- A body that is not valid UTF-8 moves on to the next URL before anything else is checked, also when it starts
  as a JSON object that is too deep or holds an unpaired surrogate escape. Before, such a body stopped discovery.
- Only JSON whitespace (space, tab, line feed, carriage return) may come before the `{` of a document that starts
  as an object (unchanged; now pinned by tests), and closing brackets before the first opening one cannot lower the
  depth counted before parsing (unchanged; now pinned by tests).
- Error messages also escape unassigned (Cn) and private-use (Co) characters as `\uxxxx`.
- The scan before parsing reads `\u` escapes without a regular expression per escape: one linear pass over a
  1 MiB body.

## 0.2.2

Security: error messages never carry raw control characters, and every document that arrived as a JSON object
decides.

- Issuers and field names in error messages escape every character of the Unicode categories Cc, Cf, Zl and Zp
  (DEL, NEL, C1 controls, bidirectional controls such as U+202E, U+2028 and U+2029) as `\uxxxx`. Before, DEL, the
  C1 controls and the bidirectional and other format characters were shown as they were.
- A document that starts as a JSON object and holds a `\u` escape of an unpaired UTF-16 surrogate (such as
  `"\ud800"`), or nests more than 32 levels deep, stops discovery, also when the rest of it is malformed. Before, an
  unpaired surrogate moved on to the next URL, and so did a malformed object whose error PHP reported before its
  depth. A body that is not valid UTF-8, a deep array and other invalid JSON still move on.
- Breaking: `DiscoveryException` is `final` again. The failure that ends discovery (the last unreadable document,
  or a key set that cannot be fetched or read) is always a `DiscoveryException`, never the internal class used to
  move on to the next URL.

## 0.2.1

Security: a discovery document that arrived as a JSON object always decides, and error messages escape what
the document names.

- A document whose root is a JSON object that PHP refuses only for its nesting depth, or for a member name
  starting with NUL, now stops discovery like any other read document; before, the next URL was tried.
  Invalid JSON and JSON that is not an object still move on to the next URL.
- Field names read from a document appear in error messages quoted, escaped and cut to 80 characters, like
  the issuer. Field names in messages are now in double quotes (`"token_endpoint"`), not single quotes.
- `DiscoveryException` is no longer `final`.
- Plain http stays limited to `localhost`, `127.0.0.1` and `[::1]`; `127.0.0.1.evil.com` and
  `[::ffff:127.0.0.1]` are not loopback hosts, and other addresses in 127.0.0.0/8 are deliberately not either.

## 0.2.0

Security: discovery checks every field of a document it reads, and the whole call has one deadline.

- Breaking: a discovery document must carry `authorization_endpoint` and `response_types_supported` as well as
  `issuer`, `jwks_uri` and `token_endpoint`; an OpenID Connect document also `subject_types_supported` and
  `id_token_signing_alg_values_supported`.
- Breaking: `jwks_uri` and every `*_endpoint` member of the document must be an https URL without user
  information. Before, `userinfo_endpoint`, `revocation_endpoint`, `end_session_endpoint` and other endpoints
  were not checked. The `*_supported` lists discovery reads must be arrays of strings.
- Breaking: the first document that is a JSON object decides. If it names another issuer, lacks a required
  field or has a field of the wrong type, discovery stops and the OpenID Connect document is not tried. A
  document that cannot be fetched or read (a failed request, a status other than 200, more than 1 MiB, invalid
  JSON, or JSON that is not an object) moves on to the next URL. An empty object `{}` now counts as a read
  document and stops discovery.
- Breaking: the timeout is one deadline of 10 seconds for the whole call (`Discovery::TIMEOUT_SECONDS`), not
  5 seconds per request. `Discovery::discover()` takes another number of seconds as its third argument. When
  the deadline passes, discovery stops; it does not move on to the next URL.
- The 1 MiB limit holds while the body is received, whatever the transfer encoding.
- Plain `http` is accepted for an issuer on `localhost`, `127.0.0.1` or `[::1]`, for local development, and
  then only for URLs on one of those hosts. Every other issuer and URL needs `https`.
- Error messages never contain user information from a URL and show an issuer cut to 80 characters.
