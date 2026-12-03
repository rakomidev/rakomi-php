# Changelog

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
