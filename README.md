# rakomi/sdk

PHP SDK for [Rakomi](https://rakomi.com), EU-native authentication as a service:
sign users in with the authorization code flow and PKCE, exchange and refresh
tokens, revoke them, build the logout URL, and verify access tokens in your API.

## Install

```bash
composer require rakomi/sdk
```

Requires PHP 8.1 or later with `ext-curl`, `ext-json` and `ext-openssl`.

## Configure a client

```php
use Rakomi\Client;

$client = new Client(
    issuer: $issuer,             // e.g. https://api.rakomi.com/t/tn_...
    clientId: $clientId,
    clientSecret: $clientSecret, // leave out for a public client
);
```

| Option | Default | |
|---|---|---|
| `issuer` | none, required | The exact `iss` of the environment whose users sign in or whose tokens you accept. An `https` URL without user information, query or fragment; plain `http` only for `localhost`, `127.0.0.1` or `[::1]`. Compared character for character, never normalised. |
| `clientId` | none | Needed by every operation except `discover()` and `verifyAccessToken()`. |
| `clientSecret` | none | A confidential client. Without it the client is public and sends `client_id` in the body. |
| `clientAuthMethod` | `client_secret_basic` | Or `client_secret_post`. Both need a secret. |
| `transport` | `CurlTransport` | Your own HTTP client, see below. |
| `timeout` | `10` | Seconds one request may take in all, and one read of the metadata document with its key set. A refresh request takes at most 6. |
| `clock` | system clock | A callable returning the current time in seconds. |
| `clockTolerance` | `30` | Seconds of clock skew accepted on `exp`, `nbf` and `iat`, kept within 0 to 120. |
| `logger` | `error_log()` | A callable that receives warnings (see "Dropped answers" and "Share the keys between processes"). |
| `cache` | none | A PSR-16 cache, see "Share the keys between processes". |

A missing or invalid option throws `ConfigurationException` when the client is
built, before any request. There is no default issuer: `https://api.rakomi.com` on
its own is the issuer of the Rakomi platform, not of your tenant.

A client keeps the issuer's metadata for 5 minutes and its keys for the
`max-age` the issuer sends (at most 1 hour), in its own memory. Build one client
and reuse it. Where PHP starts anew for every web request, each request that needs
the metadata reads it from the issuer again, unless you pass a cache.

### Share the keys between processes

Pass any PSR-16 cache (`Psr\SimpleCache\CacheInterface`), for example the one of
Laravel, or Symfony's (`composer require symfony/cache psr/simple-cache`):

```php
use Symfony\Component\Cache\Adapter\ApcuAdapter;
use Symfony\Component\Cache\Psr16Cache;

$client = new Client(
    issuer: $issuer,
    clientId: $clientId,
    clientSecret: $clientSecret,
    cache: new Psr16Cache(new ApcuAdapter()),
);
```

**Whoever can write to this cache can replace the keys, and so make your API accept
tokens of their own.** Use a cache that only your application can write to: not a
directory other users of the machine can write to, and not a server open to other
applications.

The cache holds the issuer's metadata, its public keys and the time the keys were last
asked for. It never holds a token, a code or a secret. The limits stay the same: 5
minutes for the metadata, the `max-age` of the keys and at most 1 hour. An entry passes
every check a fetched document passes (issuer, origin of the endpoints, no private key
members); one that does not, that is damaged or that is dated in the future is not used,
and the issuer is asked. So it is when the cache fails. The first such case of a client is
logged.

For a token with an unknown key ID the keys are read again at most once per 30 seconds,
counted over all processes that share the cache. PSR-16 has no lock, so processes that
start at the same moment can each send one request. While another process is reading the
keys, or when its read failed, such a token throws `jwks/fetch_failed`.

## Sign a user in

```php
// 1. Sign-in request: keep the three values in the user's session, redirect the browser.
$request = $client->buildAuthorizationRequest('https://app.example.com/callback');
$_SESSION['rakomi'] = [
    'state' => $request->state,
    'nonce' => $request->nonce,
    'code_verifier' => $request->codeVerifier,
];
header('Location: ' . $request->url);
exit;
```

```php
// 2. Callback: check it, then exchange the code.
$stored = $_SESSION['rakomi'] ?? [];
unset($_SESSION['rakomi']);
$code = $client->validateCallback($_SERVER['QUERY_STRING'] ?? '', $stored['state'] ?? null);
$tokens = $client->exchangeCode(
    $code,
    $stored['code_verifier'],
    'https://app.example.com/callback',
    $stored['nonce'],
);
session_regenerate_id(true);
$tokens->idTokenClaims['sub']; // the user
$tokens->accessToken;
$tokens->refreshToken;
```

`buildAuthorizationRequest($redirectUri, $scope, $extra)` asks for `openid profile
email` unless you pass a scope. The verifier, state and nonce are 32 random bytes
each; the challenge is always S256. `$extra` may set `prompt`, `login_hint`,
`resource`, `ui_locales`, `max_age` and `acr_values`, nothing else. The redirect URI
must have a shape a Rakomi client can register: `https`; `http` only on
`127.0.0.1`, `[::1]` or `localhost`; or a reverse-DNS private-use scheme such as
`com.example.app:/callback`; never a fragment or a `*`.

`validateCallback()` takes the query string, or the parsed parameters. Pass the
query string when you can: a repeated `code`, `state` or `iss` is refused in it,
while PHP drops a repeated parameter from `$_GET`. It compares `state` in constant
time, then `iss`: a Rakomi issuer advertises RFC 9207 in its metadata, so a callback
without `iss`, or with any other value, is refused (`oauth/issuer_mismatch`). An
`error` parameter throws `OAuthException` with the code `oauth/<error>`, for example
`oauth/access_denied`. A callback without a stored sign-in throws
`StateMismatchException`.

`exchangeCode()` verifies the ID token of the answer: its signature with the issuer's
keys, `iss`, `aud` (your client ID; a list must contain it and `azp` must be it),
`exp`, `iat` and the nonce you stored.

## Refresh tokens

```php
$tokens = $client->refreshToken($storedRefreshToken);
$save($tokens->refreshToken); // first
$use($tokens->accessToken);   // then
```

Rakomi rotates the refresh token on every use. **Store the new refresh token before
you use the new access token**; the old one is spent. An answer without a new refresh
token is an error (`oauth/invalid_token_response`).

**One process at a time refreshes a token.** Two web requests that send the same
refresh token at once look like a stolen token to the issuer. Hold a lock from
reading the refresh token to storing the new one; PHP's own session lock is one, as
long as the session is not closed in between. Inside one process, a second fiber that
refreshes a token already being refreshed gets `config/unsupported_operation` and
nothing is sent: wait for the first one's result.

- When the answer is lost (no response, or a 5xx other than 503 and 521 to 523,
  within 8 seconds), the request is sent once more at once; the issuer hands a rotation
  whose answer was lost to an identical retry. If that retry does not settle it, the
  call throws `RefreshOutcomeUnknownException` (`auth/refresh_outcome_unknown`): end
  the session and sign the user in again. Never present that refresh token again.
- A request that was certainly not sent (the name was not found, or the connection or
  the TLS handshake failed) throws `oauth/network_error` and is not retried: the refresh
  token is still good, try again later. So it is after a `DiscoveryException`.
- A 503, 521 to 523, 429 or 408 throws `oauth/temporarily_unavailable` with
  `$e->retryAfterSeconds` (from `Retry-After`, at most 120). The token was not used.
- `oauth/invalid_grant` means the refresh token is no longer valid: sign the user in
  again.

## Revoke and sign out

```php
$client->revokeToken($tokens->refreshToken); // RFC 7009; an unknown token is a success too
$logout = $client->buildEndSessionUrl(
    idTokenHint: $tokens->idToken,
    postLogoutRedirectUri: 'https://app.example.com/bye',
);
$_SESSION['logout_state'] = $logout->state;
header('Location: ' . $logout->url);
exit;
```

Compare `$logout->state` with the `state` returned to the post-logout redirect URI, then
end your app's own session. An issuer without a revocation or end-session endpoint
throws `config/unsupported_operation`.

### Dropped answers

When a token answer cannot be used (no access token, an unknown `token_type`, an
`expires_in` that is not an integer, a refresh without a new refresh token, or an ID
token that fails verification), the client revokes the tokens that answer carried
before it throws, so the session it started does not outlive the error: its refresh
token first, then, on a code exchange, its access token. A failed revocation is logged
without the token and does not change the error.

## Verify access tokens in your API

```php
$token = $client->verifyAccessToken($bearerToken, audience: 'https://api.example.com');
$token->userId;              // null for a machine-to-machine token
$token->clientId;            // the client the token was issued to
$token->claims['tenant_id'];
```

- `audience`: the resource your API is known as; `aud` must be exactly that string.
- Without `audience`, `aud` must be the Rakomi platform audience and
  `requiredTenantId` is mandatory.
- `requiredClientId` also pins the client the token was issued to.

Verification accepts only RS256, PS256 and ES256. The key is chosen by `kid` from the
issuer's own key set (`jku`, `x5u`, `jwk` and `x5c` in the header are ignored), and the
algorithm is the key's: a header naming another one is refused. It checks `typ`
(`at+jwt`), `iss` exactly, `aud`, `exp`, `nbf`, `iat` (at most 3660 seconds old), the
required claims (`sub`, `tenant_id`, `iss`, `aud`, `exp`, `iat`, `jti`, plus `sid` and
`email` for a user token; a guest, `$token->isAnonymous`, has no email), `rkm_env`, and
the issuer's `revocation_epoch`. The client is the `client_id` claim, else `azp`; two
different ones are refused. Tokens bound to a DPoP key (`cnf.jkt`) are refused by this
method. Failures throw `TokenException`.

## Errors

Every failure is a `RakomiException` with a stable `$errorCode` for your code to
compare:

| Class | Codes |
|---|---|
| `ConfigurationException` | `config/missing_issuer`, `config/invalid_issuer`, `config/missing_client_id`, `config/invalid_option`, `config/missing_pin`, `config/missing_nonce`, `config/unsupported_operation` |
| `DiscoveryException` | `discovery/failed`, `discovery/issuer_mismatch`, `discovery/timeout`, `discovery/too_large`, `discovery/invalid_document`; from `Discovery::discover()` also `config/missing_issuer`, `config/invalid_issuer` and `config/invalid_option` |
| `StateMismatchException` | `state/mismatch` |
| `OAuthException` | `oauth/<error>` as the server sent it (`oauth/invalid_grant`, `oauth/invalid_client`, `oauth/access_denied`, …; an unknown one as `oauth/server_error`), `oauth/issuer_mismatch`, `oauth/invalid_token_response`, `oauth/network_error`, `oauth/temporarily_unavailable` |
| `RefreshOutcomeUnknownException` | `auth/refresh_outcome_unknown` |
| `TokenException` | `token/malformed`, `token/invalid_algorithm`, `token/invalid_signature`, `token/invalid_issuer`, `token/invalid_audience`, `token/invalid_type`, `token/expired`, `token/not_yet_valid`, `token/missing_claims`, `token/revoked`, `token/tenant_mismatch`, `token/client_mismatch`, `token/client_id_conflict`, `token/invalid_nonce`, `token/invalid_dpop_proof`, `jwks/fetch_failed`, `jwks/no_matching_key`, `auth/environment_mismatch` |

When the server answered, the exception also has `$status`, `$error`,
`$errorDescription`, `$requestId` and `$retryAfterSeconds`. Messages never contain the
client secret, a code, a PKCE verifier or a token.

An exception's trace holds the arguments of the calls it went through. PHP 8.2 and
later hide the ones that are secrets here. On PHP 8.1 set
`zend.exception_ignore_args = On`, as PHP's production settings do, so that a logged
trace shows none.

## Your own HTTP client

Pass an object that implements `Rakomi\Transport`:
`send($method, $url, $headers, $body, $timeout)` returns a `Rakomi\Response` (status,
headers with lower-case names, body). It verifies TLS certificates, does not follow
redirects, never sends a request again on its own, and ends the whole request within
`$timeout` seconds. When the request was certainly not sent it throws
`RequestNotSentException`: a refresh token is then still good. Any other exception means
that an answer may have been lost.

## Discovery

`$client->discover()` returns the issuer's metadata with its key set under `jwks`.
`Discovery::discover()` does the same without a client:

```php
use Rakomi\Discovery;
use Rakomi\DiscoveryException;

// The issuer of the environment whose tokens you accept: the exact `iss` its
// tokens carry.
$issuer = 'https://api.rakomi.com/t/tn_…';

try {
    $config = Discovery::discover($issuer);
} catch (DiscoveryException $e) {
    // The issuer could not be reached or returned an untrustworthy document.
}

$config['token_endpoint'];
$config['jwks']['keys']; // JSON Web Key Set
```

There is no default issuer. `https://api.rakomi.com` on its own is the issuer of
the Rakomi platform, not of your tenant, and its keys never verify your tokens.

`Discovery::discover()`:

- reads the issuer's OAuth 2.0 Authorization Server Metadata (RFC 8414),
  `https://host/.well-known/oauth-authorization-server/t/tn_…` for the issuer
  `https://host/t/tn_…`, then, when that cannot be fetched or read, its OpenID
  Connect discovery document, `https://host/t/tn_…/.well-known/openid-configuration`;
- moves on to the second document only when the first cannot be fetched or read:
  a failed request, a status other than 200, a redirect, more than 1 MiB, invalid
  JSON, or JSON that is not an object;
- stops at the first document that is a JSON object unless it passes every check:
  - its `issuer` equals the one you asked for, character for character:
    `https://host/t/x` and `https://host/t/x/` are different issuers;
  - it carries `issuer`, `authorization_endpoint`, `token_endpoint`, `jwks_uri`
    and `response_types_supported`, and an OpenID Connect document also
    `subject_types_supported` and `id_token_signing_alg_values_supported`;
  - `jwks_uri` and every `*_endpoint` member is an https URL without user
    information, and the `*_supported` lists it reads are arrays of strings;
  - `jwks_uri` and every `*_endpoint` member except `authorization_endpoint` and
    `end_session_endpoint` is on the origin (scheme, host, port) the document was
    read from;
- then fetches the key set at `jwks_uri`, which must hold a non-empty `keys` array of public
  keys: a key that carries a private or secret member (`d`, `p`, `q`, `dp`, `dq`, `qi`, `oth`, `k`)
  refuses the whole set (RFC 7517 section 9.1);
- accepts https only and never follows redirects; plain http is accepted only for
  an issuer on `localhost`, `127.0.0.1` or `[::1]` (local development), and then
  only for URLs on one of those hosts;
- allows 10 seconds for the whole call (pass another number of seconds as the
  third argument) and reads at most 1 MiB per response.

Every failure throws `DiscoveryException`. Its message never contains user
information from a URL and shows an issuer cut to 80 characters.

To use your own HTTP client, pass a callable as the second argument. It receives
the URL and returns the body of a response with status 200, or throws
`DiscoveryException`, with code 404 when the document does not exist. It must not
follow redirects. Discovery checks its deadline before and after each call.
Whatever it throws (any `Throwable`, an `Error` included) is a failed request: the `DiscoveryException`
raised names only the exception's class (or the HTTP status, for a
`DiscoveryException` with a code from 100 to 999), never its message, and does not
keep it as the previous exception, so no URL or host it quotes is shown.

## Development

```bash
composer install
composer test
```

The tests run the shared conformance vectors of the Rakomi server-side SDKs
(`conformance/v1`) against this client, together with tests of its own.

## Security

See [SECURITY.md](SECURITY.md).

## License

MIT, see [LICENSE](LICENSE).
