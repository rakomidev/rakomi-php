# rakomi/sdk

PHP SDK for [Rakomi](https://rakomi.com), EU-native authentication as a service.

This first release provides authorization server metadata discovery: it reads an
issuer's metadata and signing keys so that your application can validate tokens.

## Install

```bash
composer require rakomi/sdk
```

Requires PHP 8.1 or later with `ext-curl` and `ext-json`.

## Usage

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

## Security

See [SECURITY.md](SECURITY.md).

## License

MIT, see [LICENSE](LICENSE).
