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
  `https://host/t/tn_…`, and when that cannot be fetched, its OpenID Connect
  discovery document, `https://host/t/tn_…/.well-known/openid-configuration`;
  a document naming another issuer stops discovery;
- accepts https issuers only and never follows redirects;
- requires the returned `issuer` to equal the one you asked for, character for
  character: `https://host/t/x` and `https://host/t/x/` are different issuers;
- requires `issuer`, `jwks_uri` and `token_endpoint`, and https URLs for endpoints;
- applies a 5 second timeout and a 1 MiB size limit per request.

To use your own HTTP client, pass a callable as the second argument. It receives
an https URL and returns the response body, or throws `DiscoveryException`, with
code 404 when the document does not exist.

## Development

```bash
composer install
composer test
```

## Security

See [SECURITY.md](SECURITY.md).

## License

MIT, see [LICENSE](LICENSE).
