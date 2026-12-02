<?php

declare(strict_types=1);

namespace Rakomi;

/**
 * Authorization server metadata discovery for a Rakomi issuer.
 *
 * Fetches the issuer's metadata from the first of these that exists:
 *
 * 1. OAuth 2.0 Authorization Server Metadata (RFC 8414 section 3.1), with the
 *    well-known segment inserted between the host and the issuer's path:
 *    `https://host/.well-known/oauth-authorization-server/t/x` for `https://host/t/x`;
 * 2. OpenID Connect Discovery 1.0 section 4, with the well-known segment appended:
 *    `https://host/t/x/.well-known/openid-configuration`.
 *
 * A document that cannot be fetched or read moves on to the next form; a document
 * that is read is used only if it names exactly the issuer that was asked for, and
 * otherwise discovery stops. Then the document's `jwks_uri` is fetched. Everything
 * goes over HTTPS only. Returns the metadata with the key set under `jwks`.
 */
final class Discovery
{
    public const WELL_KNOWN_PATH = '/.well-known/openid-configuration';
    public const AUTHORIZATION_SERVER_WELL_KNOWN_PATH = '/.well-known/oauth-authorization-server';
    public const TIMEOUT_SECONDS = 5;
    public const MAX_BODY_BYTES = 1048576;

    private const REQUIRED_FIELDS = ['issuer', 'jwks_uri', 'token_endpoint'];
    private const URL_FIELDS = ['jwks_uri', 'token_endpoint', 'authorization_endpoint'];

    /**
     * @param string $issuer Issuer identifier, an https URL without query or fragment.
     * @param (callable(string): string)|null $fetcher Returns the body of an https GET
     *        or throws DiscoveryException, with code 404 when the document does not exist.
     *        Defaults to a cURL fetcher without redirects.
     * @return array<string, mixed> Discovery metadata plus the key set under `jwks`.
     * @throws DiscoveryException
     */
    public static function discover(string $issuer, ?callable $fetcher = null): array
    {
        self::validateIssuer($issuer);
        $fetcher ??= [self::class, 'fetch'];

        $metadata = null;
        $lastError = null;
        foreach (self::discoveryUrls($issuer) as $url) {
            try {
                $metadata = self::decode(self::get($fetcher, $url), 'discovery document');
                break;
            } catch (DiscoveryException $e) {
                if ($e->getCode() !== 404) {
                    $lastError = $e;
                }
            }
        }
        if ($metadata === null) {
            throw $lastError ?? new DiscoveryException('No discovery document was found for the issuer.');
        }

        foreach (self::REQUIRED_FIELDS as $field) {
            if (!isset($metadata[$field]) || !is_string($metadata[$field]) || $metadata[$field] === '') {
                throw new DiscoveryException("Discovery document is missing '$field'.");
            }
        }
        if ($metadata['issuer'] !== $issuer) {
            throw new DiscoveryException('Discovery document issuer does not match the requested issuer.');
        }
        foreach (self::URL_FIELDS as $field) {
            if (isset($metadata[$field])) {
                self::assertHttps($metadata[$field], $field);
            }
        }

        $jwks = self::decode(self::get($fetcher, $metadata['jwks_uri']), 'key set');
        if (!isset($jwks['keys']) || !is_array($jwks['keys']) || $jwks['keys'] === [] || !array_is_list($jwks['keys'])) {
            throw new DiscoveryException("Key set is missing a non-empty 'keys' array.");
        }

        $metadata['jwks'] = $jwks;
        return $metadata;
    }

    /**
     * The discovery document URLs of an issuer, in the order they are tried.
     *
     * @return list<string>
     */
    public static function discoveryUrls(string $issuer): array
    {
        self::validateIssuer($issuer);
        $base = rtrim($issuer, '/');
        $path = rtrim((string) (parse_url($issuer, PHP_URL_PATH) ?? ''), '/');
        $origin = substr($base, 0, strlen($base) - strlen($path));
        return [
            $origin . self::AUTHORIZATION_SERVER_WELL_KNOWN_PATH . $path,
            $base . self::WELL_KNOWN_PATH,
        ];
    }

    /** @internal Default fetcher: HTTPS GET without redirects, bounded time and size. */
    public static function fetch(string $url): string
    {
        self::assertHttps($url, 'url');
        $ch = curl_init($url);
        if ($ch === false) {
            throw new DiscoveryException('Could not initialise the HTTP client.');
        }
        curl_setopt_array($ch, [
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_FOLLOWLOCATION => false,
            CURLOPT_CONNECTTIMEOUT => self::TIMEOUT_SECONDS,
            CURLOPT_TIMEOUT => self::TIMEOUT_SECONDS,
            CURLOPT_PROTOCOLS => CURLPROTO_HTTPS,
            CURLOPT_SSL_VERIFYPEER => true,
            CURLOPT_SSL_VERIFYHOST => 2,
            CURLOPT_HTTPHEADER => ['Accept: application/json'],
            CURLOPT_MAXFILESIZE => self::MAX_BODY_BYTES,
        ]);
        $body = curl_exec($ch);
        $status = curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
        $failed = $body === false;
        curl_close($ch);

        if ($failed || !is_string($body)) {
            throw new DiscoveryException('Request failed.');
        }
        if ($status !== 200) {
            throw new DiscoveryException("Unexpected HTTP status $status.", $status);
        }
        return $body;
    }

    /**
     * The issuer is used exactly as given: `https://host/t/x` and `https://host/t/x/`
     * are different issuers (OpenID Connect Discovery 1.0 section 4.3, RFC 8414 section 3.3).
     */
    private static function validateIssuer(string $issuer): void
    {
        self::assertHttps($issuer, 'issuer');
        $parts = parse_url($issuer);
        if ($parts === false || isset($parts['query']) || isset($parts['fragment'])) {
            throw new DiscoveryException('Issuer must not contain a query or fragment.');
        }
    }

    private static function assertHttps(mixed $url, string $name): void
    {
        $parts = is_string($url) ? parse_url($url) : false;
        if (
            $parts === false
            || strtolower($parts['scheme'] ?? '') !== 'https'
            || ($parts['host'] ?? '') === ''
            || isset($parts['user'])
            || isset($parts['pass'])
        ) {
            throw new DiscoveryException("'$name' must be an https URL.");
        }
    }

    /** @param callable(string): string $fetcher */
    private static function get(callable $fetcher, string $url): string
    {
        $body = $fetcher($url);
        if (strlen($body) > self::MAX_BODY_BYTES) {
            throw new DiscoveryException('Response is too large.');
        }
        return $body;
    }

    /** @return array<string, mixed> */
    private static function decode(string $body, string $what): array
    {
        try {
            $data = json_decode($body, true, 32, JSON_THROW_ON_ERROR);
        } catch (\JsonException) {
            throw new DiscoveryException("The $what is not valid JSON.");
        }
        if (!is_array($data) || array_is_list($data)) {
            throw new DiscoveryException("The $what is not a JSON object.");
        }
        return $data;
    }
}
