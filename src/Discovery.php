<?php

declare(strict_types=1);

namespace Rakomi;

/**
 * Authorization server metadata discovery for a Rakomi issuer.
 *
 * Fetches the issuer's metadata from the first of these that can be fetched and read:
 *
 * 1. OAuth 2.0 Authorization Server Metadata (RFC 8414 section 3.1), with the
 *    well-known segment inserted between the host and the issuer's path:
 *    `https://host/.well-known/oauth-authorization-server/t/x` for `https://host/t/x`;
 * 2. OpenID Connect Discovery 1.0 section 4, with the well-known segment appended:
 *    `https://host/t/x/.well-known/openid-configuration`.
 *
 * A document that cannot be fetched or read (any failure of the request, a status
 * other than 200, more than 1 MiB, invalid JSON, or JSON that is not an object)
 * moves on to the next form. A document that is read (a JSON object) must pass every
 * check, or discovery stops without trying the next form: it must name exactly the
 * issuer that was asked for, carry the required fields, and its known fields must
 * have the right types. Then the document's `jwks_uri` is fetched.
 *
 * Everything goes over HTTPS; plain http is accepted only for an issuer on
 * `localhost`, `127.0.0.1` or `[::1]`, and then only for URLs on one of those hosts.
 * The whole call has one deadline. Returns the metadata with the key set under `jwks`.
 */
final class Discovery
{
    public const WELL_KNOWN_PATH = '/.well-known/openid-configuration';
    public const AUTHORIZATION_SERVER_WELL_KNOWN_PATH = '/.well-known/oauth-authorization-server';

    /** Seconds allowed for the whole discovery call, all requests together. */
    public const TIMEOUT_SECONDS = 10;

    /** Largest response body read, in bytes. */
    public const MAX_BODY_BYTES = 1048576;

    /** Longest issuer, URL or field name shown in an error message, in characters. */
    private const DISPLAY_LIMIT = 80;

    /** Deepest nesting of arrays and objects a document may have. */
    private const MAX_DEPTH = 32;

    private const LOOPBACK_HOSTS = ['localhost', '127.0.0.1', '[::1]'];

    /** Fields every discovery document must carry. */
    private const REQUIRED_FIELDS = [
        'issuer',
        'authorization_endpoint',
        'token_endpoint',
        'jwks_uri',
        'response_types_supported',
    ];

    /** Fields an OpenID Connect discovery document must carry as well. */
    private const REQUIRED_OPENID_FIELDS = [
        'subject_types_supported',
        'id_token_signing_alg_values_supported',
    ];

    /** Members of a JSON Web Key that hold private or secret key material (RFC 7517 section 4, RFC 7518 sections 6.2.2, 6.3.2, 6.4). */
    private const PRIVATE_KEY_MEMBERS = ['d', 'p', 'q', 'dp', 'dq', 'qi', 'oth', 'k'];

    /** Endpoints the browser is sent to: they receive no credential, code or token from this library. */
    private const BROWSER_ENDPOINTS = ['authorization_endpoint', 'end_session_endpoint'];

    /** Fields that, when present, must be arrays of strings. */
    private const STRING_ARRAY_FIELDS = [
        'response_types_supported',
        'subject_types_supported',
        'id_token_signing_alg_values_supported',
        'scopes_supported',
        'grant_types_supported',
        'response_modes_supported',
        'token_endpoint_auth_methods_supported',
        'code_challenge_methods_supported',
        'claims_supported',
    ];

    /**
     * @param string $issuer Issuer identifier: an https URL without user information,
     *        query or fragment (http only on localhost, 127.0.0.1 or [::1]).
     * @param (callable(string): string)|null $fetcher Returns the body of a GET that
     *        answered 200, or throws DiscoveryException, with code 404 when the document
     *        does not exist. It must not follow redirects. Discovery checks the deadline
     *        before and after each call. Defaults to a cURL fetcher without redirects.
     *        What this fetcher throws (any Throwable, an Error included) is a failed request: the error
     *        discovery raises names only its class and code, never its message, and does
     *        not keep it as the previous exception, so no URL or host it carries is shown.
     * @param float $timeout Seconds allowed for the whole call; must be positive.
     * @return array<string, mixed> Discovery metadata plus the key set under `jwks`.
     * @throws DiscoveryException
     */
    public static function discover(
        #[\SensitiveParameter] string $issuer,
        ?callable $fetcher = null,
        float $timeout = self::TIMEOUT_SECONDS,
    ): array {
        try {
            return self::run($issuer, $fetcher, $timeout);
        } catch (DiscoveryException $e) {
            // Raised here, where discovery is called, from the message and code only: the trace of the one raised
            // deeper holds the arguments of the calls it went through (a requested URL, a value read from a
            // document). It is never passed to a call either, so no trace holds it as an argument.
            throw new DiscoveryException($e->getMessage(), $e->getCode(), errorCode: $e->errorCode);
        }
    }

    /**
     * @internal Discovery over a client's transport.
     * @return array{0: array<string, mixed>, 1: int|null, 2: array{metadata: string, openid: bool, jwks: string}} The
     *         metadata with the key set under `jwks`, the seconds the key set may be kept (its max-age; null when it
     *         names none), and both documents as they were read, for check().
     * @throws DiscoveryException
     */
    public static function read(#[\SensitiveParameter] string $issuer, Transport $transport, float $timeout): array
    {
        try {
            $maxAge = null;
            $source = [];
            $metadata = self::run($issuer, null, $timeout, $transport, $maxAge, $source);
            return [$metadata, $maxAge, $source];
        } catch (DiscoveryException $e) {
            throw new DiscoveryException($e->getMessage(), $e->getCode(), errorCode: $e->errorCode);
        }
    }

    /**
     * @internal The key set alone, read over a client's transport.
     * @return array{0: array<string, mixed>, 1: int|null, 2: string} The key set, the seconds it may be kept, and the
     *         document as it was read.
     * @throws DiscoveryException
     */
    public static function readKeySet(#[\SensitiveParameter] string $jwksUri, Transport $transport, float $timeout): array
    {
        $deadline = self::now() + $timeout;
        try {
            $maxAge = null;
            $body = '';
            $jwks = self::keySet(self::transportFetcher($transport, $deadline), false, $jwksUri, $deadline, $timeout, $maxAge, $body);
            return [self::toArray($jwks), $maxAge, $body];
        } catch (DiscoveryException $e) {
            throw new DiscoveryException($e->getMessage(), $e->getCode(), errorCode: $e->errorCode);
        }
    }

    /**
     * @internal Documents kept from an earlier read(), checked like fetched ones.
     * @return array<string, mixed> The metadata with the key set under `jwks`.
     * @throws DiscoveryException|UnreadableDocument
     */
    public static function check(
        #[\SensitiveParameter] string $issuer,
        #[\SensitiveParameter] string $metadata,
        bool $openIdConfiguration,
        #[\SensitiveParameter] string $jwks,
    ): array {
        self::assertSize($metadata);
        self::assertSize($jwks);
        $document = self::decodeObject($metadata, 'discovery document');
        self::checkMetadata($document, $issuer, $openIdConfiguration, self::validateIssuer($issuer), self::origin($issuer));
        return ['jwks' => self::toArray(self::decodeKeySet($jwks))] + self::toArray($document);
    }

    /**
     * @internal A key set kept from an earlier read, checked like a fetched one, as is the URL it is read again from.
     * @return array<string, mixed>
     * @throws DiscoveryException|UnreadableDocument
     */
    public static function checkKeySet(
        #[\SensitiveParameter] string $issuer,
        #[\SensitiveParameter] string $jwksUri,
        #[\SensitiveParameter] string $jwks,
    ): array {
        self::assertSize($jwks);
        self::checkEndpoint('jwks_uri', $jwksUri, self::validateIssuer($issuer), self::origin($issuer));
        return self::toArray(self::decodeKeySet($jwks));
    }

    /** @return \Closure(string): Response */
    private static function transportFetcher(Transport $transport, float $deadline): \Closure
    {
        return static fn (#[\SensitiveParameter] string $url): Response
            => $transport->send('GET', $url, ['accept' => 'application/json'], null, $deadline - self::now());
    }

    /**
     * @param callable(string): string|null $fetcher
     * @param array{metadata?: string, openid?: bool, jwks?: string} $source
     * @return array<string, mixed>
     */
    private static function run(
        #[\SensitiveParameter] string $issuer,
        ?callable $fetcher,
        float $timeout,
        ?Transport $transport = null,
        ?int &$maxAge = null,
        array &$source = [],
    ): array {
        $loopback = self::validateIssuer($issuer);
        if (!($timeout > 0) || is_infinite($timeout)) {
            throw new DiscoveryException('The timeout must be a positive number of seconds.', errorCode: 'config/invalid_option');
        }
        $deadline = self::now() + $timeout;
        $ownFetcher = $fetcher === null && $transport === null;
        if ($transport !== null) {
            $fetcher = self::transportFetcher($transport, $deadline);
        }
        $fetcher ??= static fn (#[\SensitiveParameter] string $url): string => self::fetch($url, $deadline - self::now(), $loopback);

        $metadata = null;
        $lastError = null;
        foreach (self::discoveryUrls($issuer) as $index => $url) {
            try {
                $body = self::get($fetcher, $ownFetcher, $url, $deadline, $timeout);
                $document = self::decodeObject($body, 'discovery document');
            } catch (UnreadableDocument $e) {
                self::assertBeforeDeadline($deadline, $timeout);
                if ($e->getCode() !== 404) {
                    $lastError = $e->asDiscoveryException();
                }
                continue;
            }
            self::checkMetadata($document, $issuer, $index === 1, $loopback, self::origin($url));
            $metadata = $document;
            $source = ['metadata' => $body, 'openid' => $index === 1];
            break;
        }
        if ($metadata === null) {
            throw $lastError ?? new DiscoveryException('No discovery document was found for the issuer.');
        }

        $keys = '';
        $jwks = self::keySet($fetcher, $ownFetcher, $metadata->jwks_uri, $deadline, $timeout, $maxAge, $keys);
        $source['jwks'] = $keys;
        $result = self::toArray($metadata);
        $result['jwks'] = self::toArray($jwks);
        return $result;
    }

    /**
     * Fetches and checks a key set.
     *
     * @param callable(string): (string|Response) $fetcher
     */
    private static function keySet(
        callable $fetcher,
        bool $ownFetcher,
        #[\SensitiveParameter] string $jwksUri,
        float $deadline,
        float $timeout,
        ?int &$maxAge,
        string &$body,
    ): \stdClass {
        try {
            $body = self::get($fetcher, $ownFetcher, $jwksUri, $deadline, $timeout, $maxAge);
            return self::decodeKeySet($body);
        } catch (UnreadableDocument $e) {
            throw $e->asDiscoveryException();
        }
    }

    /** @throws DiscoveryException|UnreadableDocument */
    private static function decodeKeySet(#[\SensitiveParameter] string $body): \stdClass
    {
        $jwks = self::decodeObject($body, 'key set');
        foreach (is_array($jwks->keys ?? null) ? $jwks->keys : [] as $key) {
            if (!$key instanceof \stdClass) {
                continue;
            }
            foreach (self::PRIVATE_KEY_MEMBERS as $member) {
                if (property_exists($key, $member)) {
                    throw new DiscoveryException('A key of the key set carries the private member ' . self::display($member) . '.', errorCode: 'discovery/invalid_document');
                }
            }
        }
        if (
            !isset($jwks->keys)
            || !is_array($jwks->keys)
            || $jwks->keys === []
            || array_filter($jwks->keys, static fn ($key): bool => !$key instanceof \stdClass) !== []
        ) {
            throw new DiscoveryException('Key set is missing a non-empty ' . self::display('keys') . ' array of objects.', errorCode: 'discovery/invalid_document');
        }
        return $jwks;
    }

    /**
     * The discovery document URLs of an issuer, in the order they are tried.
     *
     * @return list<string>
     * @throws DiscoveryException
     */
    public static function discoveryUrls(#[\SensitiveParameter] string $issuer): array
    {
        try {
            self::validateIssuer($issuer);
        } catch (DiscoveryException $e) {
            throw new DiscoveryException($e->getMessage(), $e->getCode(), errorCode: $e->errorCode);
        }
        $start = strpos($issuer, '://') + 3;
        $originLength = $start + strcspn($issuer, '/', $start);
        $origin = substr($issuer, 0, $originLength);
        $path = rtrim(substr($issuer, $originLength), '/');
        return [
            $origin . self::AUTHORIZATION_SERVER_WELL_KNOWN_PATH . $path,
            $origin . $path . self::WELL_KNOWN_PATH,
        ];
    }

    /**
     * @internal Default fetcher: GET without redirects, bounded time and size.
     * Plain http only when $allowLoopbackHttp is set and the host is a loopback literal.
     */
    public static function fetch(
        #[\SensitiveParameter] string $url,
        float $timeoutSeconds = self::TIMEOUT_SECONDS,
        bool $allowLoopbackHttp = false,
    ): string {
        $http = self::checkUrl($url, 'url', $allowLoopbackHttp)['scheme'] === 'http';
        $milliseconds = (int) ceil($timeoutSeconds * 1000);
        if ($milliseconds < 1) {
            throw new DiscoveryException('Request timed out.', errorCode: 'discovery/timeout');
        }
        $ch = curl_init($url);
        if ($ch === false) {
            throw new DiscoveryException('Could not initialise the HTTP client.');
        }
        $body = '';
        $tooLarge = false;
        curl_setopt_array($ch, [
            CURLOPT_FOLLOWLOCATION => false,
            CURLOPT_MAXREDIRS => 0,
            CURLOPT_CONNECTTIMEOUT_MS => $milliseconds,
            CURLOPT_TIMEOUT_MS => $milliseconds,
            CURLOPT_PROTOCOLS => $http ? CURLPROTO_HTTP : CURLPROTO_HTTPS,
            CURLOPT_SSL_VERIFYPEER => true,
            CURLOPT_SSL_VERIFYHOST => 2,
            CURLOPT_HTTPHEADER => ['Accept: application/json'],
            CURLOPT_MAXFILESIZE => self::MAX_BODY_BYTES,
            CURLOPT_WRITEFUNCTION => static function ($handle, string $chunk) use (&$body, &$tooLarge): int {
                $written = self::appendChunk($body, $chunk);
                $tooLarge = $written !== strlen($chunk);
                return $written;
            },
        ]);
        $ok = curl_exec($ch);
        $errno = curl_errno($ch);
        $status = curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
        unset($ch);

        if ($tooLarge || $errno === CURLE_FILESIZE_EXCEEDED) {
            throw new DiscoveryException('Response is larger than ' . self::MAX_BODY_BYTES . ' bytes.', errorCode: 'discovery/too_large');
        }
        if ($errno === CURLE_OPERATION_TIMEDOUT) {
            throw new DiscoveryException('Request timed out.', errorCode: 'discovery/timeout');
        }
        if ($ok === false || $errno !== 0) {
            throw new DiscoveryException('Request failed.');
        }
        if ($status !== 200) {
            throw new DiscoveryException("Unexpected HTTP status $status.", $status);
        }
        return $body;
    }

    /**
     * @internal Appends a received chunk unless the body would exceed MAX_BODY_BYTES.
     * Returns the number of bytes taken: strlen($chunk), or 0 to make cURL abort.
     */
    public static function appendChunk(string &$body, string $chunk): int
    {
        if (strlen($body) + strlen($chunk) > self::MAX_BODY_BYTES) {
            return 0;
        }
        $body .= $chunk;
        return strlen($chunk);
    }

    /**
     * The issuer is used exactly as given: `https://host/t/x` and `https://host/t/x/`
     * are different issuers (OpenID Connect Discovery 1.0 section 4.3, RFC 8414 section 3.3).
     * Returns whether the issuer's host is a loopback literal.
     */
    private static function validateIssuer(#[\SensitiveParameter] string $issuer): bool
    {
        $code = trim($issuer) === '' ? 'config/missing_issuer' : 'config/invalid_issuer';
        $parts = self::checkUrl($issuer, 'issuer', true, $code);
        if (strpbrk($issuer, '?#') !== false) {
            throw new DiscoveryException('Issuer must not contain a query or fragment.', errorCode: $code);
        }
        return $parts['loopback'];
    }

    /**
     * Checks a URL on its text: https (http only for a loopback host when allowed),
     * a host, no user information, no whitespace or control characters.
     *
     * @return array{scheme: string, loopback: bool}
     */
    private static function checkUrl(
        #[\SensitiveParameter] mixed $url,
        string $name,
        bool $allowLoopbackHttp,
        string $errorCode = 'discovery/failed',
    ): array {
        $shown = self::display($name);
        $insecure = new DiscoveryException(
            "$shown must be an https URL (http only for localhost, 127.0.0.1 or [::1]).",
            errorCode: $errorCode,
        );
        if (!is_string($url) || $url === '' || preg_match('/(*UCP)[\s\p{Cc}]/u', $url) !== 0) {
            throw $insecure;
        }
        if (stripos($url, 'https://') === 0) {
            $scheme = 'https';
        } elseif (stripos($url, 'http://') === 0) {
            $scheme = 'http';
        } else {
            throw $insecure;
        }
        $start = strlen($scheme) + 3;
        $authority = substr($url, $start, strcspn($url, '/?#', $start));
        if (str_contains($authority, '@')) {
            throw new DiscoveryException("$shown must not carry user information.", errorCode: $errorCode);
        }
        $host = (string) preg_replace('/:[0-9]+$/', '', $authority);
        if ($host === '' || str_contains($authority, '\\')) {
            throw $insecure;
        }
        $loopback = in_array(strtolower($host), self::LOOPBACK_HOSTS, true);
        if ($scheme === 'http' && !($allowLoopbackHttp && $loopback)) {
            throw $insecure;
        }
        $parsed = parse_url($url);
        if ($parsed === false || ($parsed['host'] ?? '') === '') {
            throw $insecure;
        }
        return ['scheme' => $scheme, 'loopback' => $loopback];
    }

    /** The origin of a checked URL: scheme and host in lower case, and the port, the scheme's default one included. */
    private static function origin(#[\SensitiveParameter] string $url): string
    {
        $parts = parse_url($url);
        $scheme = strtolower($parts['scheme']);
        return $scheme . '://' . strtolower($parts['host']) . ':' . ($parts['port'] ?? ($scheme === 'https' ? 443 : 80));
    }

    private static function checkMetadata(
        #[\SensitiveParameter] \stdClass $document,
        #[\SensitiveParameter] string $issuer,
        bool $openIdConfiguration,
        bool $loopback,
        #[\SensitiveParameter] string $origin,
    ): void {
        $code = 'discovery/invalid_document';
        if (!property_exists($document, 'issuer')) {
            throw new DiscoveryException('Discovery document is missing ' . self::display('issuer') . '.', errorCode: $code);
        }
        if (!is_string($document->issuer)) {
            throw new DiscoveryException('Discovery document field ' . self::display('issuer') . ' is not a string.', errorCode: $code);
        }
        if ($document->issuer !== $issuer) {
            throw new DiscoveryException(sprintf(
                'Discovery document issuer %s does not match the requested issuer %s.',
                self::display($document->issuer),
                self::display($issuer),
            ), errorCode: 'discovery/issuer_mismatch');
        }

        $required = $openIdConfiguration
            ? array_merge(self::REQUIRED_FIELDS, self::REQUIRED_OPENID_FIELDS)
            : self::REQUIRED_FIELDS;
        foreach ($required as $field) {
            if (!property_exists($document, $field) || $document->{$field} === '' || $document->{$field} === []) {
                throw new DiscoveryException('Discovery document is missing ' . self::display($field) . '.', errorCode: $code);
            }
        }

        foreach (get_object_vars($document) as $field => $value) {
            $field = (string) $field;
            if ($field === 'jwks_uri' || str_ends_with($field, '_endpoint')) {
                self::checkEndpoint($field, $value, $loopback, $origin);
            } elseif (in_array($field, self::STRING_ARRAY_FIELDS, true)) {
                if (!is_array($value) || array_filter($value, static fn ($item): bool => !is_string($item)) !== []) {
                    throw new DiscoveryException(
                        'Discovery document field ' . self::display($field) . ' is not an array of strings.',
                        errorCode: $code,
                    );
                }
            }
        }
    }

    private static function checkEndpoint(
        string $field,
        #[\SensitiveParameter] mixed $value,
        bool $loopback,
        #[\SensitiveParameter] string $origin,
    ): void {
        $code = 'discovery/invalid_document';
        self::checkUrl($value, $field, $loopback, $code);
        if (!in_array($field, self::BROWSER_ENDPOINTS, true) && self::origin($value) !== $origin) {
            // A client secret, a code or a token sent there would go to another host.
            throw new DiscoveryException(
                self::display($field) . ' is not on the origin the document was read from.',
                errorCode: $code,
            );
        }
    }

    /**
     * The built-in fetcher throws only fixed texts, kept as they are. What a caller's fetcher throws may
     * quote the URL, its authority or its host, so only its class and code are shown, and the exception
     * itself is never kept as the previous one.
     *
     * @param callable(string): (string|Response) $fetcher
     * @throws UnreadableDocument when the fetch failed before the deadline (the deadline is a plain DiscoveryException)
     */
    private static function get(
        callable $fetcher,
        bool $ownFetcher,
        #[\SensitiveParameter] string $url,
        float $deadline,
        float $timeout,
        ?int &$maxAge = null,
    ): string {
        self::assertBeforeDeadline($deadline, $timeout);
        $failure = null;
        try {
            $body = $fetcher($url);
        } catch (DiscoveryException $e) {
            // Only a three-digit status (100-999) is kept as the code, as only that is shown in the message.
            $failure = $ownFetcher
                ? new UnreadableDocument($e->getMessage(), $e->getCode(), $e->errorCode)
                : new UnreadableDocument(self::fetcherFailure($e), self::httpStatus($e) ?? 0);
        } catch (\Throwable $e) {
            // \Error too (a TypeError from the fetcher's own code): its message may quote the URL as well.
            $failure = new UnreadableDocument(self::fetcherFailure($e));
        }
        // A request that ended after the deadline, failed or not, is the timeout: for the jwks_uri as for a
        // discovery URL, never the request's own failure and never the next URL.
        self::assertBeforeDeadline($deadline, $timeout);
        if ($failure !== null) {
            throw $failure;
        }
        if ($body instanceof Response) {
            if ($body->status !== 200) {
                throw new UnreadableDocument("Unexpected HTTP status {$body->status}.", $body->status);
            }
            $cacheControl = $body->headers['cache-control'] ?? '';
            if (preg_match('/(?:^|[,\s])max-age=(\d{1,10})(?:$|[,\s;])/iD', $cacheControl, $match) === 1) {
                $maxAge = (int) $match[1];
            }
            $body = $body->body;
        }
        if (!is_string($body)) {
            throw new UnreadableDocument('The fetcher did not return a string.');
        }
        self::assertSize($body);
        return $body;
    }

    /** @throws UnreadableDocument */
    private static function assertSize(#[\SensitiveParameter] string $body): void
    {
        if (strlen($body) > self::MAX_BODY_BYTES) {
            throw new UnreadableDocument('Response is larger than ' . self::MAX_BODY_BYTES . ' bytes.', 0, 'discovery/too_large');
        }
    }

    private static function fetcherFailure(\Throwable $e): string
    {
        $status = self::httpStatus($e);
        if ($status !== null) {
            return "Unexpected HTTP status $status.";
        }
        $class = new \ReflectionClass($e);
        return 'Request failed: the fetcher threw '
            . ($class->isAnonymous() ? 'an exception of an anonymous class' : self::displayName($class->getName())) . '.';
    }

    /** The code of a DiscoveryException when it is a three-digit status (100-999, the bound every
     * Rakomi SDK uses), else null. */
    private static function httpStatus(\Throwable $e): ?int
    {
        $code = $e->getCode();
        return $e instanceof DiscoveryException && is_int($code) && $code >= 100 && $code <= 999 ? $code : null;
    }

    private static function assertBeforeDeadline(float $deadline, float $timeout): void
    {
        if (self::now() >= $deadline) {
            throw new DiscoveryException(sprintf('Discovery did not finish within %g seconds.', $timeout), errorCode: 'discovery/timeout');
        }
    }

    private static function now(): float
    {
        return hrtime(true) / 1e9;
    }

    /**
     * A body whose JSON root is an object is read. A body that starts as an object but that the
     * parser refuses for its nesting depth, for a `\u` escape of an unpaired UTF-16 surrogate,
     * or for a member name PHP objects cannot hold (one starting with NUL) was still received as
     * an object: that is a DiscoveryException, which stops discovery. Depth and surrogates are
     * found before parsing, so the rest of the body may be malformed. A body that is not valid
     * UTF-8 is unreadable, whatever it holds: that is checked first.
     *
     * @throws UnreadableDocument when the body is not JSON or its root is not an object
     */
    private static function decodeObject(#[\SensitiveParameter] string $body, string $what): \stdClass
    {
        // Invalid UTF-8 is unreadable before anything else, so it falls through even when the
        // body starts as an object that the scan below would refuse.
        if (preg_match('//u', $body) !== 1) {
            throw new UnreadableDocument("The $what is not valid UTF-8.");
        }
        $object = str_starts_with(ltrim($body, " \t\n\r"), '{');
        $refusal = self::refusal($body);
        if ($refusal !== null) {
            if ($object) {
                throw new DiscoveryException("The $what is a JSON object $refusal.", errorCode: 'discovery/invalid_document');
            }
            throw new UnreadableDocument("The $what is not valid JSON.");
        }
        try {
            $data = json_decode($body, false, self::MAX_DEPTH + 1, JSON_THROW_ON_ERROR);
        } catch (\JsonException $e) {
            if ($object && $e->getCode() === JSON_ERROR_INVALID_PROPERTY_NAME) {
                throw new DiscoveryException("The $what has a member name starting with NUL.", errorCode: 'discovery/invalid_document');
            }
            throw new UnreadableDocument("The $what is not valid JSON.");
        }
        if (!$data instanceof \stdClass) {
            throw new UnreadableDocument("The $what is not a JSON object.");
        }
        return $data;
    }

    /**
     * Why the parser would refuse a body although it may start as an object, or null: it opens
     * more than MAX_DEPTH arrays and objects inside one another (brackets outside strings), or a
     * string holds a `\u` escape of a UTF-16 surrogate that is not half of a pair.
     */
    private static function refusal(#[\SensitiveParameter] string $body): ?string
    {
        // The four hex digits of a \u escape at $at, or null; constant work per escape, so the
        // whole scan is one linear pass over the body.
        $unit = static fn (int $at): ?int => $at + 4 <= strlen($body) && strspn($body, '0123456789abcdefABCDEF', $at, 4) === 4
            ? (int) hexdec(substr($body, $at, 4))
            : null;
        $high = static fn (?int $u): bool => $u !== null && $u >= 0xD800 && $u <= 0xDBFF;
        $low = static fn (?int $u): bool => $u !== null && $u >= 0xDC00 && $u <= 0xDFFF;
        $length = strlen($body);
        $depth = 0;
        $inString = false;
        for ($i = 0; $i < $length; $i++) {
            $c = $body[$i];
            if (!$inString) {
                if ($c === '"') {
                    $inString = true;
                } elseif ($c === '{' || $c === '[') {
                    if (++$depth > self::MAX_DEPTH) {
                        return 'nested too deeply';
                    }
                } elseif ($c === '}' || $c === ']') {
                    // Never below 0, so leading closing brackets cannot hide the depth of what follows.
                    $depth = max(0, $depth - 1);
                }
                continue;
            }
            if ($c === '"') {
                $inString = false;
            } elseif ($c === '\\' && ($body[$i + 1] ?? '') === 'u' && ($first = $unit($i + 2)) !== null) {
                $i += 5;
                if ($high($first)) {
                    if (substr($body, $i + 1, 2) !== '\\u' || !$low($unit($i + 3))) {
                        return 'holding an unpaired surrogate escape';
                    }
                    $i += 6;
                } elseif ($low($first)) {
                    return 'holding an unpaired surrogate escape';
                }
            } elseif ($c === '\\') {
                $i++;
            }
        }
        return null;
    }

    /** @return array<string, mixed> */
    private static function toArray(\stdClass $object): array
    {
        return json_decode(json_encode($object, JSON_THROW_ON_ERROR), true, 512, JSON_THROW_ON_ERROR);
    }

    /**
     * A value for an error message (an issuer, a URL, or a field name read from a document): user
     * information removed, at most DISPLAY_LIMIT characters, quoted and escaped. Every character of
     * the Unicode categories Cc, Cf, Cn, Co, Zl and Zp (DEL, C1 controls, NEL, bidirectional
     * controls, code points unassigned in PCRE's Unicode tables, private use, U+2028, U+2029) is
     * escaped as \uxxxx.
     */
    private static function display(#[\SensitiveParameter] string $value): string
    {
        $scheme = strpos($value, '://');
        if ($scheme !== false) {
            $start = $scheme + 3;
            $length = strcspn($value, '/?#', $start);
            $authority = substr($value, $start, $length);
            $at = strrpos($authority, '@');
            if ($at !== false) {
                $value = substr($value, 0, $start) . substr($authority, $at + 1) . substr($value, $start + $length);
            }
        }
        return self::escaped((string) json_encode(
            self::cut($value),
            JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_INVALID_UTF8_SUBSTITUTE,
        ));
    }

    /**
     * A name for an error message, shown as it is but for these: bytes that are not UTF-8 become U+FFFD,
     * at most DISPLAY_LIMIT characters ("…" appended when cut), and the characters display() escapes
     * are escaped as \uxxxx.
     */
    private static function displayName(#[\SensitiveParameter] string $name): string
    {
        return self::escaped(self::cut($name));
    }

    /** Valid UTF-8 (U+FFFD for any other byte), at most DISPLAY_LIMIT characters, "…" appended when cut. */
    private static function cut(#[\SensitiveParameter] string $text): string
    {
        if (preg_match('//u', $text) !== 1) {
            $text = (string) json_decode((string) json_encode($text, JSON_INVALID_UTF8_SUBSTITUTE));
        }
        if (preg_match('/^.{' . self::DISPLAY_LIMIT . '}(?=.)/su', $text, $match) === 1) {
            $text = $match[0] . '…';
        }
        return $text;
    }

    /** Every character of the categories Cc, Cf, Cn, Co, Zl and Zp in valid UTF-8 text escaped as \uxxxx. */
    private static function escaped(#[\SensitiveParameter] string $text): string
    {
        return (string) preg_replace_callback(
            '/[\p{Cc}\p{Cf}\p{Cn}\p{Co}\p{Zl}\p{Zp}]/u',
            // json_encode() gives a non-ASCII character as \uXXXX escapes (a surrogate pair above
            // U+FFFF); DEL is the one ASCII character the pattern matches that it leaves as it is.
            static fn (array $match): string => strlen($match[0]) === 1
                ? sprintf('\\u%04x', ord($match[0]))
                : trim((string) json_encode($match[0]), '"'),
            $text,
        );
    }
}
