<?php

declare(strict_types=1);

namespace Rakomi\Tests;

use PHPUnit\Framework\TestCase;
use Rakomi\Discovery;
use Rakomi\DiscoveryException;

final class DiscoveryTest extends TestCase
{
    private const ISSUER = 'https://issuer.example';

    private const AS_URL = self::ISSUER . Discovery::AUTHORIZATION_SERVER_WELL_KNOWN_PATH;

    private const OIDC_URL = self::ISSUER . Discovery::WELL_KNOWN_PATH;

    private const JWKS_URL = self::ISSUER . '/jwks.json';

    /**
     * A fetcher answering from $responses; a URL without a response answers 404.
     *
     * @param array<string, string|DiscoveryException> $responses
     * @param list<string> $calls
     */
    private static function fetcher(array $responses, array &$calls = []): callable
    {
        return static function (string $url) use ($responses, &$calls): string {
            $calls[] = $url;
            $response = $responses[$url] ?? new DiscoveryException('Unexpected HTTP status 404.', 404);
            if ($response instanceof DiscoveryException) {
                throw $response;
            }
            return $response;
        };
    }

    /** @return array<string, mixed> An OpenID Connect discovery document. */
    private static function metadata(array $override = [], string $issuer = self::ISSUER): array
    {
        return $override + [
            'issuer' => $issuer,
            'authorization_endpoint' => $issuer . '/authorize',
            'token_endpoint' => $issuer . '/token',
            'userinfo_endpoint' => $issuer . '/userinfo',
            'jwks_uri' => self::JWKS_URL,
            'response_types_supported' => ['code'],
            'subject_types_supported' => ['public'],
            'id_token_signing_alg_values_supported' => ['RS256'],
            'resource_indicators_supported' => true,
        ];
    }

    /** @return array<string, mixed> RFC 8414 metadata: no OpenID-only fields. */
    private static function asMetadata(array $override = []): array
    {
        $meta = self::metadata($override);
        unset($meta['subject_types_supported'], $meta['id_token_signing_alg_values_supported']);
        return $meta;
    }

    private static function json(mixed $value): string
    {
        return json_encode($value, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES);
    }

    private static function jwks(): string
    {
        return self::json(['keys' => [['kty' => 'EC', 'kid' => 'k1']]]);
    }

    /**
     * Runs discovery and returns the exception it must throw.
     *
     * @param array<string, string|DiscoveryException> $responses
     * @param list<string> $calls
     */
    private static function refused(array $responses, array &$calls = [], string $issuer = self::ISSUER): DiscoveryException
    {
        try {
            Discovery::discover($issuer, self::fetcher($responses, $calls));
        } catch (DiscoveryException $e) {
            return $e;
        }
        self::fail('Discovery succeeded where it must fail.');
    }

    public function testReturnsMetadataWithKeySet(): void
    {
        $calls = [];
        $result = Discovery::discover(self::ISSUER, self::fetcher([
            self::OIDC_URL => self::json(self::metadata()),
            self::JWKS_URL => self::jwks(),
        ], $calls));

        self::assertSame(self::ISSUER, $result['issuer']);
        self::assertTrue($result['resource_indicators_supported']);
        self::assertSame('k1', $result['jwks']['keys'][0]['kid']);
        self::assertSame([self::AS_URL, self::OIDC_URL, self::JWKS_URL], $calls);
    }

    public function testDiscoveryUrlsInsertAndAppendTheWellKnownSegment(): void
    {
        self::assertSame([
            'https://issuer.example/.well-known/oauth-authorization-server/t/tn_x',
            'https://issuer.example/t/tn_x/.well-known/openid-configuration',
        ], Discovery::discoveryUrls('https://issuer.example/t/tn_x'));
        self::assertSame(
            Discovery::discoveryUrls('https://issuer.example/t/tn_x'),
            Discovery::discoveryUrls('https://issuer.example/t/tn_x/'),
        );
        self::assertSame([
            'https://issuer.example:8443/.well-known/oauth-authorization-server',
            'https://issuer.example:8443/.well-known/openid-configuration',
        ], Discovery::discoveryUrls('https://issuer.example:8443'));
        self::assertSame([
            'http://[::1]:3001/.well-known/oauth-authorization-server/t/x',
            'http://[::1]:3001/t/x/.well-known/openid-configuration',
        ], Discovery::discoveryUrls('http://[::1]:3001/t/x'));
    }

    public function testAuthorizationServerMetadataIsUsedFirst(): void
    {
        $calls = [];
        $issuer = self::ISSUER . '/t/tn_x';
        $result = Discovery::discover($issuer, self::fetcher([
            self::AS_URL . '/t/tn_x' => self::json(self::asMetadata(['issuer' => $issuer])),
            self::JWKS_URL => self::jwks(),
        ], $calls));

        self::assertSame($issuer, $result['issuer']);
        self::assertSame([self::AS_URL . '/t/tn_x', self::JWKS_URL], $calls);
    }

    /** @return iterable<string, array{string|DiscoveryException}> */
    public static function unreadableDocuments(): iterable
    {
        yield 'HTTP 500' => [new DiscoveryException('Unexpected HTTP status 500.', 500)];
        yield 'redirect' => [new DiscoveryException('Unexpected HTTP status 302.', 302)];
        yield 'transport failure' => [new DiscoveryException('Request failed.')];
        yield 'unparseable' => ['<html>'];
        yield 'array root' => ['[]'];
        yield 'string root' => ['"issuer"'];
        yield 'null root' => ['null'];
        yield 'too deep' => [str_repeat('[', 40) . str_repeat(']', 40)];
        yield 'array with an unpaired surrogate' => ['["\\ud800"]'];
        yield 'unparseable object' => ['{"issuer":'];
        yield 'too large' => [str_repeat(' ', Discovery::MAX_BODY_BYTES + 1)];
    }

    /** @dataProvider unreadableDocuments */
    public function testAnUnreadableAuthorizationServerDocumentFallsThrough(string|DiscoveryException $failure): void
    {
        $calls = [];
        $result = Discovery::discover(self::ISSUER, self::fetcher([
            self::AS_URL => $failure,
            self::OIDC_URL => self::json(self::metadata()),
            self::JWKS_URL => self::jwks(),
        ], $calls));

        self::assertSame(self::ISSUER, $result['issuer']);
        self::assertSame([self::AS_URL, self::OIDC_URL, self::JWKS_URL], $calls);
    }

    public function testBothDocumentsUnparseable(): void
    {
        $e = self::refused([self::AS_URL => '<html>', self::OIDC_URL => 'not json']);
        self::assertStringContainsString('not valid JSON', $e->getMessage());
    }

    public function testBothDocumentsNotObjects(): void
    {
        $calls = [];
        $e = self::refused([self::AS_URL => '[]', self::OIDC_URL => '[1]'], $calls);
        self::assertStringContainsString('not a JSON object', $e->getMessage());
        self::assertSame([self::AS_URL, self::OIDC_URL], $calls);
    }

    /** @return iterable<string, array{string}> */
    public static function objectsTheParserRefuses(): iterable
    {
        yield 'object nested too deeply' => ['{"a":' . str_repeat('[', 40) . str_repeat(']', 40) . '}'];
        yield 'deep object with leading whitespace' => [" \n" . str_repeat('{"a":', 40) . '1' . str_repeat('}', 40)];
        yield 'deep object after every JSON whitespace' => [" \t\r\n" . str_repeat('{"a":', 40) . '1' . str_repeat('}', 40)];
        yield 'member name with NUL' => ['{"\\u0000x":1,"issuer":"' . self::ISSUER . '"}'];
        yield 'deep and malformed object' => ['{"a":' . str_repeat('[', 40)];
        // The depth counter never goes below 0: closing brackets first cannot hide what follows.
        yield 'closers, then too deep' => ['{' . str_repeat('}', 40) . str_repeat('[', 33)];
        yield 'mixed closers, then too deep' => ['{' . str_repeat('}]', 40) . str_repeat('[{', 17)];
        yield 'malformed, then deep object' => ['{"a": ,' . str_repeat('[', 40)];
        $metadata = substr(self::json(self::asMetadata()), 1);
        foreach (['\\ud800', '\\udc00', '\\ud800A', '\\udbff\\\\udc00'] as $escape) {
            yield "unpaired surrogate $escape in a value" => ['{"x":"' . $escape . '",' . $metadata];
            yield "unpaired surrogate $escape in a name" => ['{"' . $escape . '":1,' . $metadata];
            yield "unpaired surrogate $escape in a malformed object" => ['{"x": ,"' . $escape . '"'];
        }
    }

    /** @return iterable<string, array{string}> */
    public static function stringsThatAreNotUnpairedSurrogates(): iterable
    {
        yield 'a surrogate pair' => ['\\ud83d\\ude00'];
        yield 'an escaped backslash' => ['\\\\ud800'];
        yield 'brackets' => [str_repeat('[{', 100)];
    }

    /** @dataProvider stringsThatAreNotUnpairedSurrogates */
    public function testAnObjectWithoutAnUnpairedSurrogateIsRead(string $value): void
    {
        $calls = [];
        $result = Discovery::discover(self::ISSUER, self::fetcher([
            self::AS_URL => '{"x":"' . $value . '",' . substr(self::json(self::asMetadata()), 1),
            self::JWKS_URL => self::jwks(),
        ], $calls));
        self::assertSame(self::ISSUER, $result['issuer']);
        self::assertSame([self::AS_URL, self::JWKS_URL], $calls);
    }

    /** @return iterable<string, array{string}> */
    public static function escapeHeavyBodies(): iterable
    {
        $fill = static fn (string $unit): string => '{"x":"'
            . str_repeat($unit, intdiv(Discovery::MAX_BODY_BYTES - 16, strlen($unit))) . '"}';
        yield 'BMP escapes' => [$fill('\\u0041')];
        yield 'surrogate pair escapes' => [$fill('\\ud83d\\ude00')];
        yield 'escapes that are not hex' => [$fill('\\u00zz')];
        yield 'escaped backslashes' => [$fill('\\\\')];
        yield 'a high surrogate escape cut short at the end' => [substr($fill('\\u0041'), 0, -2) . '\\ud83d\\ud'];
    }

    /**
     * The pre-parse scan is one linear pass: a 1 MiB body made only of escapes is scanned in a
     * small fraction of the generous bound below (about 30 ms on a laptop).
     *
     * @dataProvider escapeHeavyBodies
     */
    public function testTheScanOfA1MiBBodyOfEscapesIsLinear(string $body): void
    {
        self::assertLessThanOrEqual(Discovery::MAX_BODY_BYTES, strlen($body));
        $started = hrtime(true);
        self::refused([self::AS_URL => $body]);
        self::assertLessThan(2.0, (hrtime(true) - $started) / 1e9);
    }

    public function testAnObjectAtTheDepthLimitIsRead(): void
    {
        $e = self::refused([self::AS_URL => '{"a":' . str_repeat('[', 31) . str_repeat(']', 31) . '}']);
        self::assertStringContainsString('missing "issuer"', $e->getMessage());
    }

    public function testAnObjectThatIsNotUtf8FallsThrough(): void
    {
        $calls = [];
        $result = Discovery::discover(self::ISSUER, self::fetcher([
            self::AS_URL => "{\"x\":\"\xFF\"," . substr(self::json(self::asMetadata()), 1),
            self::OIDC_URL => self::json(self::metadata()),
            self::JWKS_URL => self::jwks(),
        ], $calls));
        self::assertSame(self::ISSUER, $result['issuer']);
        self::assertSame([self::AS_URL, self::OIDC_URL, self::JWKS_URL], $calls);
    }

    /** @return iterable<string, array{string}> */
    public static function nonUtf8ObjectsTheScanWouldRefuse(): iterable
    {
        yield 'too deep' => ["{\"x\":\"\xFF\",\"a\":" . str_repeat('[', 40) . str_repeat(']', 40) . '}'];
        yield 'unpaired surrogate escape' => ["{\"x\":\"\xFF\",\"y\":\"\\ud800\"}"];
        yield 'deep and malformed' => ["{\"x\":\"\xC0\xAF\"," . str_repeat('[', 40)];
    }

    /**
     * The UTF-8 check runs before the scan for depth and unpaired surrogates, so a body that is
     * not UTF-8 is unreadable and falls through even when the scan would stop discovery.
     *
     * @dataProvider nonUtf8ObjectsTheScanWouldRefuse
     */
    public function testANonUtf8ObjectFallsThroughBeforeTheScan(string $body): void
    {
        $calls = [];
        $result = Discovery::discover(self::ISSUER, self::fetcher([
            self::AS_URL => $body,
            self::OIDC_URL => self::json(self::metadata()),
            self::JWKS_URL => self::jwks(),
        ], $calls));
        self::assertSame(self::ISSUER, $result['issuer']);
        self::assertSame([self::AS_URL, self::OIDC_URL, self::JWKS_URL], $calls);
    }

    /** @return iterable<string, array{string}> */
    public static function deepObjectsAfterNonJsonWhitespace(): iterable
    {
        $deep = str_repeat('{"a":', 40) . '1' . str_repeat('}', 40);
        yield 'NO-BREAK SPACE' => ["\u{A0}" . $deep];
        yield 'IDEOGRAPHIC SPACE' => ["\u{3000}" . $deep];
        yield 'vertical tab' => ["\x0B" . $deep];
        yield 'form feed' => ["\x0C" . $deep];
        yield 'NUL' => ["\x00" . $deep];
    }

    /**
     * Only JSON whitespace (space, tab, line feed, carriage return) may come before the "{" of a
     * body that starts as an object; after any other character it is not JSON and falls through.
     *
     * @dataProvider deepObjectsAfterNonJsonWhitespace
     */
    public function testOnlyJsonWhitespaceMayPrecedeAnObject(string $body): void
    {
        $calls = [];
        $result = Discovery::discover(self::ISSUER, self::fetcher([
            self::AS_URL => $body,
            self::OIDC_URL => self::json(self::metadata()),
            self::JWKS_URL => self::jwks(),
        ], $calls));
        self::assertSame(self::ISSUER, $result['issuer']);
        self::assertSame([self::AS_URL, self::OIDC_URL, self::JWKS_URL], $calls);
    }

    /**
     * An object was received, so the document is read: discovery stops and the
     * OpenID Connect document is not requested.
     *
     * @dataProvider objectsTheParserRefuses
     */
    public function testAnObjectTheParserRefusesStopsDiscovery(string $body): void
    {
        $calls = [];
        self::refused([
            self::AS_URL => $body,
            self::OIDC_URL => self::json(self::metadata()),
            self::JWKS_URL => self::jwks(),
        ], $calls);
        self::assertSame([self::AS_URL], $calls);
    }

    public function testAnEmptyObjectIsReadAndStopsDiscovery(): void
    {
        $calls = [];
        $e = self::refused([self::AS_URL => '{}', self::OIDC_URL => self::json(self::metadata())], $calls);
        self::assertStringContainsString('missing "issuer"', $e->getMessage());
        self::assertSame([self::AS_URL], $calls);
    }

    /** @return iterable<string, array{array<string, mixed>, string}> */
    public static function badAuthorizationServerDocuments(): iterable
    {
        yield 'missing token_endpoint' => [['token_endpoint' => null], 'missing "token_endpoint"'];
        yield 'missing authorization_endpoint' => [['authorization_endpoint' => null], 'missing "authorization_endpoint"'];
        yield 'missing response_types_supported' => [['response_types_supported' => null], 'missing "response_types_supported"'];
        yield 'empty jwks_uri' => [['jwks_uri' => ''], 'missing "jwks_uri"'];
        yield 'empty response types' => [['response_types_supported' => []], 'missing "response_types_supported"'];
        yield 'response types a string' => [['response_types_supported' => 'code'], '"response_types_supported" is not an array of strings'];
        yield 'scopes holding a number' => [['scopes_supported' => ['openid', 1]], '"scopes_supported" is not an array of strings'];
        yield 'scopes an object' => [['scopes_supported' => ['a' => 'openid']], '"scopes_supported" is not an array of strings'];
        yield 'claims null' => [['claims_supported' => 'null'], '"claims_supported" is not an array of strings'];
        yield 'jwks_uri a number' => [['jwks_uri' => 1], '"jwks_uri" must be an https URL'];
        yield 'token endpoint over http' => [['token_endpoint' => 'http://issuer.example/token'], '"token_endpoint" must be an https URL'];
        yield 'userinfo over http' => [['userinfo_endpoint' => 'http://issuer.example/userinfo'], '"userinfo_endpoint" must be an https URL'];
        yield 'revocation over http' => [['revocation_endpoint' => 'http://issuer.example/revoke'], '"revocation_endpoint" must be an https URL'];
        yield 'end session over http' => [['end_session_endpoint' => 'http://issuer.example/logout'], '"end_session_endpoint" must be an https URL'];
        yield 'any endpoint over http' => [['pushed_authorization_request_endpoint' => 'http://issuer.example/par'], '"pushed_authorization_request_endpoint" must be an https URL'];
        yield 'endpoint null' => [['registration_endpoint' => 'null'], '"registration_endpoint" must be an https URL'];
        yield 'loopback endpoint under an https issuer' => [['token_endpoint' => 'http://localhost:3001/token'], '"token_endpoint" must be an https URL'];
        yield 'endpoint without host' => [['token_endpoint' => 'https:///token'], '"token_endpoint" must be an https URL'];
        yield 'endpoint with a space' => [['token_endpoint' => 'https://issuer.example/a b'], '"token_endpoint" must be an https URL'];
    }

    /**
     * A document that is a JSON object is read: any failed check stops discovery,
     * the OpenID Connect document is not requested.
     *
     * @dataProvider badAuthorizationServerDocuments
     * @param array<string, mixed> $override
     */
    public function testABadAuthorizationServerDocumentStopsDiscovery(array $override, string $message): void
    {
        $meta = self::asMetadata();
        foreach ($override as $field => $value) {
            if ($value === null) {
                unset($meta[$field]);
            } else {
                $meta[$field] = $value === 'null' ? null : $value;
            }
        }
        $calls = [];
        $e = self::refused([
            self::AS_URL => self::json($meta),
            self::OIDC_URL => self::json(self::metadata()),
            self::JWKS_URL => self::jwks(),
        ], $calls);
        self::assertStringContainsString($message, $e->getMessage());
        self::assertSame([self::AS_URL], $calls);
    }

    public function testUserInformationInADocumentUrlIsRefusedAndNotEchoed(): void
    {
        $e = self::refused([
            self::AS_URL => self::json(self::asMetadata(['token_endpoint' => 'https://user:s3cret@issuer.example/token'])),
        ]);
        self::assertStringContainsString('"token_endpoint" must not carry user information', $e->getMessage());
        self::assertStringNotContainsString('s3cret', $e->getMessage());
        self::assertStringNotContainsString('user', str_replace('user information', '', $e->getMessage()));
    }

    /** @return iterable<string, array{string}> */
    public static function openIdOnlyFields(): iterable
    {
        yield 'subject_types_supported' => ['subject_types_supported'];
        yield 'id_token_signing_alg_values_supported' => ['id_token_signing_alg_values_supported'];
    }

    public function testAFieldNameFromTheDocumentIsEscapedAndTruncatedInTheMessage(): void
    {
        $field = "\x01\"" . str_repeat('x', 100) . '_endpoint';
        $calls = [];
        $e = self::refused([
            self::AS_URL => self::json(self::asMetadata([$field => 'http://issuer.example/x'])),
            self::OIDC_URL => self::json(self::metadata()),
        ], $calls);
        self::assertStringNotContainsString("\x01", $e->getMessage());
        self::assertStringNotContainsString(str_repeat('x', 79), $e->getMessage());
        self::assertStringContainsString('"\\u0001\\"' . str_repeat('x', 78) . '…" must be an https URL', $e->getMessage());
        self::assertSame([self::AS_URL], $calls);
    }

    /** @return iterable<string, array{string, string}> Cc, Cf, Cn, Co, Zl and Zp characters and their escapes. */
    public static function unsafeCharacters(): iterable
    {
        yield 'DEL' => ["\x7F", '\\u007f'];
        yield 'NEL' => ["\u{85}", '\\u0085'];
        yield 'CSI' => ["\u{9B}", '\\u009b'];
        yield 'RIGHT-TO-LEFT OVERRIDE' => ["\u{202E}", '\\u202e'];
        yield 'LINE SEPARATOR' => ["\u{2028}", '\\u2028'];
        yield 'PARAGRAPH SEPARATOR' => ["\u{2029}", '\\u2029'];
        yield 'LEFT-TO-RIGHT MARK' => ["\u{200E}", '\\u200e'];
        yield 'LANGUAGE TAG' => ["\u{E0001}", '\\udb40\\udc01'];
        yield 'PRIVATE USE (Co)' => ["\u{E000}", '\\ue000'];
        yield 'SUPPLEMENTARY PRIVATE USE (Co)' => ["\u{F0000}", '\\udb80\\udc00'];
        yield 'UNASSIGNED (Cn)' => ["\u{378}", '\\u0378'];
        yield 'NONCHARACTER (Cn)' => ["\u{FFFF}", '\\uffff'];
    }

    /** @dataProvider unsafeCharacters */
    public function testMessagesEscapeControlFormatAndSeparatorCharacters(string $character, string $escaped): void
    {
        $e = self::refused([self::AS_URL => self::json(self::asMetadata(['issuer' => "https://evil{$character}.example"]))]);
        self::assertStringNotContainsString($character, $e->getMessage());
        self::assertStringContainsString("\"https://evil{$escaped}.example\"", $e->getMessage());

        $e = self::refused([self::AS_URL => self::json(self::asMetadata(["a{$character}_endpoint" => 1]))]);
        self::assertStringNotContainsString($character, $e->getMessage());
        self::assertStringContainsString("\"a{$escaped}_endpoint\"", $e->getMessage());
    }

    /** @dataProvider openIdOnlyFields */
    public function testAnOpenIdConnectDocumentNeedsItsOwnFields(string $field): void
    {
        $meta = self::metadata();
        unset($meta[$field]);
        $e = self::refused([self::OIDC_URL => self::json($meta), self::JWKS_URL => self::jwks()]);
        self::assertStringContainsString("missing \"$field\"", $e->getMessage());
    }

    /** @return iterable<string, array{string, string}> */
    public static function otherIssuers(): iterable
    {
        yield 'another host' => [self::ISSUER, 'https://other.example'];
        yield 'the platform issuer' => [self::ISSUER . '/t/tn_x', self::ISSUER];
        yield 'document adds a trailing slash' => [self::ISSUER, self::ISSUER . '/'];
        yield 'document drops a trailing slash' => [self::ISSUER . '/t/tn_x/', self::ISSUER . '/t/tn_x'];
        yield 'case differs' => [self::ISSUER, 'https://ISSUER.example'];
    }

    /** @dataProvider otherIssuers */
    public function testADocumentOfAnotherIssuerStopsDiscovery(string $issuer, string $named): void
    {
        $urls = Discovery::discoveryUrls($issuer);
        $calls = [];
        $e = self::refused([
            $urls[0] => self::json(self::asMetadata(['issuer' => $named])),
            $urls[1] => self::json(self::metadata([], $issuer)),
            self::JWKS_URL => self::jwks(),
        ], $calls, $issuer);
        self::assertStringContainsString('does not match the requested issuer', $e->getMessage());
        self::assertSame([$urls[0]], $calls);
    }

    public function testTheIssuerIsCheckedBeforeAnyOtherField(): void
    {
        $e = self::refused([self::AS_URL => self::json(['issuer' => 'https://other.example', 'jwks_uri' => 1])]);
        self::assertStringContainsString('does not match', $e->getMessage());
    }

    public function testANonStringIssuerStopsDiscovery(): void
    {
        $calls = [];
        $e = self::refused([self::AS_URL => self::json(self::asMetadata(['issuer' => ['x']])), self::OIDC_URL => self::json(self::metadata())], $calls);
        self::assertStringContainsString('"issuer" is not a string', $e->getMessage());
        self::assertSame([self::AS_URL], $calls);
    }

    public function testIssuerWithTrailingSlashMatchesTheSameIssuer(): void
    {
        $issuer = self::ISSUER . '/t/tenant/';
        $result = Discovery::discover($issuer, self::fetcher([
            self::ISSUER . '/t/tenant' . Discovery::WELL_KNOWN_PATH => self::json(self::metadata(['issuer' => $issuer])),
            self::JWKS_URL => self::jwks(),
        ]));
        self::assertSame($issuer, $result['issuer']);
    }

    public function testTheMismatchMessageTruncatesTheIssuerAndDropsUserInformation(): void
    {
        $named = 'https://user:s3cret@other.example/' . str_repeat('a', 200);
        $e = self::refused([self::AS_URL => self::json(self::asMetadata(['issuer' => $named]))]);
        self::assertStringNotContainsString('s3cret', $e->getMessage());
        self::assertStringNotContainsString(str_repeat('a', 80), $e->getMessage());
        self::assertStringContainsString('"https://other.example/' . str_repeat('a', 58) . '…"', $e->getMessage());
    }

    public function testDiscoveryExceptionIsFinal(): void
    {
        self::assertTrue((new \ReflectionClass(DiscoveryException::class))->isFinal());
    }

    /** @return iterable<string, array{array<string, string|DiscoveryException>, string}> */
    public static function failuresThatEndDiscovery(): iterable
    {
        $metadata = self::json(self::metadata());
        yield 'both documents unparseable' => [[self::AS_URL => '<html>', self::OIDC_URL => 'not json'], 'not valid JSON'];
        yield 'last failure other than not found' => [
            [self::AS_URL => new DiscoveryException('Unexpected HTTP status 503.', 503)],
            'status 503',
        ];
        yield 'key set request failed' => [
            [self::OIDC_URL => $metadata, self::JWKS_URL => new DiscoveryException('Request failed.')],
            'Request failed',
        ];
        yield 'key set not JSON' => [[self::OIDC_URL => $metadata, self::JWKS_URL => '<html>'], 'key set is not valid JSON'];
        yield 'key set not an object' => [[self::OIDC_URL => $metadata, self::JWKS_URL => '[]'], 'key set is not a JSON object'];
    }

    /**
     * The internal UnreadableDocument never leaves discovery: the caller gets a DiscoveryException.
     *
     * @dataProvider failuresThatEndDiscovery
     * @param array<string, string|DiscoveryException> $responses
     */
    public function testTheFailureThatEndsDiscoveryIsADiscoveryException(array $responses, string $message): void
    {
        $e = self::refused($responses);
        self::assertSame(DiscoveryException::class, get_class($e));
        self::assertStringContainsString($message, $e->getMessage());
    }

    public function testANotFoundKeySetStopsDiscovery(): void
    {
        $calls = [];
        $e = self::refused([self::OIDC_URL => self::json(self::metadata())], $calls);
        self::assertSame('Unexpected HTTP status 404.', $e->getMessage());
        self::assertSame(404, $e->getCode());
        self::assertSame([self::AS_URL, self::OIDC_URL, self::JWKS_URL], $calls);
    }

    /** @return iterable<string, array{int}> */
    public static function codesOutsideHttp(): iterable
    {
        yield 'two digits' => [99];
        yield 'four digits' => [1000];
    }

    /**
     * A code outside 100-999 on a DiscoveryException from the caller's fetcher is no HTTP status:
     * the error names the class and the code is not kept, and the request falls through.
     *
     * @dataProvider codesOutsideHttp
     */
    public function testACallerFetcherCodeOutsideHttpIsNoStatus(int $code): void
    {
        $calls = [];
        $failure = new DiscoveryException("Unexpected HTTP status $code.", $code);
        $e = self::refused([self::AS_URL => $failure, self::OIDC_URL => $failure], $calls);
        self::assertSame('Request failed: the fetcher threw Rakomi\\DiscoveryException.', $e->getMessage());
        self::assertSame(0, $e->getCode());
        self::assertSame([self::AS_URL, self::OIDC_URL], $calls);
    }

    /** A three-digit code above 599 from the caller's fetcher is still a status, shown and kept. */
    public function testACallerFetcherCodeUpTo999IsAStatus(): void
    {
        $calls = [];
        $failure = new DiscoveryException('GET https://issuer.example answered 600', 600);
        $e = self::refused([self::AS_URL => $failure, self::OIDC_URL => $failure], $calls);
        self::assertSame('Unexpected HTTP status 600.', $e->getMessage());
        self::assertSame(600, $e->getCode());
        self::assertSame([self::AS_URL, self::OIDC_URL], $calls);
    }

    public function testNoDocumentFound(): void
    {
        $calls = [];
        $e = self::refused([], $calls);
        self::assertStringContainsString('No discovery document', $e->getMessage());
        self::assertSame([self::AS_URL, self::OIDC_URL], $calls);
    }

    public function testReportsTheLastFailureOtherThanNotFound(): void
    {
        $e = self::refused([self::AS_URL => new DiscoveryException('Unexpected HTTP status 503.', 503)]);
        self::assertStringContainsString('status 503', $e->getMessage());
    }

    /**
     * What a caller's fetcher throws can quote the URL, its authority or its host.
     *
     * @return iterable<string, array{\Closure(string): \Throwable, string}>
     */
    public static function callerFetcherFailures(): iterable
    {
        yield 'TypeError quoting the URL' => [
            static fn (string $url): \Throwable => new \TypeError("cannot fetch $url: argument must be of type array"),
            'the fetcher threw TypeError',
        ];
        yield 'Error quoting the URL' => [
            static fn (string $url): \Throwable => new \Error("call to undefined method on $url"),
            'the fetcher threw Error',
        ];
        yield 'DiscoveryException quoting the URL' => [
            static fn (string $url): \Exception => new DiscoveryException("GET $url failed", 0, new \RuntimeException($url)),
            'the fetcher threw Rakomi\\DiscoveryException',
        ];
        yield 'DiscoveryException with a status quoting the URL' => [
            static fn (string $url): \Exception => new DiscoveryException("GET $url answered 503", 503),
            'Unexpected HTTP status 503.',
        ];
        yield 'RuntimeException quoting the URL' => [
            static fn (string $url): \Exception => new \RuntimeException("cURL error 6: Could not resolve host $url"),
            'the fetcher threw RuntimeException',
        ];
        yield 'exception of an anonymous class' => [
            static fn (string $url): \Exception => new class ("connect to $url") extends \RuntimeException {
            },
            'an exception of an anonymous class',
        ];
    }

    private static function assertCarriesNoUrl(DiscoveryException $e, string $host): void
    {
        self::assertNull($e->getPrevious());
        self::assertStringNotContainsString($host, $e->getMessage());
        self::assertStringNotContainsString('://', $e->getMessage());
        self::assertStringNotContainsString('.well-known', $e->getMessage());
        self::assertStringNotContainsString('jwks', $e->getMessage());
        self::assertStringNotContainsString('@', $e->getMessage());
    }

    /**
     * @dataProvider callerFetcherFailures
     * @param \Closure(string): \Throwable $failure
     */
    public function testACallerFetcherFailureOnTheDiscoveryUrlsShowsNoUrl(\Closure $failure, string $message): void
    {
        $issuer = 'https://tenant-secret-host.example';
        $calls = [];
        $fetcher = static function (string $url) use ($failure, &$calls): string {
            $calls[] = $url;
            throw $failure(str_replace('://', '://user:pass@', $url));
        };
        try {
            Discovery::discover($issuer, $fetcher);
            self::fail('Discovery succeeded where it must fail.');
        } catch (DiscoveryException $e) {
            self::assertSame(DiscoveryException::class, get_class($e));
            self::assertStringContainsString($message, $e->getMessage());
            self::assertCarriesNoUrl($e, 'tenant-secret-host');
        }
        self::assertCount(2, $calls);
    }

    /**
     * @dataProvider callerFetcherFailures
     * @param \Closure(string): \Throwable $failure
     */
    public function testACallerFetcherFailureOnTheJwksUriShowsNoUrl(\Closure $failure, string $message): void
    {
        $jwksUri = 'https://keys-secret-host.example/jwks.json';
        $fetcher = static function (string $url) use ($failure, $jwksUri): string {
            if ($url === self::OIDC_URL) {
                return self::json(self::metadata(['jwks_uri' => $jwksUri]));
            }
            if ($url === $jwksUri) {
                throw $failure('https://user:pass@keys-secret-host.example/jwks.json');
            }
            throw new DiscoveryException('Unexpected HTTP status 404.', 404);
        };
        try {
            Discovery::discover(self::ISSUER, $fetcher);
            self::fail('Discovery succeeded where it must fail.');
        } catch (DiscoveryException $e) {
            self::assertSame(DiscoveryException::class, get_class($e));
            self::assertStringContainsString($message, $e->getMessage());
            self::assertCarriesNoUrl($e, 'keys-secret-host');
        }
    }

    /**
     * Every string an exception's trace holds as a call argument, also inside arrays and objects
     * (the caller's own closures, which hold what the caller gave them, are not looked into).
     *
     * @return list<string>
     */
    private static function traceStrings(\Throwable $e): array
    {
        $strings = [];
        $seen = [];
        $walk = static function (mixed $value) use (&$walk, &$strings, &$seen): void {
            if (is_string($value)) {
                $strings[] = $value;
            } elseif ($value instanceof \Throwable) {
                // An exception passed as an argument: its message, its own trace and its previous chain.
                $id = spl_object_id($value);
                if (isset($seen[$id])) {
                    return;
                }
                $seen[$id] = true;
                $strings[] = $value->getMessage();
                $strings[] = $value->getTraceAsString();
                foreach ($value->getTrace() as $frame) {
                    $walk($frame['args'] ?? []);
                }
                $walk($value->getPrevious());
            } elseif (is_array($value) || ($value instanceof \stdClass)) {
                foreach ((array) $value as $key => $item) {
                    $strings[] = (string) $key;
                    $walk($item);
                }
            }
        };
        $walk($e);
        return $strings;
    }

    /** @return iterable<string, array{string, \Closure(string): string, float}> */
    public static function failuresWithASecretUrl(): iterable
    {
        $metadata = static fn (string $jwksUri): string => self::json(self::metadata(['jwks_uri' => $jwksUri]));
        yield 'caller fetcher failing on the jwks_uri' => [self::ISSUER, static function (string $url) use ($metadata): string {
            return $url === self::OIDC_URL
                ? $metadata('https://keys-secret-host.example/jwks.json')
                : throw new \RuntimeException('failed');
        }, 10.0];
        yield 'a jwks_uri with user information in the document' => [self::ISSUER, static function (string $url) use ($metadata): string {
            return $url === self::OIDC_URL
                ? $metadata('https://user:pass@keys-secret-host.example/jwks.json')
                : throw new DiscoveryException('nf', 404);
        }, 10.0];
        yield 'an http jwks_uri in the document' => [self::ISSUER, static function (string $url) use ($metadata): string {
            return $url === self::OIDC_URL
                ? $metadata('http://keys-secret-host.example/jwks.json')
                : throw new DiscoveryException('nf', 404);
        }, 10.0];
        yield 'a key set that is not an object' => [self::ISSUER, static function (string $url) use ($metadata): string {
            return $url === self::OIDC_URL ? $metadata('https://keys-secret-host.example/jwks.json') : '[]';
        }, 10.0];
        yield 'deadline on a discovery URL' => ['https://keys-secret-host.example', static function (string $url): string {
            usleep(60_000);
            throw new DiscoveryException('nf', 404);
        }, 0.05];
        yield 'both discovery URLs failing' => ['https://keys-secret-host.example', static function (string $url): string {
            throw new DiscoveryException('Unexpected HTTP status 503.', 503);
        }, 10.0];
    }

    /**
     * The URLs discovery requests or reads from a document never reach the trace of the error it
     * raises as call arguments, even where PHP keeps arguments in traces.
     *
     * @dataProvider failuresWithASecretUrl
     * @param \Closure(string): string $fetcher
     */
    public function testTheErrorTraceCarriesNoUrl(string $issuer, \Closure $fetcher, float $timeout): void
    {
        $ignoreArgs = ini_set('zend.exception_ignore_args', '0');
        try {
            Discovery::discover($issuer, $fetcher, $timeout);
            self::fail('Discovery succeeded where it must fail.');
        } catch (DiscoveryException $e) {
            foreach (self::traceStrings($e) as $text) {
                self::assertStringNotContainsString('keys-secret-host.example/', $text);
                self::assertStringNotContainsString('.well-known', $text);
            }
        } finally {
            ini_set('zend.exception_ignore_args', (string) $ignoreArgs);
        }
    }

    /** The issuer given is kept out of the trace too (PHP 8.2 and later: #[\SensitiveParameter]). */
    public function testTheErrorTraceCarriesNoIssuer(): void
    {
        if (PHP_VERSION_ID < 80200) {
            self::markTestSkipped('#[\SensitiveParameter] needs PHP 8.2.');
        }
        $ignoreArgs = ini_set('zend.exception_ignore_args', '0');
        try {
            foreach (['https://user:secret@issuer-secret-host.example', 'http://issuer-secret-host.example'] as $issuer) {
                foreach ([
                    static fn () => Discovery::discover($issuer, self::fetcher([])),
                    static fn () => Discovery::discoveryUrls($issuer),
                    static fn () => Discovery::fetch($issuer),
                ] as $call) {
                    try {
                        $call();
                        self::fail('A bad issuer was accepted.');
                    } catch (DiscoveryException $e) {
                        foreach (self::traceStrings($e) as $text) {
                            self::assertStringNotContainsString('issuer-secret-host', $text);
                        }
                    }
                }
            }
        } finally {
            ini_set('zend.exception_ignore_args', (string) $ignoreArgs);
        }
    }

    /**
     * A class declared at run time with the given short name, in this test's namespace (PHP names take any
     * byte from 0x80 to 0xff, so a name can hold U+202E or bytes that are not UTF-8).
     *
     * @return class-string<\RuntimeException>
     */
    private static function exceptionClass(string $shortName): string
    {
        $class = __NAMESPACE__ . '\\' . $shortName;
        if (!class_exists($class, false)) {
            eval('namespace ' . __NAMESPACE__ . '; final class ' . $shortName . ' extends \\RuntimeException {}');
        }
        return $class;
    }

    /** @return iterable<string, array{string, string}> */
    public static function exceptionClassNames(): iterable
    {
        yield 'bidirectional override and NEL' => ["Fetch\u{202E}Failed\u{0085}Error", 'Rakomi\\Tests\\Fetch\\u202eFailed\\u0085Error'];
        yield 'longer than 80 characters' => [
            'Fetch' . str_repeat('X', 100),
            'Rakomi\\Tests\\Fetch' . str_repeat('X', 80 - strlen('Rakomi\\Tests\\Fetch')) . '…',
        ];
        yield 'not UTF-8' => ["Fetch\xffFailed", "Rakomi\\Tests\\Fetch\u{FFFD}Failed"];
    }

    /**
     * The class name of what the caller's fetcher throws is cut to 80 characters and escaped like any
     * shown value: no control, format or separator character, and valid UTF-8.
     *
     * @dataProvider exceptionClassNames
     */
    public function testTheFetcherExceptionClassNameIsCutAndEscaped(string $shortName, string $shown): void
    {
        $class = self::exceptionClass($shortName);
        $fetcher = static fn (string $url): string => throw new $class('failed');
        try {
            Discovery::discover(self::ISSUER, $fetcher);
            self::fail('Discovery succeeded where it must fail.');
        } catch (DiscoveryException $e) {
            self::assertSame("Request failed: the fetcher threw $shown.", $e->getMessage());
            self::assertSame(1, preg_match('/^[^\p{Cc}\p{Cf}\p{Zl}\p{Zp}]*$/u', $e->getMessage()));
        }
    }

    public function testACallerFetcherFailureFallsThroughToTheNextUrl(): void
    {
        $calls = [];
        $fetcher = static function (string $url) use (&$calls): string {
            $calls[] = $url;
            return match ($url) {
                self::AS_URL => throw new \RuntimeException("connect to $url refused"),
                self::OIDC_URL => self::json(self::metadata()),
                default => self::jwks(),
            };
        };
        self::assertSame(self::ISSUER, Discovery::discover(self::ISSUER, $fetcher)['issuer']);
        self::assertSame([self::AS_URL, self::OIDC_URL, self::JWKS_URL], $calls);
    }

    /** @return iterable<string, array{string}> */
    public static function badIssuers(): iterable
    {
        yield 'http' => ['http://issuer.example'];
        yield 'ftp' => ['ftp://issuer.example'];
        yield 'no scheme' => ['issuer.example'];
        yield 'empty' => [''];
        yield 'no host' => ['https://'];
        yield 'only a port' => ['https://:443'];
        yield 'query' => ['https://issuer.example?a=b'];
        yield 'fragment' => ['https://issuer.example#f'];
        yield 'user information' => ['https://u:p@issuer.example'];
        yield 'space' => ['https://issuer.example/a b'];
        yield 'backslash' => ['https://issuer.example\\@other.example'];
        yield 'localhost with a trailing dot' => ['http://localhost.:3001'];
        yield 'bare IPv6 loopback' => ['http://::1/t/x'];
        yield 'long IPv6 loopback' => ['http://[0:0:0:0:0:0:0:1]:3001'];
        yield 'another loopback address' => ['http://127.0.0.2:3001'];
        yield 'a host that looks local' => ['http://localhost.example.com'];
        yield 'user information before localhost' => ['http://localhost@example.com'];
        yield 'a host that starts with 127.0.0.1' => ['http://127.0.0.1.evil.com'];
        yield 'IPv4-mapped IPv6 loopback' => ['http://[::ffff:127.0.0.1]:3001'];
    }

    /** @dataProvider badIssuers */
    public function testRefusesABadIssuerBeforeAnyRequest(string $issuer): void
    {
        $calls = [];
        try {
            Discovery::discover($issuer, self::fetcher([], $calls));
            self::fail('A bad issuer was accepted.');
        } catch (DiscoveryException $e) {
            self::assertStringNotContainsString('p@', $e->getMessage());
        }
        self::assertSame([], $calls);
    }

    /** @return iterable<string, array{string}> */
    public static function loopbackIssuers(): iterable
    {
        yield 'localhost' => ['http://localhost:3001'];
        yield 'LOCALHOST' => ['http://LOCALHOST:3001'];
        yield '127.0.0.1' => ['http://127.0.0.1:3001'];
        yield '[::1]' => ['http://[::1]:3001'];
    }

    /** @dataProvider loopbackIssuers */
    public function testAcceptsPlainHttpForALoopbackIssuer(string $base): void
    {
        $issuer = $base . '/t/tn_x';
        $urls = Discovery::discoveryUrls($issuer);
        $result = Discovery::discover($issuer, self::fetcher([
            $urls[1] => self::json(self::metadata(['jwks_uri' => $base . '/jwks.json'], $issuer)),
            $base . '/jwks.json' => self::jwks(),
        ]));
        self::assertSame($issuer, $result['issuer']);
    }

    public function testALoopbackIssuerAcceptsHttpOnlyOnLoopbackHosts(): void
    {
        $issuer = 'http://localhost:3001';
        $meta = self::metadata(['jwks_uri' => $issuer . '/jwks.json'], $issuer);
        unset($meta['subject_types_supported'], $meta['id_token_signing_alg_values_supported']);
        $meta['token_endpoint'] = 'http://issuer.example/token';
        $calls = [];
        $e = self::refused([$issuer . Discovery::AUTHORIZATION_SERVER_WELL_KNOWN_PATH => self::json($meta)], $calls, $issuer);
        self::assertStringContainsString('"token_endpoint" must be an https URL', $e->getMessage());
        self::assertSame([$issuer . Discovery::AUTHORIZATION_SERVER_WELL_KNOWN_PATH], $calls);
    }

    /** @return iterable<string, array{string}> */
    public static function loopbackLookalikeHosts(): iterable
    {
        yield 'a host that starts with 127.0.0.1' => ['http://127.0.0.1.evil.com/token'];
        yield 'IPv4-mapped IPv6 loopback' => ['http://[::ffff:127.0.0.1]:3001/token'];
    }

    /** @dataProvider loopbackLookalikeHosts */
    public function testALoopbackIssuerRefusesHttpOnALoopbackLookalike(string $endpoint): void
    {
        $issuer = 'http://127.0.0.1:3001';
        $meta = self::asMetadata(['issuer' => $issuer, 'jwks_uri' => $issuer . '/jwks.json', 'token_endpoint' => $endpoint]);
        $calls = [];
        self::refused([
            $issuer . Discovery::AUTHORIZATION_SERVER_WELL_KNOWN_PATH => self::json($meta),
            $issuer . '/jwks.json' => self::jwks(),
        ], $calls, $issuer);
        self::assertSame([$issuer . Discovery::AUTHORIZATION_SERVER_WELL_KNOWN_PATH], $calls);
    }

    public function testRejectsNonHttpsJwksUri(): void
    {
        $e = self::refused([
            self::OIDC_URL => self::json(self::metadata(['jwks_uri' => 'http://issuer.example/jwks.json'])),
        ]);
        self::assertStringContainsString('"jwks_uri" must be an https URL', $e->getMessage());
    }

    /** @return iterable<string, array{string}> */
    public static function badKeySets(): iterable
    {
        yield 'empty keys' => ['{"keys":[]}'];
        yield 'no keys' => ['{}'];
        yield 'keys not an array' => ['{"keys":"x"}'];
        yield 'key not an object' => ['{"keys":[1]}'];
        yield 'not json' => ['not json'];
        yield 'array root' => ['[]'];
        yield 'RSA private exponent d' => ['{"keys":[{"kty":"RSA","n":"AQAB","e":"AQAB","d":"AQAB"}]}'];
        yield 'RSA prime p' => ['{"keys":[{"kty":"RSA","n":"AQAB","e":"AQAB","p":"AQAB"}]}'];
        yield 'RSA prime q' => ['{"keys":[{"kty":"RSA","n":"AQAB","e":"AQAB","q":"AQAB"}]}'];
        yield 'RSA dp' => ['{"keys":[{"kty":"RSA","n":"AQAB","e":"AQAB","dp":"AQAB"}]}'];
        yield 'RSA dq' => ['{"keys":[{"kty":"RSA","n":"AQAB","e":"AQAB","dq":"AQAB"}]}'];
        yield 'RSA qi' => ['{"keys":[{"kty":"RSA","n":"AQAB","e":"AQAB","qi":"AQAB"}]}'];
        yield 'RSA oth' => ['{"keys":[{"kty":"RSA","n":"AQAB","e":"AQAB","oth":[]}]}'];
        yield 'oct key value k' => ['{"keys":[{"kty":"oct","k":"c2VjcmV0"}]}'];
        yield 'EC private d' => ['{"keys":[{"kty":"EC","crv":"P-256","x":"AQAB","y":"AQAB","d":"AQAB"}]}'];
        yield 'private member on the second key' => ['{"keys":[{"kty":"EC","kid":"k1"},{"kty":"EC","kid":"k2","d":"AQAB"}]}'];
    }

    public function testAKeySetWithAPrivateMemberIsRefusedAsAWhole(): void
    {
        $e = self::refused([
            self::OIDC_URL => self::json(self::metadata()),
            self::JWKS_URL => '{"keys":[{"kty":"EC","kid":"k1"},{"kty":"RSA","kid":"k2","d":"AQAB"}]}',
        ]);
        self::assertSame("A key of the key set carries the private member \"d\".", $e->getMessage());
    }

    public function testAPublicKeySetIsNotRefusedForMembersThatAreNotPrivate(): void
    {
        $result = Discovery::discover(self::ISSUER, self::fetcher([
            self::OIDC_URL => self::json(self::metadata()),
            self::JWKS_URL => '{"keys":[{"kty":"RSA","kid":"k1","use":"sig","alg":"RS256","n":"AQAB","e":"AQAB","x5c":["AQAB"]}]}',
        ]));
        self::assertSame('k1', $result['jwks']['keys'][0]['kid']);
    }

    /** @return iterable<string, array{string, string}> */
    public static function issuersThatDiffer(): iterable
    {
        yield 'document adds a trailing slash' => [self::ISSUER, self::ISSUER . '/'];
        yield 'document drops the trailing slash' => [self::ISSUER . '/', self::ISSUER];
        yield 'document adds a path slash' => [self::ISSUER . '/t/x', self::ISSUER . '/t/x/'];
        yield 'document upper-cases the scheme' => [self::ISSUER, 'HTTPS://issuer.example'];
        yield 'document upper-cases the host' => [self::ISSUER, 'https://ISSUER.example'];
        yield 'document names the default port' => [self::ISSUER, self::ISSUER . ':443'];
    }

    /** @dataProvider issuersThatDiffer */
    public function testIssuerComparisonIsExact(string $requested, string $documented): void
    {
        $calls = [];
        [$asUrl, $oidcUrl] = Discovery::discoveryUrls($requested);
        $e = self::refused([
            $asUrl => self::json(self::asMetadata(['issuer' => $documented])),
            $oidcUrl => self::json(self::metadata(['issuer' => $documented])),
        ], $calls, $requested);
        self::assertStringContainsString('does not match the requested issuer', $e->getMessage());
        self::assertCount(1, $calls, 'a mismatch stops discovery before the next URL');
    }

    /** @dataProvider badKeySets */
    public function testRejectsABadKeySet(string $jwks): void
    {
        $this->expectException(DiscoveryException::class);
        Discovery::discover(self::ISSUER, self::fetcher([
            self::OIDC_URL => self::json(self::metadata()),
            self::JWKS_URL => $jwks,
        ]));
    }

    public function testTheDeadlineStopsDiscoveryInsteadOfFallingThrough(): void
    {
        $calls = [];
        $slow = static function (string $url) use (&$calls): string {
            $calls[] = $url;
            usleep(60_000);
            throw new DiscoveryException('Request timed out.');
        };
        try {
            Discovery::discover(self::ISSUER, $slow, 0.05);
            self::fail('Discovery finished after its deadline.');
        } catch (DiscoveryException $e) {
            self::assertStringContainsString('did not finish within 0.05 seconds', $e->getMessage());
        }
        self::assertSame([self::AS_URL], $calls);
    }

    public function testTheDeadlineCoversTheKeySet(): void
    {
        $fetcher = static function (string $url): string {
            if ($url === self::JWKS_URL) {
                usleep(60_000);
                return self::jwks();
            }
            return $url === self::OIDC_URL ? self::json(self::metadata()) : throw new DiscoveryException('nf', 404);
        };
        $this->expectException(DiscoveryException::class);
        $this->expectExceptionMessage('did not finish within');
        Discovery::discover(self::ISSUER, $fetcher, 0.05);
    }

    /** @return iterable<string, array{string, \Closure(): string}> */
    public static function answersAfterTheDeadline(): iterable
    {
        $status = static fn (): string => throw new DiscoveryException('Unexpected HTTP status 503.', 503);
        $notFound = static fn (): string => throw new DiscoveryException('Unexpected HTTP status 404.', 404);
        $failure = static fn (): string => throw new \RuntimeException('failed');
        $large = static fn (): string => str_repeat(' ', Discovery::MAX_BODY_BYTES + 1);
        foreach ([self::AS_URL => 'discovery URL', self::JWKS_URL => 'jwks_uri'] as $url => $name) {
            yield "$name: status 503" => [$url, $status];
            yield "$name: status 404" => [$url, $notFound];
            yield "$name: caller exception" => [$url, $failure];
            yield "$name: too large" => [$url, $large];
            yield "$name: not JSON" => [$url, static fn (): string => '<html>'];
            yield "$name: not an object" => [$url, static fn (): string => '[]'];
            yield "$name: not UTF-8" => [$url, static fn (): string => "{\"a\":\"\xff\"}"];
        }
    }

    /**
     * A request that ends normally after the deadline (a status, a body that cannot be read) is the
     * timeout, for a discovery URL as for the jwks_uri: never the next URL, never the request's own failure.
     *
     * @dataProvider answersAfterTheDeadline
     * @param \Closure(): string $answer
     */
    public function testAnAnswerAfterTheDeadlineIsTheTimeout(string $slowUrl, \Closure $answer): void
    {
        $calls = [];
        $fetcher = static function (string $url) use ($slowUrl, $answer, &$calls): string {
            $calls[] = $url;
            if ($url === $slowUrl) {
                usleep(60_000);
                return $answer();
            }
            return $url === self::OIDC_URL ? self::json(self::metadata()) : throw new DiscoveryException('nf', 404);
        };
        try {
            Discovery::discover(self::ISSUER, $fetcher, 0.05);
            self::fail('Discovery finished after its deadline.');
        } catch (DiscoveryException $e) {
            self::assertSame('Discovery did not finish within 0.05 seconds.', $e->getMessage());
        }
        self::assertSame($slowUrl === self::AS_URL ? [self::AS_URL] : [self::AS_URL, self::OIDC_URL, self::JWKS_URL], $calls);
    }

    public function testRefusesANonPositiveTimeout(): void
    {
        $this->expectException(DiscoveryException::class);
        Discovery::discover(self::ISSUER, self::fetcher([]), 0.0);
    }

    public function testAppendChunkStopsAtTheCap(): void
    {
        $body = '';
        self::assertSame(3, Discovery::appendChunk($body, 'abc'));
        $big = str_repeat('a', Discovery::MAX_BODY_BYTES - 3);
        self::assertSame(strlen($big), Discovery::appendChunk($body, $big));
        self::assertSame(Discovery::MAX_BODY_BYTES, strlen($body));
        self::assertSame(0, Discovery::appendChunk($body, 'x'));
        self::assertSame(Discovery::MAX_BODY_BYTES, strlen($body));
    }

    public function testDefaultFetcherRefusesHttp(): void
    {
        $this->expectException(DiscoveryException::class);
        Discovery::fetch('http://issuer.example/x');
    }

    public function testDefaultFetcherRefusesHttpOnLoopbackUnlessAllowed(): void
    {
        $this->expectException(DiscoveryException::class);
        Discovery::fetch('http://127.0.0.1:1/x');
    }
}
