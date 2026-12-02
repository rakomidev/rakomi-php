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

    /** @param array<string, string|DiscoveryException> $responses */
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

    /** @return array<string, mixed> */
    private static function metadata(array $override = []): array
    {
        return $override + [
            'issuer' => self::ISSUER,
            'jwks_uri' => self::ISSUER . '/jwks.json',
            'token_endpoint' => self::ISSUER . '/token',
        ];
    }

    private static function jwks(): string
    {
        return json_encode(['keys' => [['kty' => 'EC', 'kid' => 'k1']]], JSON_THROW_ON_ERROR);
    }

    /** @param array<string, mixed> $meta */
    private static function discoverWith(array $meta, ?string $jwks = null, string $issuer = self::ISSUER): array
    {
        return Discovery::discover($issuer, self::fetcher([
            self::ISSUER . Discovery::WELL_KNOWN_PATH => json_encode($meta, JSON_THROW_ON_ERROR),
            self::ISSUER . '/jwks.json' => $jwks ?? self::jwks(),
        ]));
    }

    public function testReturnsMetadataWithKeySet(): void
    {
        $calls = [];
        $result = Discovery::discover(self::ISSUER, self::fetcher([
            self::ISSUER . Discovery::WELL_KNOWN_PATH => json_encode(self::metadata(), JSON_THROW_ON_ERROR),
            self::ISSUER . '/jwks.json' => self::jwks(),
        ], $calls));

        self::assertSame(self::ISSUER, $result['issuer']);
        self::assertSame('k1', $result['jwks']['keys'][0]['kid']);
        self::assertSame([
            self::AS_URL,
            self::ISSUER . Discovery::WELL_KNOWN_PATH,
            self::ISSUER . '/jwks.json',
        ], $calls);
    }

    public function testDiscoveryUrlsInsertAndAppendTheWellKnownSegment(): void
    {
        self::assertSame([
            'https://issuer.example/.well-known/oauth-authorization-server/t/tn_x',
            'https://issuer.example/t/tn_x/.well-known/openid-configuration',
        ], Discovery::discoveryUrls('https://issuer.example/t/tn_x'));
        self::assertSame([
            'https://issuer.example/.well-known/oauth-authorization-server/t/tn_x',
            'https://issuer.example/t/tn_x/.well-known/openid-configuration',
        ], Discovery::discoveryUrls('https://issuer.example/t/tn_x/'));
        self::assertSame([
            'https://issuer.example:8443/.well-known/oauth-authorization-server',
            'https://issuer.example:8443/.well-known/openid-configuration',
        ], Discovery::discoveryUrls('https://issuer.example:8443'));
    }

    public function testAuthorizationServerMetadataIsUsedFirst(): void
    {
        $calls = [];
        $issuer = self::ISSUER . '/t/tn_x';
        $result = Discovery::discover($issuer, self::fetcher([
            self::AS_URL . '/t/tn_x' => json_encode(self::metadata(['issuer' => $issuer]), JSON_THROW_ON_ERROR),
            self::ISSUER . '/jwks.json' => self::jwks(),
        ], $calls));

        self::assertSame($issuer, $result['issuer']);
        self::assertSame([self::AS_URL . '/t/tn_x', self::ISSUER . '/jwks.json'], $calls);
    }

    public function testFallsBackToOpenIdConfigurationAfterAFailure(): void
    {
        $calls = [];
        $result = Discovery::discover(self::ISSUER, self::fetcher([
            self::AS_URL => new DiscoveryException('Unexpected HTTP status 500.', 500),
            self::ISSUER . Discovery::WELL_KNOWN_PATH => json_encode(self::metadata(), JSON_THROW_ON_ERROR),
            self::ISSUER . '/jwks.json' => self::jwks(),
        ], $calls));

        self::assertSame(self::ISSUER, $result['issuer']);
        self::assertSame(self::ISSUER . Discovery::WELL_KNOWN_PATH, $calls[1]);
    }

    public function testAuthorizationServerMetadataOfAnotherIssuerStopsDiscovery(): void
    {
        $calls = [];
        try {
            Discovery::discover(self::ISSUER, self::fetcher([
                self::AS_URL => json_encode(self::metadata(['issuer' => 'https://other.example']), JSON_THROW_ON_ERROR),
                self::ISSUER . Discovery::WELL_KNOWN_PATH => json_encode(self::metadata(), JSON_THROW_ON_ERROR),
                self::ISSUER . '/jwks.json' => self::jwks(),
            ], $calls));
            self::fail('A document of another issuer was accepted.');
        } catch (DiscoveryException $e) {
            self::assertStringContainsString('issuer does not match', $e->getMessage());
        }
        self::assertSame([self::AS_URL], $calls);
    }

    public function testAuthorizationServerMetadataIssuerIsComparedExactly(): void
    {
        $this->expectException(DiscoveryException::class);
        $this->expectExceptionMessage('issuer does not match');
        Discovery::discover(self::ISSUER, self::fetcher([
            self::AS_URL => json_encode(self::metadata(['issuer' => self::ISSUER . '/']), JSON_THROW_ON_ERROR),
        ]));
    }

    public function testNoDocumentFound(): void
    {
        $this->expectException(DiscoveryException::class);
        $this->expectExceptionMessage('No discovery document');
        Discovery::discover(self::ISSUER, self::fetcher([]));
    }

    public function testReportsTheLastFailureOtherThanNotFound(): void
    {
        $this->expectException(DiscoveryException::class);
        $this->expectExceptionMessage('status 503');
        Discovery::discover(self::ISSUER, self::fetcher([
            self::AS_URL => new DiscoveryException('Unexpected HTTP status 503.', 503),
        ]));
    }

    public function testRejectsNonHttpsIssuer(): void
    {
        $this->expectException(DiscoveryException::class);
        Discovery::discover('http://issuer.example', self::fetcher([]));
    }

    public function testRejectsIssuerWithQuery(): void
    {
        $this->expectException(DiscoveryException::class);
        Discovery::discover(self::ISSUER . '?a=b', self::fetcher([]));
    }

    public function testRejectsIssuerMismatch(): void
    {
        $this->expectException(DiscoveryException::class);
        $this->expectExceptionMessage('issuer does not match');
        self::discoverWith(self::metadata(['issuer' => 'https://other.example']));
    }

    public function testIssuerWithTrailingSlashDoesNotMatchIssuerWithout(): void
    {
        $this->expectException(DiscoveryException::class);
        $this->expectExceptionMessage('issuer does not match');
        self::discoverWith(self::metadata(), null, self::ISSUER . '/');
    }

    public function testIssuerWithoutTrailingSlashDoesNotMatchIssuerWith(): void
    {
        $this->expectException(DiscoveryException::class);
        $this->expectExceptionMessage('issuer does not match');
        self::discoverWith(self::metadata(['issuer' => self::ISSUER . '/']));
    }

    public function testIssuerWithTrailingSlashMatchesTheSameIssuer(): void
    {
        $calls = [];
        $issuer = self::ISSUER . '/t/tenant/';
        $result = Discovery::discover($issuer, self::fetcher([
            self::ISSUER . '/t/tenant' . Discovery::WELL_KNOWN_PATH
                => json_encode(self::metadata(['issuer' => $issuer]), JSON_THROW_ON_ERROR),
            self::ISSUER . '/jwks.json' => self::jwks(),
        ], $calls));

        self::assertSame($issuer, $result['issuer']);
        self::assertSame(self::ISSUER . '/t/tenant' . Discovery::WELL_KNOWN_PATH, $calls[1]);
    }

    /** @return iterable<string, array{string}> */
    public static function requiredFields(): iterable
    {
        foreach (['issuer', 'jwks_uri', 'token_endpoint'] as $f) {
            yield $f => [$f];
        }
    }

    /** @dataProvider requiredFields */
    public function testRejectsMissingRequiredField(string $field): void
    {
        $meta = self::metadata();
        unset($meta[$field]);
        $this->expectException(DiscoveryException::class);
        $this->expectExceptionMessage("'$field'");
        self::discoverWith($meta);
    }

    public function testRejectsNonHttpsJwksUri(): void
    {
        $this->expectException(DiscoveryException::class);
        self::discoverWith(self::metadata(['jwks_uri' => 'http://issuer.example/jwks.json']));
    }

    public function testRejectsEmptyKeySet(): void
    {
        $this->expectException(DiscoveryException::class);
        self::discoverWith(self::metadata(), '{"keys":[]}');
    }

    public function testRejectsInvalidJson(): void
    {
        $this->expectException(DiscoveryException::class);
        self::discoverWith(self::metadata(), 'not json');
    }

    public function testRejectsNonObjectDocument(): void
    {
        $this->expectException(DiscoveryException::class);
        Discovery::discover(self::ISSUER, static fn (): string => '[]');
    }

    public function testRejectsOversizedBody(): void
    {
        $this->expectException(DiscoveryException::class);
        Discovery::discover(self::ISSUER, static fn (): string => str_repeat('a', Discovery::MAX_BODY_BYTES + 1));
    }

    public function testFetcherErrorPropagates(): void
    {
        $this->expectException(DiscoveryException::class);
        Discovery::discover(self::ISSUER, static function (string $url): string {
            throw new DiscoveryException('Request failed.');
        });
    }

    public function testDefaultFetcherRefusesHttp(): void
    {
        $this->expectException(DiscoveryException::class);
        Discovery::fetch('http://issuer.example/x');
    }
}
