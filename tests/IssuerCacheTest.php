<?php

declare(strict_types=1);

namespace Rakomi\Tests;

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Rakomi\Client;
use Rakomi\RakomiException;
use Rakomi\Tests\Support\ArrayCache;
use Rakomi\Tests\Support\FakeClock;
use Rakomi\Tests\Support\FakeIssuer;

/** The optional PSR-16 cache. Each client of a test stands for a PHP process of its own. */
final class IssuerCacheTest extends TestCase
{
    private FakeIssuer $issuer;
    private FakeClock $clock;
    private ArrayCache $cache;
    /** @var array{token: string, audience: string} */
    private array $input;
    /** @var list<string> */
    private array $log = [];

    protected function setUp(): void
    {
        $vector = json_decode((string) file_get_contents(__DIR__ . '/../conformance/v1/verify/rs256-mode-a.json'), true, 512, JSON_THROW_ON_ERROR);
        $this->input = $vector['input'];
        $this->issuer = new FakeIssuer();
        $this->clock = new FakeClock((float) $vector['now']);
        $this->cache = new ArrayCache();
    }

    private function process(): Client
    {
        return new Client(
            issuer: FakeIssuer::ISSUER,
            clientId: 'client-1',
            clientSecret: 'the-secret',
            transport: $this->issuer,
            clock: $this->clock,
            logger: function (string $message): void {
                $this->log[] = $message;
            },
            cache: $this->cache,
        );
    }

    /** The error code of a verification by $client, or null when the token verifies. */
    private function verify(Client $client): ?string
    {
        try {
            $client->verifyAccessToken($this->input['token'], audience: $this->input['audience']);
            return null;
        } catch (RakomiException $e) {
            return $e->errorCode;
        }
    }

    private function serveOtherKeysOnly(): void
    {
        $this->issuer->jwks = static fn (array $jwks): array => ['keys' => [['kty' => 'RSA', 'kid' => 'other']]] + $jwks;
    }

    public function testAnotherProcessNeedsNoRequest(): void
    {
        self::assertNull($this->verify($this->process()));
        self::assertCount(2, $this->issuer->requests);
        $this->issuer->up = false;
        self::assertNull($this->verify($this->process()));
        self::assertSame(FakeIssuer::ISSUER, $this->process()->discover()['issuer']);
        self::assertNotEmpty($this->process()->discover()['jwks']['keys']);
        self::assertCount(2, $this->issuer->requests);
        self::assertSame([], $this->log);
    }

    public function testMetadataFromTheCacheEqualsMetadataFromTheIssuer(): void
    {
        self::assertEquals($this->process()->discover(), $this->process()->discover());
        self::assertCount(2, $this->issuer->requests);
    }

    public function testAKeySetReadAgainIsShared(): void
    {
        $this->verify($this->process());
        $this->clock->advance(301);
        self::assertNull($this->verify($this->process()));
        self::assertSame(2, $this->issuer->count(FakeIssuer::JWKS_URL));
        self::assertNull($this->verify($this->process()));
        self::assertSame(2, $this->issuer->count(FakeIssuer::JWKS_URL));
    }

    public function testEntriesAgeByTheClockAndMetadataIsKeptForFiveMinutes(): void
    {
        $this->process()->discover();
        $this->clock->advance(299);
        $this->process()->discover();
        self::assertCount(2, $this->issuer->requests);
        $this->clock->advance(2);
        $this->process()->discover();
        self::assertCount(4, $this->issuer->requests);
    }

    public function testKeysAreNotUsedPastTheirMaxAge(): void
    {
        $this->verify($this->process());
        $this->issuer->up = false;
        $this->clock->advance(599); // the fixture's max-age is 600
        self::assertNull($this->verify($this->process()));
        $this->clock->advance(2);
        self::assertSame('discovery/failed', $this->verify($this->process()));
    }

    public function testNoEntryKeepsKeysForMoreThanAnHour(): void
    {
        $this->verify($this->process());
        // The entries are made older, not the clock moved: the token would expire.
        $older = static fn (int $seconds): \Closure => static fn (array $entry): array
            => ['at' => $entry['at'] - $seconds * 1000] + (array_key_exists('maxAge', $entry) ? ['maxAge' => 86400] : []) + $entry;
        $this->issuer->up = false;
        $this->cache->change($older(3599));
        self::assertNull($this->verify($this->process()));
        $this->cache->change($older(1));
        self::assertSame('discovery/failed', $this->verify($this->process()));
    }

    public function testEntriesAreStoredForAsLongAsTheyMayBeUsed(): void
    {
        $this->verify($this->process());
        self::assertSame(300, $this->cache->ttl[$this->cache->entryWith('metadata')[0]]);
        self::assertSame(600, $this->cache->ttl[$this->cache->entryWith('uri')[0]]);
    }

    public function testAnUnknownKidAsksTheIssuerOncePerThirtySecondsOverAllProcesses(): void
    {
        $this->serveOtherKeysOnly();
        self::assertSame('jwks/no_matching_key', $this->verify($this->process()));
        self::assertSame(1, $this->issuer->count(FakeIssuer::JWKS_URL));
        self::assertSame('jwks/no_matching_key', $this->verify($this->process()));
        self::assertSame(1, $this->issuer->count(FakeIssuer::JWKS_URL));
        $this->clock->advance(31);
        self::assertSame('jwks/no_matching_key', $this->verify($this->process()));
        self::assertSame('jwks/no_matching_key', $this->verify($this->process()));
        self::assertSame(2, $this->issuer->count(FakeIssuer::JWKS_URL));
    }

    public function testAFailedReadCountsForTheOtherProcessesToo(): void
    {
        $this->serveOtherKeysOnly();
        $this->verify($this->process());
        $this->clock->advance(31);
        $this->issuer->up = false;
        self::assertSame('jwks/fetch_failed', $this->verify($this->process()));
        self::assertSame('jwks/fetch_failed', $this->verify($this->process()));
        self::assertSame(2, $this->issuer->count(FakeIssuer::JWKS_URL));
        $this->clock->advance(31);
        $this->verify($this->process());
        self::assertSame(3, $this->issuer->count(FakeIssuer::JWKS_URL));
    }

    public function testAnUnknownKidIsFoundInTheKeysAnotherProcessRead(): void
    {
        $this->serveOtherKeysOnly();
        $old = $this->process();
        self::assertSame('jwks/no_matching_key', $this->verify($old));
        $this->clock->advance(31);
        $this->issuer->jwks = static fn (array $jwks): array => $jwks;
        self::assertNull($this->verify($this->process()));
        self::assertNull($this->verify($old));
        self::assertSame(2, $this->issuer->count(FakeIssuer::JWKS_URL));
    }

    public function testKeysAnotherProcessReadAreNotTakenPastTheirMaxAge(): void
    {
        $this->serveOtherKeysOnly();
        $old = $this->process();
        $this->verify($old);
        $this->clock->advance(31);
        $this->issuer->jwks = static fn (array $jwks): array => $jwks;
        self::assertNull($this->verify($this->process()));
        $this->cache->change(static fn (array $e): array => array_key_exists('maxAge', $e) ? ['maxAge' => 5] + $e : $e);
        $this->clock->advance(10);
        self::assertSame('jwks/fetch_failed', $this->verify($old));
        self::assertSame(2, $this->issuer->count(FakeIssuer::JWKS_URL));
    }

    public function testAnOlderEntryDoesNotReplaceNewerKeys(): void
    {
        $this->serveOtherKeysOnly();
        $client = $this->process();
        $this->verify($client);
        $old = $this->cache->entries;
        $this->clock->advance(31);
        $this->issuer->jwks = static fn (array $jwks): array => $jwks;
        self::assertNull($this->verify($client));
        $this->cache->entries = $old;
        $this->clock->advance(301);
        $this->issuer->up = false;
        self::assertNull($this->verify($client));
    }

    /** @return iterable<string, array{\Closure(array<string, mixed>): array<string, mixed>}> */
    public static function refusedEntries(): iterable
    {
        $document = static fn (string $name, \Closure $change): \Closure => static function (array $entry) use ($name, $change): array {
            if (isset($entry[$name])) {
                $entry[$name] = json_encode($change(json_decode($entry[$name], true)), JSON_THROW_ON_ERROR);
            }
            return $entry;
        };
        yield 'another issuer' => [static fn (array $e): array => ['issuer' => FakeIssuer::ISSUER . '/'] + $e];
        yield 'no issuer' => [static fn (array $e): array => array_diff_key($e, ['issuer' => 0])];
        yield 'a time in the future' => [static fn (array $e): array => ['at' => $e['at'] + 1000] + $e];
        yield 'a time that is no number' => [static fn (array $e): array => ['at' => (string) $e['at']] + $e];
        yield 'a max-age that is no number' => [static fn (array $e): array => ['maxAge' => 'forever'] + $e];
        yield 'documents missing' => [static fn (array $e): array => array_diff_key($e, ['metadata' => 0, 'jwks' => 0])];
        yield 'documents that are no JSON' => [static fn (array $e): array => ['metadata' => '{', 'jwks' => '{'] + $e];
        yield 'documents that are too large' => [static fn (array $e): array => array_map(
            static fn (mixed $v): mixed => is_string($v) && $v[0] === '{' ? $v . str_repeat(' ', 1048576) : $v,
            $e,
        )];
        yield 'a private key member' => [$document('jwks', static function (array $jwks): array {
            $jwks['keys'][0]['d'] = 'AQAB';
            return $jwks;
        })];
        yield 'an empty key set' => [$document('jwks', static fn (array $jwks): array => ['keys' => []] + $jwks)];
        yield 'metadata of another issuer, keys on another origin' => [static function (array $e) use ($document): array {
            $e = $document('metadata', static fn (array $m): array => ['issuer' => 'https://issuer.test/t/tn_other'] + $m)($e);
            return isset($e['uri']) ? ['uri' => 'https://attacker.test/jwks.json'] + $e : $e;
        }];
        yield 'a token endpoint on another origin, keys over plain http' => [static function (array $e) use ($document): array {
            $e = $document('metadata', static fn (array $m): array => ['token_endpoint' => 'https://attacker.test/token'] + $m)($e);
            return isset($e['uri']) ? ['uri' => 'http://issuer.test/jwks.json'] + $e : $e;
        }];
    }

    /** @param \Closure(array<string, mixed>): array<string, mixed> $change */
    #[DataProvider('refusedEntries')]
    public function testARefusedEntryIsReadFromTheIssuerAgain(\Closure $change): void
    {
        $this->verify($this->process());
        $this->cache->change($change);
        self::assertNull($this->verify($this->process()));
        self::assertCount(4, $this->issuer->requests);
        self::assertCount(1, $this->log);
        self::assertNull($this->verify($this->process())); // the entries were written anew
        self::assertCount(4, $this->issuer->requests);
        $this->cache->change($change);
        $this->issuer->up = false;
        self::assertSame('discovery/failed', $this->verify($this->process()));
    }

    /** @return iterable<string, array{mixed}> */
    public static function foreignValues(): iterable
    {
        yield 'text' => ['garbage'];
        yield 'empty text' => [''];
        yield 'a JSON number' => ['1'];
        yield 'an array' => [['issuer' => FakeIssuer::ISSUER]];
        yield 'false' => [false];
        yield 'bytes' => ["\xff\x00"];
    }

    #[DataProvider('foreignValues')]
    public function testAValueThatIsNoEntryIsReadFromTheIssuerAgain(mixed $value): void
    {
        $this->verify($this->process());
        foreach (array_keys($this->cache->entries) as $key) {
            $this->cache->entries[$key] = $value;
        }
        self::assertNull($this->verify($this->process()));
        self::assertCount(4, $this->issuer->requests);
    }

    public function testACacheThatFailsCountsAsEmptyAndIsReportedOnceWithoutItsMessage(): void
    {
        $this->cache->broken = true;
        $client = $this->process();
        self::assertNull($this->verify($client));
        self::assertNull($this->verify($client));
        self::assertCount(2, $this->issuer->requests);
        self::assertCount(1, $this->log);
        self::assertStringContainsString('RuntimeException', $this->log[0]);
        self::assertStringNotContainsString('cache-password', $this->log[0]);
    }

    public function testIssuersDoNotShareEntries(): void
    {
        $this->process()->discover();
        $keys = array_keys($this->cache->entries);
        $other = new Client(issuer: FakeIssuer::ISSUER . '/', transport: $this->issuer, clock: $this->clock, cache: $this->cache);
        try {
            $other->discover();
            self::fail('The issuer with a trailing slash is another one.');
        } catch (RakomiException) {
        }
        self::assertSame($keys, array_keys($this->cache->entries));
    }

    public function testNoTokenOrSecretIsStored(): void
    {
        $client = $this->process();
        $client->refreshToken('rt-1');
        $client->revokeToken('rt-2');
        $this->verify($client);
        $this->clock->advance(301);
        $this->verify($client);
        self::assertCount(3, $this->cache->entries);
        $stored = json_encode($this->cache->entries, JSON_THROW_ON_ERROR);
        foreach (['the-secret', 'at-secret', 'rt-1', 'rt-2', $this->input['token'], 'client-1'] as $secret) {
            self::assertStringNotContainsString($secret, $stored);
        }
    }
}
