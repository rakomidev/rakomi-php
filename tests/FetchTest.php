<?php

declare(strict_types=1);

namespace Rakomi\Tests;

use PHPUnit\Framework\TestCase;
use Rakomi\Discovery;
use Rakomi\DiscoveryException;

/** The default cURL fetcher against the built-in PHP server on 127.0.0.1 (plain http on loopback). */
final class FetchTest extends TestCase
{
    /** @var list<resource> */
    private static array $servers = [];

    private static string $base = '';

    /** The raw server: any status line, also one the built-in server would not send. */
    private static string $rawBase = '';

    public static function setUpBeforeClass(): void
    {
        $address = self::freeAddress();
        self::start([PHP_BINARY, '-S', $address, __DIR__ . '/fixtures/router.php'], $address);
        self::$base = 'http://' . $address;
        $address = self::freeAddress();
        self::start([PHP_BINARY, __DIR__ . '/fixtures/raw-status.php', $address], $address);
        self::$rawBase = 'http://' . $address;
    }

    private static function freeAddress(): string
    {
        $socket = stream_socket_server('tcp://127.0.0.1:0');
        self::assertIsResource($socket);
        $address = stream_socket_get_name($socket, false);
        fclose($socket);
        return $address;
    }

    /** @param list<string> $command */
    private static function start(array $command, string $address): void
    {
        $process = proc_open($command, [1 => ['file', '/dev/null', 'w'], 2 => ['file', '/dev/null', 'w']], $pipes);
        self::assertIsResource($process);
        self::$servers[] = $process;

        for ($i = 0; $i < 100; $i++) {
            $probe = @fsockopen('127.0.0.1', (int) substr($address, strrpos($address, ':') + 1), $errno, $error, 0.1);
            if ($probe !== false) {
                fclose($probe);
                return;
            }
            usleep(50_000);
        }
        self::fail('The test server did not start.');
    }

    public static function tearDownAfterClass(): void
    {
        foreach (self::$servers as $process) {
            proc_terminate($process);
            proc_close($process);
        }
        self::$servers = [];
    }

    public function testReadsA200Body(): void
    {
        self::assertSame('{"ok":true}', Discovery::fetch(self::$base . '/ok', 5, true));
    }

    public function testDoesNotFollowARedirect(): void
    {
        try {
            Discovery::fetch(self::$base . '/redirect', 5, true);
            self::fail('A redirect was followed.');
        } catch (DiscoveryException $e) {
            self::assertSame(302, $e->getCode());
        }
    }

    public function testReportsNotFoundAs404(): void
    {
        $this->expectException(DiscoveryException::class);
        $this->expectExceptionCode(404);
        Discovery::fetch(self::$base . '/not-found', 5, true);
    }

    public function testStopsAStreamedBodyAtTheCap(): void
    {
        $this->expectException(DiscoveryException::class);
        $this->expectExceptionMessage('larger than ' . Discovery::MAX_BODY_BYTES . ' bytes');
        Discovery::fetch(self::$base . '/large', 5, true);
    }

    public function testStopsAtTheTimeout(): void
    {
        $started = microtime(true);
        try {
            Discovery::fetch(self::$base . '/slow', 0.5, true);
            self::fail('The request outlived its timeout.');
        } catch (DiscoveryException $e) {
            self::assertStringContainsString('timed out', $e->getMessage());
        }
        self::assertLessThan(2.0, microtime(true) - $started);
    }

    public function testRefusesPlainHttpOnLoopbackUnlessAllowed(): void
    {
        $this->expectException(DiscoveryException::class);
        Discovery::fetch(self::$base . '/ok', 5);
    }

    /** @return iterable<string, array{string, string, int}> */
    public static function oddStatusLines(): iterable
    {
        // cURL reads only a three-digit status: a shorter or longer one is no HTTP answer at all.
        yield 'two digits' => ['99', 'Request failed.', 0];
        yield 'three digits above 599' => ['600', 'Unexpected HTTP status 600.', 600];
        yield 'four digits' => ['1000', 'Request failed.', 0];
    }

    /**
     * A status line with a code outside 100-999 is a failed request; a three-digit code other than 200
     * (one above 599 included) is that HTTP status. Never a body.
     *
     * @dataProvider oddStatusLines
     */
    public function testAnOddStatusLineIsAFailedRequest(string $code, string $message, int $errorCode): void
    {
        try {
            Discovery::fetch(self::$rawBase . '/' . $code, 5, true);
            self::fail("Status $code was read as a body.");
        } catch (DiscoveryException $e) {
            self::assertSame(DiscoveryException::class, get_class($e));
            self::assertSame($message, $e->getMessage());
            self::assertSame($errorCode, $e->getCode());
            self::assertNull($e->getPrevious());
        }
        self::assertSame('{}', Discovery::fetch(self::$rawBase . '/200', 5, true));
    }
}
