<?php

declare(strict_types=1);

namespace Rakomi\Tests;

use PHPUnit\Framework\TestCase;
use Rakomi\Client;
use Rakomi\CurlTransport;
use Rakomi\RakomiException;
use Rakomi\RequestNotSentException;
use Rakomi\Response;
use Rakomi\Tests\Support\FakeIssuer;
use Rakomi\Transport;

/** The built-in transport against real sockets on 127.0.0.1. */
final class CurlTransportTest extends TestCase
{
    /** @var resource|null */
    private static $server;
    private static string $address = '';

    public static function setUpBeforeClass(): void
    {
        self::$address = self::freeAddress();
        $process = proc_open(
            [PHP_BINARY, __DIR__ . '/fixtures/raw-post.php', self::$address],
            [1 => ['file', '/dev/null', 'w'], 2 => ['file', '/dev/null', 'w']],
            $pipes,
        );
        self::assertIsResource($process);
        self::$server = $process;
        for ($i = 0; $i < 100; $i++) {
            $probe = @stream_socket_client('tcp://' . self::$address, $errno, $error, 0.1);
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
        proc_terminate(self::$server);
        proc_close(self::$server);
    }

    private static function freeAddress(): string
    {
        $socket = stream_socket_server('tcp://127.0.0.1:0');
        $address = stream_socket_get_name($socket, false);
        fclose($socket);
        return $address;
    }

    private static function post(string $url, float $timeout = 5.0): Response
    {
        return (new CurlTransport())->send('POST', $url, ['x-test' => 'one'], 'a=b&c=d', $timeout);
    }

    /** Whether the failure says that the request was not sent. */
    private static function notSent(string $url, float $timeout = 5.0): bool
    {
        try {
            self::post($url, $timeout);
        } catch (RequestNotSentException $e) {
            self::assertStringNotContainsString('127.0.0.1', $e->getMessage());
            return true;
        } catch (\RuntimeException $e) {
            self::assertStringNotContainsString('127.0.0.1', $e->getMessage());
            return false;
        }
        self::fail('An answer arrived where none can.');
    }

    public function testPostsTheFormAndReadsTheFinalAnswer(): void
    {
        $response = self::post('http://' . self::$address . '/echo');
        self::assertSame(201, $response->status);
        self::assertSame('a, b', $response->headers['x-two']);
        self::assertArrayNotHasKey('x-interim', $response->headers);
        $seen = json_decode($response->body, true);
        self::assertSame('POST /echo HTTP/1.1', $seen['line']);
        self::assertStringContainsStringIgnoringCase('x-test: one', $seen['head']);
        self::assertStringNotContainsStringIgnoringCase('expect:', $seen['head']);
        self::assertSame('a=b&c=d', $seen['body']);
    }

    public function testDoesNotFollowARedirect(): void
    {
        self::assertSame(307, self::post('http://' . self::$address . '/redirect')->status);
    }

    public function testStopsABodyAboveTheCap(): void
    {
        self::assertFalse(self::notSent('http://' . self::$address . '/large'));
    }

    public function testAConnectionThatClosesWithoutAnAnswerMayHaveCarriedTheRequest(): void
    {
        self::assertFalse(self::notSent('http://' . self::$address . '/drop'));
    }

    public function testNothingIsSentWithoutAConnection(): void
    {
        self::assertTrue(self::notSent('http://' . self::freeAddress() . '/x'), 'connection refused');
        self::assertTrue(self::notSent('https://name.invalid/x'), 'name not found');
        self::assertTrue(self::notSent('https://' . self::$address . '/x'), 'not a TLS server');
    }

    public function testTheTimeRunningOutInTheHandshakeSendsNothing(): void
    {
        $silent = stream_socket_server('tcp://127.0.0.1:0'); // connects, and never answers the handshake
        $address = stream_socket_get_name($silent, false);
        self::assertTrue(self::notSent("https://$address/x", 0.3));
        self::assertFalse(self::notSent("http://$address/x", 0.3), 'over plain http the request had left');
        fclose($silent);
    }

    public function testACertificateThatDoesNotVerifySendsNothing(): void
    {
        $key = openssl_pkey_new(['private_key_bits' => 2048]);
        $certificate = openssl_csr_sign(openssl_csr_new(['commonName' => '127.0.0.1'], $key), null, $key, 1);
        openssl_x509_export($certificate, $cert);
        openssl_pkey_export($key, $pem);
        $file = tempnam(sys_get_temp_dir(), 'rakomi');
        file_put_contents($file, $cert . $pem);
        $address = self::freeAddress();
        $code = '$s = stream_socket_server("tls://' . $address . '", $e, $m, STREAM_SERVER_BIND | STREAM_SERVER_LISTEN,'
            . ' stream_context_create(["ssl" => ["local_cert" => $argv[1]]])); while (true) { @stream_socket_accept($s, -1); }';
        $process = proc_open([PHP_BINARY, '-r', $code, $file], [1 => ['file', '/dev/null', 'w'], 2 => ['file', '/dev/null', 'w']], $pipes);
        try {
            for ($i = 0; $i < 100 && ($probe = @stream_socket_client("tcp://$address", $errno, $error, 0.1)) === false; $i++) {
                usleep(50_000);
            }
            self::assertNotFalse($probe);
            fclose($probe);
            self::assertTrue(self::notSent("https://$address/x"));
        } finally {
            proc_terminate($process);
            proc_close($process);
            unlink($file);
        }
    }

    public function testRefusesPlainHttpOutsideLoopback(): void
    {
        foreach (['http://issuer.test/x', 'http://localhost.test/x', 'http://127.0.0.1@issuer.test/x', 'ftp://localhost/x'] as $url) {
            self::assertTrue(self::notSent($url));
        }
    }

    /** @return iterable<string, array{string, string}> */
    public static function refreshes(): iterable
    {
        yield 'a closed port: never sent' => ['closed', 'oauth/network_error'];
        yield 'no answer: lost' => ['drop', 'auth/refresh_outcome_unknown'];
    }

    /** @dataProvider refreshes */
    public function testARefreshOverTheBuiltInTransport(string $kind, string $code): void
    {
        $url = $kind === 'closed' ? 'http://' . self::freeAddress() . '/token' : 'http://' . self::$address . '/drop';
        $transport = new class ($url) implements Transport {
            private FakeIssuer $issuer;

            public function __construct(private string $url)
            {
                $this->issuer = new FakeIssuer();
            }

            public function send(string $method, string $url, array $headers, ?string $body, float $timeout): Response
            {
                return $method === 'GET'
                    ? $this->issuer->send($method, $url, $headers, $body, $timeout)
                    : (new CurlTransport())->send($method, $this->url, $headers, $body, $timeout);
            }
        };
        try {
            (new Client(issuer: FakeIssuer::ISSUER, clientId: 'c', transport: $transport))->refreshToken('rt-1');
            self::fail('The refresh succeeded.');
        } catch (RakomiException $e) {
            self::assertSame($code, $e->errorCode);
        }
    }
}
