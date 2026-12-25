<?php

declare(strict_types=1);

namespace Rakomi\Tests;

use PHPUnit\Framework\TestCase;
use Rakomi\Client;
use Rakomi\ConfigurationException;
use Rakomi\DiscoveryException;
use Rakomi\OAuthException;
use Rakomi\RakomiException;
use Rakomi\RefreshOutcomeUnknownException;
use Rakomi\RequestNotSentException;
use Rakomi\Response;
use Rakomi\Tests\Support\FakeClock;
use Rakomi\Tests\Support\FakeIssuer;
use Rakomi\TokenException;

/** Behaviour of Client that the shared conformance vectors cannot express: caches, clocks, limits, what dumps show. */
final class ClientTest extends TestCase
{
    /** @var list<string> */
    private array $log = [];

    private function client(FakeIssuer $server, mixed ...$options): Client
    {
        return new Client(...($options + [
            'issuer' => FakeIssuer::ISSUER,
            'clientId' => 'client-1',
            'clientSecret' => 'the-secret',
            'transport' => $server,
            'logger' => function (string $message): void {
                $this->log[] = $message;
            },
        ]));
    }

    private static function vector(string $id): array
    {
        return json_decode((string) file_get_contents(__DIR__ . "/../conformance/v1/$id.json"), true, 512, JSON_THROW_ON_ERROR);
    }

    /** @param \Closure(): mixed $call */
    private static function failure(\Closure $call): RakomiException
    {
        try {
            $call();
        } catch (RakomiException $e) {
            return $e;
        }
        self::fail('It succeeded where it must fail.');
    }

    /** A verify vector that passes, and a clock at its time. */
    private function verifier(FakeIssuer $issuer): array
    {
        $vector = self::vector('verify/rs256-mode-a');
        $clock = new FakeClock((float) $vector['now']);
        $client = $this->client($issuer, clock: $clock);
        $verify = static fn () => $client->verifyAccessToken($vector['input']['token'], audience: $vector['input']['audience']);
        return [$verify, $clock];
    }

    // ── refresh ──────────────────────────────────────────────────────────────────────────────────────────────────

    public function testARefreshNeverSentKeepsItsTokenAndIsNotRetried(): void
    {
        $issuer = new FakeIssuer(static fn (): Response => throw new RequestNotSentException('no connection'));
        $e = self::failure(fn () => $this->client($issuer)->refreshToken('rt-1'));
        self::assertInstanceOf(OAuthException::class, $e);
        self::assertSame('oauth/network_error', $e->errorCode);
        self::assertSame(1, $issuer->count(FakeIssuer::TOKEN_URL));
    }

    public function testALostRefreshIsSentOnceMoreThenItsOutcomeIsUnknown(): void
    {
        foreach ([static fn () => throw new \RuntimeException('reset'), static fn () => throw new \TypeError('bug')] as $lost) {
            $issuer = new FakeIssuer(static fn (): Response => $lost());
            $e = self::failure(fn () => $this->client($issuer)->refreshToken('rt-1'));
            self::assertInstanceOf(RefreshOutcomeUnknownException::class, $e);
            self::assertSame(2, $issuer->count(FakeIssuer::TOKEN_URL));
        }
    }

    public function testALostRefreshWhoseRetryWasNotSentStaysUnknown(): void
    {
        $sent = 0;
        $issuer = new FakeIssuer(static function () use (&$sent): Response {
            throw $sent++ === 0 ? new \RuntimeException('reset') : new RequestNotSentException('no connection');
        });
        self::assertSame('auth/refresh_outcome_unknown', self::failure(fn () => $this->client($issuer)->refreshToken('rt-1'))->errorCode);
        self::assertSame(2, $sent);
    }

    /** @return iterable<string, array{float, int}> */
    public static function clockMoves(): iterable
    {
        yield 'within 8 seconds' => [7.9, 2];
        yield 'after 8 seconds' => [8.1, 1];
        // The monotonic clock has not moved: a clock set back must not lengthen the window beyond it either.
        yield 'set back' => [-3600.0, 2];
    }

    /** @dataProvider clockMoves */
    public function testTheRetryDeadlineCountsTheClientsClockToo(float $moved, int $requests): void
    {
        $clock = new FakeClock(1_800_000_000.0);
        $issuer = new FakeIssuer(static function () use ($clock, $moved): Response {
            $clock->advance($moved);
            return FakeIssuer::json(500, []);
        });
        self::failure(fn () => $this->client($issuer, clock: $clock)->refreshToken('rt-1'));
        self::assertSame($requests, $issuer->count(FakeIssuer::TOKEN_URL));
    }

    public function testTheRetryDeadlineCountsTheMonotonicClockWhenTheOtherIsSetBack(): void
    {
        $clock = new FakeClock(1_800_000_000.0);
        $client = $this->client(new FakeIssuer(), clock: $clock);
        $age = new \ReflectionMethod($client, 'age');
        $clock->advance(-3600);
        self::assertEqualsWithDelta(9.0, $age->invoke($client, [hrtime(true) / 1e9 - 9, 1_800_000_000.0]), 0.5);
    }

    public function testARefreshTakesAtMostSixSecondsPerRequest(): void
    {
        foreach ([[null, 6.0, 10.0], [30.0, 6.0, 30.0], [2.0, 2.0, 2.0]] as [$timeout, $refresh, $other]) {
            $issuer = new FakeIssuer();
            $client = $this->client($issuer, timeout: $timeout);
            $client->refreshToken('rt-1');
            $client->revokeToken('rt-2');
            [$sent, $revoked] = array_slice($issuer->requests, -2);
            self::assertSame($refresh, $sent['timeout']);
            self::assertSame($other, $revoked['timeout']);
        }
    }

    public function testADiscoveryFailureOfARefreshMeansNothingWasSent(): void
    {
        $issuer = new FakeIssuer();
        $issuer->up = false;
        self::assertInstanceOf(DiscoveryException::class, self::failure(fn () => $this->client($issuer)->refreshToken('rt-1')));
        self::assertSame(0, $issuer->count(FakeIssuer::TOKEN_URL));
    }

    public function testASecondFiberRefreshingTheSameTokenSendsNothing(): void
    {
        $issuer = new FakeIssuer(static function (array $form): Response {
            \Fiber::suspend();
            return FakeIssuer::tokens($form['refresh_token'] . '-next');
        });
        $client = $this->client($issuer);
        $first = new \Fiber(static fn () => $client->refreshToken('rt-1'));
        $first->start();
        $e = self::failure(static fn () => $client->refreshToken('rt-1'));
        self::assertSame('config/unsupported_operation', $e->errorCode);
        self::assertSame(1, $issuer->count(FakeIssuer::TOKEN_URL));
        $other = new \Fiber(static fn () => $client->refreshToken('rt-other')); // another token is not held up
        $other->start();
        $first->resume();
        $other->resume();
        self::assertSame(['rt-1-next', 'rt-other-next'], [$first->getReturn()->refreshToken, $other->getReturn()->refreshToken]);
        $again = new \Fiber(static fn () => $client->refreshToken('rt-1-next'));
        $again->start();
        self::assertSame(3, $issuer->count(FakeIssuer::TOKEN_URL));
    }

    // ── dropped answers ──────────────────────────────────────────────────────────────────────────────────────────

    public function testADroppedCodeExchangeRevokesBothTokensAndLogsNeither(): void
    {
        $issuer = new FakeIssuer(static fn (): Response => FakeIssuer::tokens('rt-secret', ['id_token' => 'not.a.jwt']));
        $issuer->revocationStatus = null;
        $e = self::failure(fn () => $this->client($issuer)->exchangeCode('code', 'verifier', 'https://app.test/cb', 'nonce'));
        self::assertSame('token/malformed', $e->errorCode);
        $revoked = array_values(array_filter($issuer->requests, static fn (array $r): bool => $r['url'] === FakeIssuer::REVOKE_URL));
        self::assertSame(['rt-secret', 'at-secret'], array_map(static fn (array $r): string => $r['form']['token'], $revoked));
        self::assertCount(2, $this->log);
        self::assertStringNotContainsString('secret', implode($this->log));
        self::assertStringContainsString('oauth/network_error', $this->log[0]);
    }

    public function testADroppedRefreshRevokesOnlyItsRefreshToken(): void
    {
        $issuer = new FakeIssuer(static fn (): Response => FakeIssuer::tokens('rt-2', ['expires_in' => '900']));
        self::assertSame('oauth/invalid_token_response', self::failure(fn () => $this->client($issuer)->refreshToken('rt-1'))->errorCode);
        self::assertSame(1, $issuer->count(FakeIssuer::REVOKE_URL));
    }

    public function testALoggerThatThrowsDoesNotChangeTheError(): void
    {
        $issuer = new FakeIssuer(static fn (): Response => FakeIssuer::tokens('rt-2', ['token_type' => 'mac']));
        $issuer->revocationStatus = 500;
        $client = $this->client($issuer, logger: static fn () => throw new \LogicException('logger'));
        self::assertSame('oauth/invalid_token_response', self::failure(static fn () => $client->refreshToken('rt-1'))->errorCode);
    }

    // ── discovery and keys ───────────────────────────────────────────────────────────────────────────────────────

    public function testDiscoveryIsKeptForFiveMinutes(): void
    {
        $clock = new FakeClock(1_800_000_000.0);
        $issuer = new FakeIssuer();
        $client = $this->client($issuer, clock: $clock);
        $client->discover();
        $clock->advance(299);
        $client->discover();
        self::assertCount(2, $issuer->requests);
        $clock->advance(2);
        $client->discover();
        self::assertCount(4, $issuer->requests);
    }

    public function testAFailedDiscoveryAnswersTheNextFiveSeconds(): void
    {
        $clock = new FakeClock(1_800_000_000.0);
        $issuer = new FakeIssuer();
        $issuer->up = false;
        $client = $this->client($issuer, clock: $clock);
        self::failure(static fn () => $client->discover());
        $asked = count($issuer->requests);
        $issuer->up = true;
        self::assertSame('discovery/failed', self::failure(static fn () => $client->discover())->errorCode);
        self::assertCount($asked, $issuer->requests);
        $clock->advance(6);
        self::assertSame(FakeIssuer::ISSUER, $client->discover()['issuer']);
    }

    public function testKeysOutliveAnIssuerThatDoesNotAnswerUntilTheirMaxAge(): void
    {
        $issuer = new FakeIssuer();
        [$verify, $clock] = $this->verifier($issuer);
        $verify();
        self::assertSame(1, $issuer->count(FakeIssuer::JWKS_URL));
        $issuer->up = false;
        $clock->advance(301);
        $verify(); // read again after 5 minutes; the read fails and the keys kept are used
        self::assertSame(2, $issuer->count(FakeIssuer::JWKS_URL));
        self::assertCount(1, $this->log);
        $verify(); // not again within 30 seconds
        self::assertSame(2, $issuer->count(FakeIssuer::JWKS_URL));
        $clock->advance(300); // the fixture's max-age is 600
        $e = self::failure($verify);
        self::assertContains($e->errorCode, ['discovery/failed', 'jwks/fetch_failed']);
    }

    public function testAnUnknownKidReadsTheKeySetAgainAtMostOncePerThirtySeconds(): void
    {
        $issuer = new FakeIssuer();
        $issuer->jwks = static fn (array $jwks): array => ['keys' => [['kty' => 'RSA', 'kid' => 'other']]] + $jwks;
        [$verify, $clock] = $this->verifier($issuer);
        self::assertSame('jwks/no_matching_key', self::failure($verify)->errorCode);
        self::assertSame(1, $issuer->count(FakeIssuer::JWKS_URL));
        $clock->advance(31);
        self::failure($verify);
        self::failure($verify);
        self::assertSame(2, $issuer->count(FakeIssuer::JWKS_URL));
        $clock->advance(31);
        $issuer->up = false;
        self::assertSame('jwks/fetch_failed', self::failure($verify)->errorCode);
        self::assertSame('jwks/fetch_failed', self::failure($verify)->errorCode);
        self::assertSame(3, $issuer->count(FakeIssuer::JWKS_URL));
        $clock->advance(31);
        $issuer->up = true;
        $issuer->jwks = static fn (array $jwks): array => $jwks;
        self::assertFalse($verify()->isM2m);
    }

    public function testAKeyWithAWeakExponentOrModulusMatchesNothing(): void
    {
        $small = openssl_pkey_get_details(openssl_pkey_new(['private_key_bits' => 1024, 'private_key_type' => OPENSSL_KEYTYPE_RSA]));
        $weak = [['e' => 'Aw'], ['e' => 'AQAA'], ['use' => 'enc'], ['alg' => 'RS512'], ['kty' => 'EC'],
            ['n' => rtrim(strtr(base64_encode($small['rsa']['n']), '+/', '-_'), '=')]];
        foreach ($weak as $change) {
            $issuer = new FakeIssuer();
            $issuer->jwks = static fn (array $jwks): array => ['keys' => array_map(static fn (array $key): array => $change + $key, $jwks['keys'])] + $jwks;
            [$verify] = $this->verifier($issuer);
            self::assertSame('jwks/no_matching_key', self::failure($verify)->errorCode, json_encode($change));
        }
    }

    public function testAnEndpointOnAnotherOriginIsRefused(): void
    {
        $issuer = FakeIssuer::ISSUER;
        $fetch = static fn (string $endpoint): \Closure => static fn (string $url): string => str_contains($url, 'jwks')
            ? '{"keys":[{"kid":"k"}]}'
            : json_encode(['issuer' => $issuer, 'authorization_endpoint' => 'https://login.test/authorize', 'token_endpoint' => $endpoint,
                'jwks_uri' => 'https://ISSUER.test:443/jwks', 'response_types_supported' => ['code']]);
        self::assertIsArray(\Rakomi\Discovery::discover($issuer, $fetch('https://issuer.test/token')));
        foreach (['https://other.test/token', 'https://issuer.test:8443/token'] as $endpoint) {
            $e = self::failure(static fn () => \Rakomi\Discovery::discover($issuer, $fetch($endpoint)));
            self::assertSame('discovery/invalid_document', $e->errorCode);
        }
    }

    // ── tokens ───────────────────────────────────────────────────────────────────────────────────────────────────

    /** @return iterable<string, array{int}> */
    public static function modulusSizes(): iterable
    {
        yield '2048' => [2048];
        yield '2050' => [2050];
        yield '3072' => [3072];
    }

    /** At 8n+1 bits the encoded message is one byte shorter than the modulus. */
    public function testPs256AtAModulusOfOneBitMoreThanWholeBytes(): void
    {
        $fixture = json_decode((string) file_get_contents(__DIR__ . '/fixtures/ps256-2049.json'), true);
        $key = \Rakomi\Jwt::signingKey(['kty' => 'RSA', 'kid' => 'k', 'alg' => 'PS256', 'n' => $fixture['n'], 'e' => 'AQAB']);
        self::assertSame(2049, $key['bits']);
        $signature = (string) base64_decode(strtr($fixture['signature'], '-_', '+/'));
        self::assertTrue(\Rakomi\Jwt::verify($key, 'message', $signature));
        self::assertFalse(\Rakomi\Jwt::verify($key, 'Message', $signature));
    }

    /** @dataProvider modulusSizes */
    public function testPs256AcceptsAValidSignatureOnlyAtEveryModulusSize(int $bits): void
    {
        $private = openssl_pkey_new(['private_key_bits' => $bits, 'private_key_type' => OPENSSL_KEYTYPE_RSA]);
        $rsa = openssl_pkey_get_details($private)['rsa'];
        $b64 = static fn (string $bytes): string => rtrim(strtr(base64_encode($bytes), '+/', '-_'), '=');
        $key = \Rakomi\Jwt::signingKey(['kty' => 'RSA', 'kid' => 'k', 'alg' => 'PS256', 'n' => $b64($rsa['n']), 'e' => $b64($rsa['e'])]);
        self::assertSame($bits, $key['bits']);
        $signature = self::signPss('message', $private, $bits);
        self::assertTrue(\Rakomi\Jwt::verify($key, 'message', $signature));
        self::assertFalse(\Rakomi\Jwt::verify($key, 'Message', $signature));
        self::assertFalse(\Rakomi\Jwt::verify($key, 'message', "\x00" . $signature));
        $signature[40] = chr(ord($signature[40]) ^ 1);
        self::assertFalse(\Rakomi\Jwt::verify($key, 'message', $signature));
        self::assertFalse(\Rakomi\Jwt::verify($key, 'message', self::signPss('message', $private, $bits, 20)), 'another salt length');
        self::assertFalse(openssl_error_string(), 'the OpenSSL error queue is left as it was');
    }

    /** EMSA-PSS-ENCODE (RFC 8017, section 9.1.1) and the raw private-key operation. */
    private static function signPss(string $message, \OpenSSLAsymmetricKey $key, int $bits, int $saltLength = 32): string
    {
        $length = intdiv($bits - 1 + 7, 8);
        $salt = random_bytes($saltLength);
        $hash = hash('sha256', str_repeat("\x00", 8) . hash('sha256', $message, true) . $salt, true);
        $db = str_repeat("\x00", $length - $saltLength - 34) . "\x01" . $salt;
        $mask = '';
        for ($i = 0; strlen($mask) < strlen($db); $i++) {
            $mask .= hash('sha256', $hash . pack('N', $i), true);
        }
        $db ^= substr($mask, 0, strlen($db));
        $db[0] = chr(ord($db[0]) & (0xff >> (8 * $length - ($bits - 1))));
        $encoded = str_pad($db . $hash . "\xbc", intdiv($bits + 7, 8), "\x00", STR_PAD_LEFT);
        openssl_private_encrypt($encoded, $signature, $key, OPENSSL_NO_PADDING);
        return $signature;
    }

    public function testATokenWithACriticalHeaderExtensionIsRefused(): void
    {
        $parts = explode('.', self::vector('verify/rs256-mode-a')['input']['token']);
        $header = json_decode(base64_decode(strtr($parts[0], '-_', '+/')), true) + ['crit' => ['x']];
        $parts[0] = rtrim(strtr(base64_encode(json_encode($header)), '+/', '-_'), '=');
        $client = $this->client(new FakeIssuer());
        self::assertSame('token/malformed', self::failure(static fn () => $client->verifyAccessToken(implode('.', $parts), 'https://api.test'))->errorCode);
    }

    public function testATokenThatIsNotStrictBase64UrlIsMalformed(): void
    {
        $token = self::vector('verify/rs256-mode-a')['input']['token'];
        $client = $this->client(new FakeIssuer());
        foreach (['', 'a.b', "$token\n", "$token.x", "$token=", str_replace('.', '. ', $token), 'W10.W10.', "\xff.e30.e30"] as $bad) {
            $e = self::failure(static fn () => $client->verifyAccessToken($bad, 'https://api.test'));
            self::assertInstanceOf(TokenException::class, $e);
            self::assertSame('token/malformed', $e->errorCode);
        }
    }

    public function testAnEmptyPinIsRefusedInsteadOfIgnored(): void
    {
        $client = $this->client(new FakeIssuer());
        foreach ([['audience' => ''], ['audience' => 'a', 'requiredTenantId' => ''], ['audience' => 'a', 'requiredClientId' => '']] as $pins) {
            self::assertSame('config/invalid_option', self::failure(static fn () => $client->verifyAccessToken('x', ...$pins))->errorCode);
        }
    }

    // ── callback and options ─────────────────────────────────────────────────────────────────────────────────────

    public function testARepeatedOrMalformedCallbackParameterIsRefused(): void
    {
        $client = $this->client(new FakeIssuer());
        $iss = urlencode(FakeIssuer::ISSUER);
        self::assertSame('c 1', $client->validateCallback("?state=s&iss=$iss&code=c+1&x=1&x=2", 's'));
        foreach (["state=s&state=s&iss=$iss&code=c", "state=s&iss=$iss&iss=$iss&code=c", "state=s&iss=$iss&code=c&code=d", "state=s&code=\xc5\x82"] as $query) {
            self::assertSame('oauth/invalid_request', self::failure(static fn () => $client->validateCallback($query, 's'))->errorCode);
        }
    }

    public function testACallbackWithoutASignInOrWithAnArrayIsAMismatch(): void
    {
        $client = $this->client(new FakeIssuer());
        foreach ([[['state' => ''], ''], [['state' => 's'], null], [['state' => ['s']], 's'], [[], 's']] as [$query, $expected]) {
            self::assertSame('state/mismatch', self::failure(static fn () => $client->validateCallback($query, $expected))->errorCode);
        }
    }

    public function testACodeExchangeWithoutANonceSendsNothing(): void
    {
        $issuer = new FakeIssuer();
        foreach ([null, ''] as $nonce) {
            $e = self::failure(fn () => $this->client($issuer)->exchangeCode('c', 'v', 'https://app.test/cb', $nonce));
            self::assertSame('config/missing_nonce', $e->errorCode);
        }
        self::assertSame([], $issuer->requests);
    }

    public function testAuthorizationRequestsAreFreshEveryTime(): void
    {
        $client = $this->client(new FakeIssuer());
        $a = $client->buildAuthorizationRequest('https://app.test/cb');
        $b = $client->buildAuthorizationRequest('https://app.test/cb');
        self::assertCount(6, array_unique([$a->state, $a->nonce, $a->codeVerifier, $b->state, $b->nonce, $b->codeVerifier]));
    }

    public function testOptionsAreCheckedWhenTheClientIsBuilt(): void
    {
        $issuer = new FakeIssuer();
        foreach ([['issuer' => ''], ['issuer' => " \n"], ['issuer' => null]] as $options) {
            self::assertSame('config/missing_issuer', self::failure(fn () => $this->client($issuer, ...$options))->errorCode);
        }
        foreach ([['clientId' => ''], ['clientSecret' => ''], ['timeout' => 0.0], ['timeout' => INF], ['timeout' => NAN]] as $options) {
            $e = self::failure(fn () => $this->client($issuer, ...$options));
            self::assertInstanceOf(ConfigurationException::class, $e);
            self::assertSame('config/invalid_option', $e->errorCode);
        }
        foreach ([[-1.0, 0.0], [500.0, 120.0], [NAN, 30.0], [45.5, 45.5]] as [$given, $kept]) {
            self::assertSame($kept, $this->client($issuer, clockTolerance: $given)->clockTolerance);
        }
        self::assertSame([], $issuer->requests);
    }

    // ── what is shown ────────────────────────────────────────────────────────────────────────────────────────────

    public function testDumpsShowNoSecret(): void
    {
        $issuer = new FakeIssuer(static fn (): Response => FakeIssuer::tokens('rt-secret'));
        $client = $this->client($issuer, transport: $issuer);
        $tokens = $client->refreshToken('rt-1');
        $request = $client->buildAuthorizationRequest('https://app.test/cb');
        $logout = $client->buildEndSessionUrl(idTokenHint: 'id-secret');
        $shown = print_r([$client, $tokens, $request, $logout, FakeIssuer::tokens('rt-secret')], true);
        ob_start();
        var_dump($client, $tokens);
        $shown .= ob_get_clean();
        self::assertStringNotContainsString('secret', str_replace(['client_secret_basic'], '', $shown));
        self::assertStringNotContainsString($request->codeVerifier, $shown);
    }

    public function testAnErrorKeepsNeitherTheTransportsExceptionNorASecretInItsTrace(): void
    {
        if (PHP_VERSION_ID < 80200) {
            self::markTestSkipped('PHP hides the arguments marked as sensitive from 8.2.');
        }
        self::assertSame('0', (string) (int) ini_get('zend.exception_ignore_args'), 'traces hold arguments in this run');
        $issuer = new FakeIssuer(static fn (array $form): Response => throw new \RuntimeException('sent ' . json_encode($form)));
        $client = $this->client($issuer);
        $calls = [
            static fn () => $client->refreshToken('rt-secret-value'),
            static fn () => $client->exchangeCode('code-secret-value', 'verifier-secret-value', 'https://app.test/cb', 'nonce-secret-value'),
            static fn () => $client->verifyAccessToken('token.secret.value', 'https://api.test'),
            static fn () => $client->validateCallback('state=state-secret-value', 'other-secret-value'),
        ];
        foreach ($calls as $call) {
            $e = self::failure($call);
            self::assertNull($e->getPrevious());
            $own = array_filter($e->getTrace(), static fn (array $frame): bool => str_starts_with($frame['class'] ?? '', 'Rakomi\\')
                && !str_starts_with($frame['class'], 'Rakomi\\Tests\\'));
            self::assertNotSame([], $own);
            self::assertStringNotContainsString('secret', print_r(array_column($own, 'args'), true) . $e->getMessage());
        }
    }
}
