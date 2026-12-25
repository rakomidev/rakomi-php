<?php

declare(strict_types=1);

namespace Rakomi\Tests;

use PHPUnit\Framework\TestCase;
use Rakomi\Client;
use Rakomi\RakomiException;
use Rakomi\Tests\Support\FakeClock;
use Rakomi\Tests\Support\VectorTransport;

/**
 * Runs the shared conformance vectors of the Rakomi server-side SDKs (conformance/v1, synced from their source;
 * never edited here) against Rakomi\Client. Every file of the manifest must name an operation this runner knows, or
 * the run fails.
 */
final class ConformanceTest extends TestCase
{
    private const DIR = __DIR__ . '/../conformance/v1/';

    /** The fields of a discovery result the vectors compare. */
    private const DISCOVERY_FIELDS = [
        'issuer', 'authorization_endpoint', 'token_endpoint', 'revocation_endpoint', 'end_session_endpoint', 'jwks_uri',
        'userinfo_endpoint', 'authorization_response_iss_parameter_supported', 'code_challenge_methods_supported',
    ];

    /** @return array<string, mixed> */
    private static function read(string $path): array
    {
        return json_decode((string) file_get_contents(self::DIR . $path), true, 512, JSON_THROW_ON_ERROR);
    }

    /** @return iterable<string, array{string}> */
    public static function vectors(): iterable
    {
        foreach (self::read('manifest.json')['files'] as $file) {
            yield $file => [$file];
        }
    }

    public function testEveryVectorFileIsInTheManifest(): void
    {
        $listed = self::read('manifest.json')['files'];
        $found = [];
        foreach (glob(self::DIR . '*/*.json') ?: [] as $path) {
            $found[] = basename(dirname($path)) . '/' . basename($path);
        }
        sort($listed);
        sort($found);
        self::assertNotEmpty($listed);
        self::assertSame($listed, $found);
    }

    /** @dataProvider vectors */
    public function testVector(string $file): void
    {
        $vector = self::read($file);
        $clock = new FakeClock((float) $vector['now']);
        $fixture = isset($vector['discovery']) ? self::read($vector['discovery'])['exchanges'] : [];
        $transport = new VectorTransport($fixture, $vector['exchanges'], $clock);
        $config = $vector['config'];
        $expect = $vector['expect'];

        $result = null;
        $error = null;
        try {
            $client = new Client(
                issuer: $config['issuer'],
                clientId: $config['client_id'] ?? null,
                clientSecret: $config['client_secret'] ?? null,
                clientAuthMethod: $config['client_auth_method'] ?? null,
                transport: $transport,
                clock: $clock,
                clockTolerance: $config['clock_tolerance'] ?? Client::DEFAULT_CLOCK_TOLERANCE,
                // Some vectors provoke the warning of a failed revocation on purpose.
                logger: static function (string $message): void {
                },
            );
            $result = self::operate($client, $vector['operation'], $vector['input']);
        } catch (RakomiException $e) {
            $error = $e;
        }

        self::assertSame([], $transport->failures, 'transport');
        self::assertSame([], $transport->leftover(), 'exchanges never requested');
        if (isset($expect['error'])) {
            self::assertNotNull($error, 'expected ' . $expect['error']['code'] . ', got a result');
            self::checkError($expect['error'], $error);
            return;
        }
        self::assertNull($error, 'unexpected ' . $error?->errorCode . ': ' . $error?->getMessage());
        self::checkFields('result', $expect['result'] ?? [], $result, $result);
        if (isset($expect['url'])) {
            self::checkUrl($expect['url'], $result);
        }
    }

    /**
     * @param array<string, mixed> $input
     * @return array<string, mixed>
     */
    private static function operate(Client $client, string $operation, array $input): array
    {
        switch ($operation) {
            case 'new_client':
                return [];
            case 'discover':
                return array_intersect_key($client->discover(), array_flip(self::DISCOVERY_FIELDS));
            case 'build_authorization_request':
                $args = ['redirectUri' => $input['redirect_uri']];
                $args += isset($input['scope']) ? ['scope' => $input['scope']] : [];
                $args += isset($input['extra']) ? ['extra' => $input['extra']] : [];
                $request = $client->buildAuthorizationRequest(...$args);
                return ['url' => $request->url, 'state' => $request->state, 'nonce' => $request->nonce, 'code_verifier' => $request->codeVerifier];
            case 'validate_callback':
                return ['code' => $client->validateCallback($input['query'], $input['expected_state'])];
            case 'exchange_code':
                return self::tokens($client->exchangeCode($input['code'], $input['code_verifier'], $input['redirect_uri'], $input['nonce']));
            case 'refresh_token':
                return self::tokens($client->refreshToken($input['refresh_token'], $input['scope'] ?? null));
            case 'revoke_token':
                $client->revokeToken($input['token'], ...(array_key_exists('token_type_hint', $input) ? [$input['token_type_hint']] : []));
                return [];
            case 'build_end_session_url':
                $request = $client->buildEndSessionUrl(
                    idTokenHint: $input['id_token_hint'] ?? null,
                    postLogoutRedirectUri: $input['post_logout_redirect_uri'] ?? null,
                    state: $input['state'] ?? null,
                    uiLocales: $input['ui_locales'] ?? null,
                );
                self::assertSame([], array_diff(array_keys($input), ['id_token_hint', 'post_logout_redirect_uri', 'state', 'ui_locales']));
                return ['url' => $request->url, 'state' => $request->state];
            case 'verify_access_token':
                self::assertSame([], array_diff(array_keys($input), ['token', 'audience', 'required_tenant_id', 'required_client_id']));
                $token = $client->verifyAccessToken(
                    $input['token'],
                    audience: $input['audience'] ?? null,
                    requiredTenantId: $input['required_tenant_id'] ?? null,
                    requiredClientId: $input['required_client_id'] ?? null,
                );
                return ['claims' => $token->claims, 'client_id' => $token->clientId, 'user_id' => $token->userId, 'is_m2m' => $token->isM2m];
            default:
                self::fail("unknown operation $operation");
        }
    }

    /** @return array<string, mixed> */
    private static function tokens(\Rakomi\TokenSet $tokens): array
    {
        return [
            'access_token' => $tokens->accessToken,
            'token_type' => $tokens->tokenType,
            'expires_in' => $tokens->expiresIn,
            'refresh_token' => $tokens->refreshToken,
            'id_token' => $tokens->idToken,
            'scope' => $tokens->scope,
            'id_token_claims' => $tokens->idTokenClaims,
        ];
    }

    /** @param array<string, mixed> $expected */
    private static function checkError(array $expected, RakomiException $error): void
    {
        $actual = [
            'code' => $error->errorCode,
            'status' => $error->status,
            'error' => $error->error,
            'error_description' => $error->errorDescription,
            'request_id' => $error->requestId,
            'retry_after_seconds' => $error->retryAfterSeconds,
        ];
        foreach ($expected as $field => $value) {
            if ($field === 'message_excludes') {
                // As a string the error holds its trace too; before PHP 8.2 a trace cannot hide an argument.
                $shown = PHP_VERSION_ID >= 80200 ? (string) $error : $error->getMessage();
                foreach ($value as $secret) {
                    self::assertStringNotContainsString($secret, $shown, 'the error quotes a secret');
                }
                continue;
            }
            self::assertSame($value, $actual[$field], $field . ' (' . $error->getMessage() . ')');
        }
    }

    /**
     * @param array<string, mixed> $expected
     * @param array<string, mixed> $result
     */
    private static function checkFields(string $label, array $expected, mixed $actual, array $result): void
    {
        foreach ($expected as $name => $matcher) {
            self::checkValue("$label.$name", $matcher, is_array($actual) ? ($actual[$name] ?? null) : null, $result);
        }
    }

    /** @param array<string, mixed> $result */
    private static function checkValue(string $label, mixed $matcher, mixed $value, array $result): void
    {
        if (!is_array($matcher) || array_is_list($matcher)) {
            self::assertSame($matcher, $value, $label);
            return;
        }
        $kind = (string) array_key_first($matcher);
        if (count($matcher) !== 1 || !str_starts_with($kind, '$')) {
            self::assertIsArray($value, $label);
            self::checkFields($label, $matcher, $value, $result);
            return;
        }
        $argument = $matcher[$kind];
        match ($kind) {
            '$pattern' => self::assertMatchesRegularExpression('~' . str_replace('~', '\~', $argument) . '~', (string) $value, $label),
            '$s256' => self::assertSame(rtrim(strtr(base64_encode(hash('sha256', $result[$argument], true)), '+/', '-_'), '='), $value, $label),
            '$result' => self::assertSame($result[$argument], $value, $label),
            '$absent' => self::assertNull($value, $label),
            default => self::fail("$label: unknown matcher $kind"),
        };
    }

    /**
     * @param array<string, mixed> $expected
     * @param array<string, mixed> $result
     */
    private static function checkUrl(array $expected, array $result): void
    {
        [$base, $query] = explode('?', $result['url'], 2) + [1 => ''];
        self::assertSame($expected['base'], $base, 'url base');
        $names = [];
        $params = [];
        foreach (explode('&', $query) as $pair) {
            [$name, $value] = array_map('urldecode', explode('=', $pair, 2) + [1 => '']);
            $names[] = $name;
            $params += [$name => $value];
        }
        if ($expected['params_exact'] ?? false) {
            $listed = array_keys($expected['params']);
            sort($listed);
            sort($names);
            self::assertSame($listed, $names, 'url parameters');
        }
        foreach ($expected['params'] as $name => $matcher) {
            self::checkValue("url $name", $matcher, $params[$name] ?? null, $result);
        }
    }
}
