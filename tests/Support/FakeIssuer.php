<?php

declare(strict_types=1);

namespace Rakomi\Tests\Support;

use Rakomi\Response;
use Rakomi\Transport;

/**
 * Serves the discovery fixture of the conformance vectors, answers the token endpoint with $token (a closure of the form
 * and the timeout) and the revocation endpoint with $revocationStatus (null: no answer arrives), and records requests.
 */
final class FakeIssuer implements Transport
{
    public const ISSUER = 'https://issuer.test/t/tn_test';
    public const TOKEN_URL = self::ISSUER . '/oauth/token';
    public const REVOKE_URL = self::ISSUER . '/oauth/revoke';
    public const JWKS_URL = self::ISSUER . '/.well-known/jwks.json';

    /** @var list<array{method: string, url: string, form: array<string, string>, headers: array<string, string>, timeout: float}> */
    public array $requests = [];
    public ?int $revocationStatus = 200;
    /** False: no discovery document or key set can be read. */
    public bool $up = true;
    /** @var \Closure(array<string, mixed>): array<string, mixed> Changes the key set served. */
    public \Closure $jwks;
    /** @var \Closure(array<string, string>, float): Response */
    public \Closure $token;

    public function __construct(?\Closure $token = null)
    {
        $this->jwks = static fn (array $jwks): array => $jwks;
        $this->token = $token ?? static fn (): Response => self::tokens('rt-2');
    }

    public static function tokens(?string $refreshToken, array $more = []): Response
    {
        return self::json(200, $more + ['access_token' => 'at-secret', 'token_type' => 'Bearer', 'expires_in' => 900]
            + ($refreshToken === null ? [] : ['refresh_token' => $refreshToken]));
    }

    public static function json(int $status, array $body, array $headers = []): Response
    {
        return new Response($status, $headers, json_encode((object) $body, JSON_THROW_ON_ERROR));
    }

    public function count(string $url): int
    {
        return count(array_filter($this->requests, static fn (array $r): bool => $r['url'] === $url));
    }

    public function send(string $method, string $url, array $headers, ?string $body, float $timeout): Response
    {
        parse_str((string) $body, $form);
        $this->requests[] = compact('method', 'url', 'form', 'headers', 'timeout');
        if ($method === 'POST') {
            if ($url === self::TOKEN_URL) {
                return ($this->token)($form, $timeout);
            }
            return $this->revocationStatus === null
                ? throw new \RuntimeException('no answer for ' . $body)
                : self::json($this->revocationStatus, []);
        }
        if (!$this->up) {
            throw new \RuntimeException('down');
        }
        $fixture = json_decode((string) file_get_contents(__DIR__ . '/../../conformance/v1/discovery/fixtures/full.json'), true);
        foreach ($fixture['exchanges'] as $exchange) {
            if ($exchange['request']['url'] === $url) {
                $answer = $exchange['response'];
                $content = $url === self::JWKS_URL ? ($this->jwks)($answer['body']) : $answer['body'];
                return self::json($answer['status'], $content, array_change_key_case($answer['headers']));
            }
        }
        return self::json(404, []);
    }
}
