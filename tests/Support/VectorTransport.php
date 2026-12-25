<?php

declare(strict_types=1);

namespace Rakomi\Tests\Support;

use Rakomi\RequestNotSentException;
use Rakomi\Response;
use Rakomi\Transport;

/**
 * Answers from a conformance vector: the requests of its discovery fixture any number of times, every other request
 * with the next scripted exchange after checking it.
 */
final class VectorTransport implements Transport
{
    /** @var list<string> */
    public array $failures = [];

    /**
     * @param list<array<string, mixed>> $fixture
     * @param list<array<string, mixed>> $exchanges
     */
    public function __construct(private array $fixture, private array $exchanges, private FakeClock $clock)
    {
    }

    /** @return list<string> */
    public function leftover(): array
    {
        return array_map(static fn (array $e): string => $e['request']['url'], $this->exchanges);
    }

    public function send(string $method, string $url, array $headers, ?string $body, float $timeout): Response
    {
        foreach ($this->fixture as $served) {
            if ($served['request']['method'] === $method && $served['request']['url'] === $url) {
                return $this->answer($served['response']);
            }
        }
        $exchange = array_shift($this->exchanges) ?? $this->failWith("unexpected request $method $url");
        $this->check($exchange['request'], $method, $url, $headers, (string) $body);
        return $this->answer($exchange['response']);
    }

    private function failWith(string $message): never
    {
        $this->failures[] = $message;
        throw new \RuntimeException("conformance transport: $message");
    }

    /**
     * @param array<string, mixed> $expected
     * @param array<string, string> $headers
     */
    private function check(array $expected, string $method, string $url, array $headers, string $body): void
    {
        if ($expected['method'] !== $method || $expected['url'] !== $url) {
            $this->failWith("expected {$expected['method']} {$expected['url']}, got $method $url");
        }
        $sent = array_change_key_case($headers);
        foreach ($expected['headers'] ?? [] as $name => $value) {
            if (($sent[strtolower($name)] ?? null) !== $value) {
                $this->failWith("header $name differs");
            }
        }
        foreach ($expected['headers_absent'] ?? [] as $name) {
            if (array_key_exists(strtolower($name), $sent)) {
                $this->failWith("header $name must be absent");
            }
        }
        $form = [];
        foreach ($body === '' ? [] : explode('&', $body) as $pair) {
            [$name, $value] = array_map('urldecode', explode('=', $pair, 2) + [1 => '']);
            $form[$name][] = $value;
        }
        foreach ($expected['form'] ?? [] as $name => $value) {
            if (($form[$name] ?? []) !== [$value]) {
                $this->failWith("form $name differs");
            }
        }
        foreach ($expected['form_absent'] ?? [] as $name) {
            if (isset($form[$name])) {
                $this->failWith("form $name must be absent");
            }
        }
    }

    /** @param array<string, mixed> $response */
    private function answer(array $response): Response
    {
        $this->clock->advance((float) ($response['delay_seconds'] ?? 0));
        if ($response['not_sent'] ?? false) {
            throw new RequestNotSentException('not sent');
        }
        if ($response['network_error'] ?? false) {
            throw new \RuntimeException('no answer');
        }
        $body = $response['body'] ?? '';
        if (is_array($body)) {
            // {} and [] are both an empty array here; the vectors send objects.
            $body = $body === [] ? '{}' : json_encode($body, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES);
        }
        return new Response($response['status'], array_change_key_case($response['headers'] ?? []), $body);
    }
}
