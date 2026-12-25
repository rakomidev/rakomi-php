<?php

declare(strict_types=1);

namespace Rakomi;

use Psr\SimpleCache\CacheInterface;

/**
 * @internal What a client keeps of its issuer in the application's cache, for other PHP processes: the metadata, the key
 * set, and the time the key set was last asked for. All of it is public; no token or secret is ever stored.
 *
 * An entry is text from outside this process: it is used only when it names exactly this issuer, its time is not in the
 * future, and its documents pass every check a fetched one passes. Any other entry counts as absent, and the issuer is
 * asked. A cache that throws counts as empty.
 */
final class IssuerCache
{
    /** Raised when the form of an entry changes: older entries are then no longer found. */
    private const VERSION = 1;

    private bool $warned = false;

    /**
     * @param \Closure(): (int|float) $clock
     * @param \Closure(string): void $warn
     */
    public function __construct(
        private readonly CacheInterface $cache,
        private readonly string $issuer,
        private readonly \Closure $clock,
        private readonly \Closure $warn,
    ) {
    }

    /**
     * @return array{config: array<string, mixed>, maxAge: int|null, at: array{float, float}}|null
     */
    public function metadata(): ?array
    {
        return $this->entry('metadata', fn (array $entry): array => [
            'config' => Discovery::check(
                $this->issuer,
                self::text($entry, 'metadata'),
                ($entry['openid'] ?? null) === true,
                self::text($entry, 'jwks'),
            ),
            'maxAge' => self::maxAge($entry),
        ]);
    }

    /** @param array{metadata: string, openid: bool, jwks: string} $source */
    public function keepMetadata(array $source, ?int $maxAge, int $ttl): void
    {
        $this->store('metadata', $source + ['maxAge' => $maxAge], $ttl);
    }

    /**
     * @return array{jwks: array<string, mixed>, maxAge: int|null, uri: string, at: array{float, float}}|null
     */
    public function keySet(): ?array
    {
        return $this->entry('keys', fn (array $entry): array => [
            'jwks' => Discovery::checkKeySet($this->issuer, self::text($entry, 'uri'), self::text($entry, 'jwks')),
            'maxAge' => self::maxAge($entry),
            'uri' => self::text($entry, 'uri'),
        ]);
    }

    public function keepKeySet(string $jwks, ?int $maxAge, string $uri, int $ttl): void
    {
        $this->store('keys', ['jwks' => $jwks, 'maxAge' => $maxAge, 'uri' => $uri], $ttl);
    }

    /** @return array{float, float}|null When a process last started to read the key set again. */
    public function keysAskedAt(): ?array
    {
        return $this->entry('asked', static fn (): array => [])['at'] ?? null;
    }

    public function keepKeysAsked(int $ttl): void
    {
        $this->store('asked', [], $ttl);
    }

    /**
     * @param \Closure(array<string, mixed>): array<string, mixed> $read Throws when the entry cannot be used.
     * @return array<string, mixed>|null What $read returns, and under `at` when the entry was stored.
     */
    private function entry(string $kind, \Closure $read): ?array
    {
        try {
            $text = $this->cache->get($this->key($kind));
        } catch (\Throwable $e) {
            $this->warnOnce('the cache could not be read (' . get_debug_type($e) . ')');
            return null;
        }
        if ($text === null) {
            return null;
        }
        try {
            if (!is_string($text)) {
                throw new \UnexpectedValueException();
            }
            $entry = json_decode($text, true, 4, JSON_THROW_ON_ERROR);
            if (!is_array($entry) || ($entry['issuer'] ?? null) !== $this->issuer || !is_int($entry['at'] ?? null)) {
                throw new \UnexpectedValueException();
            }
            $at = $entry['at'] / 1000;
            $age = ($this->clock)() - $at;
            if ($age < 0) {
                throw new \UnexpectedValueException();
            }
            return $read($entry) + ['at' => [hrtime(true) / 1e9 - $age, (float) $at]];
        } catch (DiscoveryException | UnreadableDocument | \JsonException | \UnexpectedValueException) {
            $this->warnOnce('a cache entry was refused; the issuer is asked instead');
            return null;
        }
    }

    /** @param array<string, mixed> $entry */
    private function store(string $kind, array $entry, int $ttl): void
    {
        if ($ttl <= 0) {
            return;
        }
        try {
            // Whole milliseconds, rounded down: an entry is never from the future for the process that stored it.
            $entry += ['issuer' => $this->issuer, 'at' => (int) floor(($this->clock)() * 1000)];
            $this->cache->set($this->key($kind), json_encode($entry, JSON_THROW_ON_ERROR), $ttl);
        } catch (\Throwable $e) {
            $this->warnOnce('the cache could not be written (' . get_debug_type($e) . ')');
        }
    }

    /**
     * PSR-16 promises 64 characters of A-Z, a-z, 0-9, "_" and ".", so the key holds a digest of the whole issuer; the
     * entry holds the issuer itself, compared when it is read.
     */
    private function key(string $kind): string
    {
        return 'rakomi.' . hash('sha224', self::VERSION . "\n$kind\n" . $this->issuer);
    }

    /** @param array<string, mixed> $entry */
    private static function text(array $entry, string $name): string
    {
        return is_string($entry[$name] ?? null) ? $entry[$name] : throw new \UnexpectedValueException();
    }

    /** @param array<string, mixed> $entry */
    private static function maxAge(array $entry): ?int
    {
        $maxAge = $entry['maxAge'] ?? null;
        return $maxAge === null || (is_int($maxAge) && $maxAge >= 0) ? $maxAge : throw new \UnexpectedValueException();
    }

    private function warnOnce(string $message): void
    {
        if (!$this->warned) {
            $this->warned = true;
            ($this->warn)($message);
        }
    }
}
