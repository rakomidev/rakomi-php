<?php

declare(strict_types=1);

namespace Rakomi\Tests\Support;

use Psr\SimpleCache\CacheInterface;

/** A cache shared by the clients of a test. It never drops an entry by itself, so the client's own limits are what counts. */
final class ArrayCache implements CacheInterface
{
    /** @var array<string, mixed> */
    public array $entries = [];
    /** @var array<string, int> The seconds each entry was stored for. */
    public array $ttl = [];
    public bool $broken = false;

    /** The decoded entry that has the member $name. */
    public function entryWith(string $name): array
    {
        foreach ($this->entries as $key => $text) {
            $entry = json_decode($text, true);
            if (array_key_exists($name, $entry)) {
                return [$key, $entry];
            }
        }
        throw new \LogicException("No entry has $name.");
    }

    /** @param \Closure(array<string, mixed>): array<string, mixed> $change Changes every entry. */
    public function change(\Closure $change): void
    {
        foreach ($this->entries as $key => $text) {
            $this->entries[$key] = json_encode($change(json_decode($text, true)), JSON_THROW_ON_ERROR);
        }
    }

    public function get(string $key, mixed $default = null): mixed
    {
        $this->use($key);
        return $this->entries[$key] ?? $default;
    }

    public function set(string $key, mixed $value, null|int|\DateInterval $ttl = null): bool
    {
        $this->use($key);
        $this->entries[$key] = $value;
        $this->ttl[$key] = $ttl;
        return true;
    }

    public function delete(string $key): bool
    {
        unset($this->entries[$key]);
        return true;
    }

    public function clear(): bool
    {
        $this->entries = [];
        return true;
    }

    public function getMultiple(iterable $keys, mixed $default = null): iterable
    {
        throw new \LogicException('not used');
    }

    public function setMultiple(iterable $values, null|int|\DateInterval $ttl = null): bool
    {
        throw new \LogicException('not used');
    }

    public function deleteMultiple(iterable $keys): bool
    {
        throw new \LogicException('not used');
    }

    public function has(string $key): bool
    {
        throw new \LogicException('not used');
    }

    /** PSR-16: every cache takes keys of up to 64 of these characters. */
    private function use(string $key): void
    {
        if (preg_match('/^[A-Za-z0-9_.]{1,64}$/D', $key) !== 1) {
            throw new \LogicException("Not a portable key: $key");
        }
        if ($this->broken) {
            throw new \RuntimeException('redis://user:cache-password@cache.test');
        }
    }
}
