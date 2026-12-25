<?php

declare(strict_types=1);

namespace Rakomi\Tests\Support;

/** A clock the test moves. */
final class FakeClock
{
    public function __construct(public float $now)
    {
    }

    public function __invoke(): float
    {
        return $this->now;
    }

    public function advance(float $seconds): void
    {
        $this->now += $seconds;
    }
}
