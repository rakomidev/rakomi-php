<?php

declare(strict_types=1);

namespace Rakomi;

/**
 * The result of Client::buildEndSessionUrl(): redirect the browser to $url and compare $state with the one returned to
 * the post-logout redirect URI.
 */
final class EndSessionRequest
{
    public function __construct(#[\SensitiveParameter] public readonly string $url, public readonly string $state)
    {
    }

    /** @return array<string, mixed> The URL may carry an ID token, so a dump leaves its query out. */
    public function __debugInfo(): array
    {
        return ['url' => strstr($this->url, '?', true) . '?…', 'state' => $this->state];
    }
}
