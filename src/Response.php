<?php

declare(strict_types=1);

namespace Rakomi;

/** One HTTP answer. Header names are in lower case. */
final class Response
{
    /** @param array<string, string> $headers */
    public function __construct(
        public readonly int $status,
        public readonly array $headers,
        #[\SensitiveParameter] public readonly string $body,
    ) {
    }

    /** @return array<string, mixed> The body may hold tokens, so a dump shows its length only. */
    public function __debugInfo(): array
    {
        return ['status' => $this->status, 'headers' => $this->headers, 'body' => '[' . strlen($this->body) . ' bytes]'];
    }
}
