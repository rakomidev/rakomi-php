<?php

declare(strict_types=1);

namespace Rakomi;

/**
 * The result of Client::buildAuthorizationRequest(). Redirect the browser to $url; keep $state, $nonce and
 * $codeVerifier in the user's session until the callback.
 */
final class AuthorizationRequest
{
    public function __construct(
        public readonly string $url,
        #[\SensitiveParameter] public readonly string $state,
        #[\SensitiveParameter] public readonly string $nonce,
        #[\SensitiveParameter] public readonly string $codeVerifier,
    ) {
    }

    /** @return array<string, mixed> */
    public function __debugInfo(): array
    {
        return ['url' => $this->url, 'codeVerifier' => '[hidden]'];
    }
}
