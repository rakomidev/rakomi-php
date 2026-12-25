<?php

declare(strict_types=1);

namespace Rakomi;

/**
 * The tokens of a code exchange or a refresh. $idTokenClaims holds the claims of the verified ID token when the answer
 * had one. Store $refreshToken before you use $accessToken.
 */
final class TokenSet
{
    /** @param array<string, mixed>|null $idTokenClaims */
    public function __construct(
        #[\SensitiveParameter] public readonly string $accessToken,
        public readonly string $tokenType,
        public readonly ?int $expiresIn = null,
        #[\SensitiveParameter] public readonly ?string $refreshToken = null,
        #[\SensitiveParameter] public readonly ?string $idToken = null,
        public readonly ?string $scope = null,
        #[\SensitiveParameter] public readonly ?array $idTokenClaims = null,
    ) {
    }

    /** @return array<string, mixed> A dump shows no token. */
    public function __debugInfo(): array
    {
        return [
            'tokenType' => $this->tokenType,
            'expiresIn' => $this->expiresIn,
            'scope' => $this->scope,
            'refreshToken' => $this->refreshToken === null ? null : '[present]',
        ];
    }
}
