<?php

declare(strict_types=1);

namespace Rakomi;

/**
 * A verified access token. $clientId is the client it was issued to (`client_id`, else `azp`). $userId is `sub` for a
 * user token and null for a machine-to-machine token ($isM2m), whose `sub` names the client. $isAnonymous is true for a
 * guest, who has no email until the account is claimed.
 */
final class VerifiedAccessToken
{
    /** @param array<string, mixed> $claims The token's payload. */
    public function __construct(
        #[\SensitiveParameter] public readonly array $claims,
        public readonly ?string $clientId,
        public readonly ?string $userId,
        public readonly bool $isM2m,
        public readonly bool $isAnonymous,
    ) {
    }

    /** @return array<string, mixed> */
    public function __debugInfo(): array
    {
        return ['clientId' => $this->clientId, 'userId' => $this->userId, 'isM2m' => $this->isM2m, 'isAnonymous' => $this->isAnonymous];
    }
}
