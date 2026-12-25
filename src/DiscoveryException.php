<?php

declare(strict_types=1);

namespace Rakomi;

/**
 * Raised when discovery or JWKS retrieval fails or returns an untrustworthy document ("discovery/…"; from
 * Discovery::discover() also "config/…" for an issuer or a timeout that cannot be used).
 */
final class DiscoveryException extends RakomiException
{
    protected const DEFAULT_CODE = 'discovery/failed';

    /** @param int $code The HTTP status of the answer, or 0; a fetcher of your own throws 404 for "not found". */
    public function __construct(
        string $message = '',
        int $code = 0,
        ?\Throwable $previous = null,
        ?string $errorCode = null,
    ) {
        parent::__construct($message, $errorCode, $code >= 100 && $code <= 999 ? $code : null, previous: $previous);
        $this->code = $code;
    }
}
