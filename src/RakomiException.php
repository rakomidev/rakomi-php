<?php

declare(strict_types=1);

namespace Rakomi;

/**
 * Every failure of this library. $errorCode is stable and is what your code compares: "namespace/name", for example
 * "config/missing_issuer", "oauth/invalid_grant" or "token/expired". The message never holds a client secret, an
 * authorization code, a PKCE verifier or a token.
 *
 * When the authorization server answered, the exception also carries $status (the HTTP status, getCode() as well),
 * $error and $errorDescription (RFC 6749 section 5.2), $requestId (the X-Request-Id header, or request_id in the body)
 * and $retryAfterSeconds (the Retry-After header, at most 120).
 */
class RakomiException extends \RuntimeException
{
    protected const DEFAULT_CODE = 'rakomi/error';

    public readonly string $errorCode;

    public function __construct(
        string $message = '',
        ?string $errorCode = null,
        public readonly ?int $status = null,
        public readonly ?string $error = null,
        public readonly ?string $errorDescription = null,
        public readonly ?string $requestId = null,
        public readonly ?int $retryAfterSeconds = null,
        ?\Throwable $previous = null,
    ) {
        parent::__construct($message, $status ?? 0, $previous);
        $this->errorCode = $errorCode ?? static::DEFAULT_CODE;
    }
}
