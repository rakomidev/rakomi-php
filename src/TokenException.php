<?php

declare(strict_types=1);

namespace Rakomi;

/** A token failed verification ("token/…", "jwks/…" or "auth/environment_mismatch"). */
final class TokenException extends RakomiException
{
    protected const DEFAULT_CODE = 'token/malformed';
}
