<?php

declare(strict_types=1);

namespace Rakomi;

/** The state returned to the redirect URI is not the one stored for this sign-in ("state/mismatch"). */
final class StateMismatchException extends RakomiException
{
    protected const DEFAULT_CODE = 'state/mismatch';
}
