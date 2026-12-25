<?php

declare(strict_types=1);

namespace Rakomi;

/**
 * The outcome of a refresh is unknown ("auth/refresh_outcome_unknown"): the server may have rotated the refresh token
 * and its answer was lost. End the session and sign the user in again; never present that refresh token again.
 */
final class RefreshOutcomeUnknownException extends RakomiException
{
    protected const DEFAULT_CODE = 'auth/refresh_outcome_unknown';
}
