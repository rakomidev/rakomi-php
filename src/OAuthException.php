<?php

declare(strict_types=1);

namespace Rakomi;

/** The authorization server refused a request, sent an answer that cannot be used, or did not answer ("oauth/…"). */
final class OAuthException extends RakomiException
{
    protected const DEFAULT_CODE = 'oauth/server_error';
}
