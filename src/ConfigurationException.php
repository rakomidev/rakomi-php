<?php

declare(strict_types=1);

namespace Rakomi;

/** A missing or invalid option ("config/…"), raised before the request it concerns is sent. */
final class ConfigurationException extends RakomiException
{
    protected const DEFAULT_CODE = 'config/invalid_option';
}
