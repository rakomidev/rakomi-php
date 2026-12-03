<?php

declare(strict_types=1);

namespace Rakomi;

/**
 * @internal A discovery document that could not be fetched or read; discovery moves on to the next URL.
 */
final class UnreadableDocument extends DiscoveryException
{
}
