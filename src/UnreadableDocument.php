<?php

declare(strict_types=1);

namespace Rakomi;

/**
 * @internal A discovery document that could not be fetched or read; discovery moves on to the next URL.
 * It is not a DiscoveryException, so it can never leave discovery by accident: discover() turns it into
 * one when it gives up.
 */
final class UnreadableDocument extends \RuntimeException
{
    public function asDiscoveryException(): DiscoveryException
    {
        return new DiscoveryException($this->getMessage(), $this->getCode(), $this->getPrevious());
    }
}
