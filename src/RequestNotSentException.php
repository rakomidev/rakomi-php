<?php

declare(strict_types=1);

namespace Rakomi;

/**
 * Thrown by a Transport when the request was certainly not sent: the name was not found, or the connection or the TLS
 * handshake failed. A refresh token is then still good. Any other exception means that an answer may have been lost.
 */
final class RequestNotSentException extends \RuntimeException
{
}
