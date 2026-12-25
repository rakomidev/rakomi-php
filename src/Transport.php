<?php

declare(strict_types=1);

namespace Rakomi;

/**
 * Sends the requests of a Client. The built-in one is CurlTransport. One of your own:
 *
 * - verifies TLS certificates;
 * - does not follow redirects (a followed one would send a code, a client secret or a token to another host);
 * - never sends a request again on its own;
 * - ends the whole request (name lookup, connect, TLS, headers and body) within $timeout seconds;
 * - throws RequestNotSentException only when the request was certainly not sent, and any other exception when no
 *   answer arrived.
 */
interface Transport
{
    /**
     * @param string $method "GET" or "POST"
     * @param array<string, string> $headers
     * @throws RequestNotSentException
     * @throws \Throwable
     */
    public function send(string $method, string $url, array $headers, ?string $body, float $timeout): Response;
}
