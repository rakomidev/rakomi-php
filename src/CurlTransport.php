<?php

declare(strict_types=1);

namespace Rakomi;

/**
 * The built-in transport of Client, on cURL: certificates verified, redirects never followed, https only (plain http
 * only for localhost, 127.0.0.1 or [::1]), at most 5 seconds to connect and a body of at most 1 MiB. Every request
 * uses a connection of its own, so cURL never sends one again.
 */
final class CurlTransport implements Transport
{
    public const CONNECT_TIMEOUT_SECONDS = 5.0;

    public function send(
        string $method,
        #[\SensitiveParameter] string $url,
        #[\SensitiveParameter] array $headers,
        #[\SensitiveParameter] ?string $body,
        float $timeout,
    ): Response {
        $https = stripos($url, 'https://') === 0;
        if (!$https && preg_match('~^http://(localhost|127\.0\.0\.1|\[::1\])(:[0-9]+)?([/?]|$)~i', $url) !== 1) {
            throw new RequestNotSentException('Refusing a URL that is not https.');
        }
        $milliseconds = (int) ceil($timeout * 1000);
        if ($milliseconds < 1) {
            throw new RequestNotSentException('The time was up before the request was sent.');
        }
        $ch = curl_init($url);
        if ($ch === false) {
            throw new RequestNotSentException('Could not initialise the HTTP client.');
        }
        $lines = ['Expect:'];
        foreach ($headers as $name => $value) {
            $lines[] = "$name: $value";
        }
        $answer = '';
        $tooLarge = false;
        $received = [];
        $options = [
            CURLOPT_CUSTOMREQUEST => $method,
            CURLOPT_FOLLOWLOCATION => false,
            CURLOPT_MAXREDIRS => 0,
            CURLOPT_FRESH_CONNECT => true,
            CURLOPT_FORBID_REUSE => true,
            CURLOPT_HTTP_VERSION => CURL_HTTP_VERSION_1_1,
            CURLOPT_NOSIGNAL => true,
            CURLOPT_CONNECTTIMEOUT_MS => min($milliseconds, (int) (self::CONNECT_TIMEOUT_SECONDS * 1000)),
            CURLOPT_TIMEOUT_MS => $milliseconds,
            CURLOPT_PROTOCOLS => $https ? CURLPROTO_HTTPS : CURLPROTO_HTTP,
            CURLOPT_SSL_VERIFYPEER => true,
            CURLOPT_SSL_VERIFYHOST => 2,
            CURLOPT_HTTPHEADER => $lines,
            CURLOPT_SUPPRESS_CONNECT_HEADERS => true,
            CURLOPT_MAXFILESIZE => Discovery::MAX_BODY_BYTES,
            CURLOPT_HEADERFUNCTION => static function ($handle, string $line) use (&$received): int {
                if (str_starts_with($line, 'HTTP/')) {
                    $received = []; // the final answer after an interim one
                } elseif (str_contains($line, ':')) {
                    [$name, $value] = explode(':', $line, 2);
                    $name = strtolower(trim($name));
                    $value = trim($value);
                    $received[$name] = isset($received[$name]) ? $received[$name] . ', ' . $value : $value;
                }
                return strlen($line);
            },
            CURLOPT_WRITEFUNCTION => static function ($handle, string $chunk) use (&$answer, &$tooLarge): int {
                $written = Discovery::appendChunk($answer, $chunk);
                $tooLarge = $written !== strlen($chunk);
                return $written;
            },
        ];
        if ($body !== null) {
            $options[CURLOPT_POSTFIELDS] = $body;
        }
        curl_setopt_array($ch, $options);
        $ok = curl_exec($ch);
        $errno = curl_errno($ch);
        $status = (int) curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
        // Not sent: no connection was ready (for https the TLS handshake included) and no byte of the request left.
        $ready = curl_getinfo($ch, $https ? CURLINFO_APPCONNECT_TIME : CURLINFO_CONNECT_TIME);
        $sent = curl_getinfo($ch, CURLINFO_REQUEST_SIZE);
        unset($ch);

        if ($ok === false || $errno !== 0 || $tooLarge) {
            // The text is fixed: it never names the URL, a header or the body.
            if ($ready <= 0 && $sent <= 0) {
                throw new RequestNotSentException("The connection failed (cURL error $errno).");
            }
            throw new \RuntimeException(
                $tooLarge || $errno === CURLE_FILESIZE_EXCEEDED ? 'The response is too large.' : "No answer arrived (cURL error $errno)."
            );
        }
        return new Response($status, $received, $answer);
    }
}
