<?php

declare(strict_types=1);

namespace Rakomi;

/**
 * @internal The shapes of a redirect URI and a post-logout redirect URI a Rakomi OAuth client can register, checked
 * before a value is put in a URL, so a refused value fails at the call site with its reason instead of on an error page:
 *
 * - https with a host;
 * - http only on 127.0.0.1, [::1] or localhost (RFC 8252, sections 7.3 and 8.3);
 * - a private-use scheme in reverse-DNS form (RFC 8252, section 7.1, e.g. com.example.app:/callback) with a host or a
 *   path beyond "/", outside the script and local-resource schemes and the namespaces of operating-system and browser
 *   vendors;
 * - never a fragment (RFC 6749, section 3.1.2) and never a "*".
 *
 * Whether a client registered the exact value is decided by the server.
 */
final class RedirectUri
{
    private const LOOPBACK_HOSTS = ['127.0.0.1', '[::1]', 'localhost'];
    private const DENIED_SCHEMES = [
        'javascript', 'data', 'file', 'blob', 'about', 'vbscript', 'intent', 'filesystem', 'chrome', 'ms-appx', 'ms-appx-web',
    ];
    private const VENDOR_NAMESPACES = [
        'apple', 'com.apple', 'microsoft', 'com.microsoft', 'windows', 'com.windows', 'google', 'com.google', 'android',
        'com.android', 'chrome', 'org.chromium', 'mozilla', 'org.mozilla',
    ];
    private const VENDOR_LABEL_PREFIXES = ['ms-', 'x-apple', 'android-'];

    /** The reason $uri cannot be registered, or null when its shape can. */
    public static function shapeError(#[\SensitiveParameter] string $uri): ?string
    {
        if ($uri === '' || preg_match('/(*UCP)[\s\p{Cc}]/u', $uri) !== 0) {
            return 'is not a valid URL';
        }
        if (str_contains($uri, '#')) {
            return 'must not carry a fragment';
        }
        if (str_contains($uri, '*')) {
            return 'must not carry a wildcard';
        }
        if (preg_match('/^([a-z][a-z0-9+.-]*):(.*)$/isD', $uri, $match) !== 1) {
            return 'is not a valid URL';
        }
        $scheme = strtolower($match[1]);
        $rest = $match[2];
        $authority = null;
        $path = $rest;
        if (str_starts_with($rest, '//')) {
            $authority = substr($rest, 2, strcspn($rest, '/?', 2));
            $path = substr($rest, 2 + strlen($authority));
        }
        if ($scheme === 'https' || $scheme === 'http') {
            return self::webError($scheme, (string) $authority);
        }
        if (!str_contains($scheme, '.')) {
            return 'with a private-use scheme must use a reverse-DNS name, e.g. com.example.app';
        }
        if (in_array($scheme, self::DENIED_SCHEMES, true)) {
            return 'has a scheme that is not allowed';
        }
        if (self::isVendorScheme($scheme)) {
            return 'has a scheme that belongs to an operating-system or browser vendor';
        }
        $path = explode('?', $path, 2)[0];
        return (string) $authority !== '' || ($path !== '' && $path !== '/') ? null : 'must carry a host or a path beyond "/"';
    }

    private static function webError(string $scheme, #[\SensitiveParameter] string $authority): ?string
    {
        $host = strtolower((string) preg_replace('/:[0-9]*$/D', '', $authority));
        if ($host === '' || str_contains($authority, '@') || str_contains($authority, '\\')) {
            return 'is not a valid URL';
        }
        return $scheme === 'https' || in_array($host, self::LOOPBACK_HOSTS, true)
            ? null
            : 'must use https (http only on 127.0.0.1, [::1] or localhost)';
    }

    private static function isVendorScheme(string $scheme): bool
    {
        foreach (self::VENDOR_NAMESPACES as $namespace) {
            if ($scheme === $namespace || str_starts_with($scheme, "$namespace.")) {
                return true;
            }
        }
        foreach (self::VENDOR_LABEL_PREFIXES as $prefix) {
            if (str_starts_with($scheme, $prefix)) {
                return true;
            }
        }
        return false;
    }
}
