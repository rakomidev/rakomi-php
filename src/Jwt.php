<?php

declare(strict_types=1);

namespace Rakomi;

/**
 * @internal Compact JWS decoding and signature checks with OpenSSL. The algorithm is always the key's own `alg`; the
 * token's header only has to name the same one.
 */
final class Jwt
{
    public const ALGORITHMS = ['RS256', 'PS256', 'ES256'];
    private const MIN_RSA_BITS = 2048;
    private const MIN_RSA_EXPONENT = 65537; // NIST SP 800-56B Rev. 2, section 6.2
    private const MAX_DEPTH = 32;

    /** AlgorithmIdentifier of rsaEncryption with NULL parameters, and of id-ecPublicKey with prime256v1 (DER). */
    private const RSA_ALGORITHM = "\x30\x0d\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x01\x01\x05\x00";
    private const P256_ALGORITHM = "\x30\x13\x06\x07\x2a\x86\x48\xce\x3d\x02\x01\x06\x08\x2a\x86\x48\xce\x3d\x03\x01\x07";

    public static function base64UrlEncode(#[\SensitiveParameter] string $bytes): string
    {
        return rtrim(strtr(base64_encode($bytes), '+/', '-_'), '=');
    }

    /** base64url without padding, decoded strictly (no other character, no stray bits); null when it is not that. */
    private static function base64UrlDecode(#[\SensitiveParameter] string $text): ?string
    {
        if (preg_match('/^[A-Za-z0-9_-]*$/D', $text) !== 1) {
            return null;
        }
        $bytes = base64_decode(strtr($text, '-_', '+/'), true);
        return $bytes !== false && self::base64UrlEncode($bytes) === $text ? $bytes : null;
    }

    public static function malformed(string $message = 'The token is not a compact JWS.'): TokenException
    {
        return new TokenException($message, 'token/malformed');
    }

    /**
     * @return array{header: array<string, mixed>, payload: array<string, mixed>, input: string, signature: string}
     * @throws TokenException token/malformed unless $token is three base64url parts whose first two are JSON objects
     */
    public static function decode(#[\SensitiveParameter] string $token): array
    {
        $parts = explode('.', $token, 4);
        if (count($parts) !== 3) {
            throw self::malformed();
        }
        $header = self::jsonObject(self::base64UrlDecode($parts[0]));
        $payload = self::jsonObject(self::base64UrlDecode($parts[1]));
        $signature = self::base64UrlDecode($parts[2]);
        if ($header === null || $payload === null || $signature === null) {
            throw self::malformed();
        }
        return ['header' => $header, 'payload' => $payload, 'input' => $parts[0] . '.' . $parts[1], 'signature' => $signature];
    }

    /** @return array<string, mixed>|null The members of a JSON object, or null when the text is not one. */
    public static function jsonObject(#[\SensitiveParameter] ?string $json): ?array
    {
        // Decoded as an object first: as an array, {} and [] are the same.
        if ($json === null || !json_decode($json, false, self::MAX_DEPTH) instanceof \stdClass) {
            return null;
        }
        return json_decode($json, true, self::MAX_DEPTH);
    }

    /**
     * The key of a JWK this library verifies with: a kid, `use` absent or "sig", an allowed `alg`, and the key type of
     * that alg (RSA of at least 2048 bits with an odd exponent of at least 65537 for RS256 and PS256, EC P-256 for
     * ES256). Null for any other.
     *
     * @return array{key: \OpenSSLAsymmetricKey, alg: string, bits: int}|null
     */
    public static function signingKey(mixed $jwk): ?array
    {
        if (!is_array($jwk) || !is_string($jwk['kid'] ?? null) || $jwk['kid'] === '') {
            return null;
        }
        $alg = $jwk['alg'] ?? null;
        if (!in_array($jwk['use'] ?? 'sig', ['sig'], true) || !in_array($alg, self::ALGORITHMS, true)) {
            return null;
        }
        $first = $alg === 'ES256' ? 'x' : 'n';
        $second = $alg === 'ES256' ? 'y' : 'e';
        if (!is_string($jwk[$first] ?? null) || !is_string($jwk[$second] ?? null)) {
            return null;
        }
        $a = self::base64UrlDecode($jwk[$first]);
        $b = self::base64UrlDecode($jwk[$second]);
        if ($a === null || $b === null) {
            return null;
        }
        $bits = 256;
        if ($alg === 'ES256') {
            if (($jwk['kty'] ?? null) !== 'EC' || ($jwk['crv'] ?? null) !== 'P-256' || strlen($a) !== 32 || strlen($b) !== 32) {
                return null;
            }
            $spki = self::der("\x30", self::P256_ALGORITHM . self::der("\x03", "\x00\x04" . $a . $b));
        } else {
            $a = ltrim($a, "\x00");
            $b = ltrim($b, "\x00");
            if (($jwk['kty'] ?? null) !== 'RSA' || $a === '' || $b === '' || (ord($b[-1]) & 1) === 0) {
                return null;
            }
            $bits = (strlen($a) - 1) * 8 + strlen(decbin(ord($a[0])));
            if ($bits < self::MIN_RSA_BITS || (strlen($b) < 4 && hexdec(bin2hex($b)) < self::MIN_RSA_EXPONENT)) {
                return null;
            }
            $publicKey = self::der("\x30", self::derInteger($a) . self::derInteger($b));
            $spki = self::der("\x30", self::RSA_ALGORITHM . self::der("\x03", "\x00" . $publicKey));
        }
        $key = openssl_pkey_get_public(
            "-----BEGIN PUBLIC KEY-----\n" . chunk_split(base64_encode($spki), 64, "\n") . "-----END PUBLIC KEY-----\n"
        );
        self::clearOpenSslErrors();
        return $key === false ? null : ['key' => $key, 'alg' => $alg, 'bits' => $bits];
    }

    /**
     * Whether $signature over $input verifies with $key under the key's own algorithm.
     *
     * @param array{key: \OpenSSLAsymmetricKey, alg: string, bits: int} $key
     */
    public static function verify(array $key, #[\SensitiveParameter] string $input, #[\SensitiveParameter] string $signature): bool
    {
        if ($key['alg'] === 'ES256') {
            if (strlen($signature) !== 64) {
                return false;
            }
            // A raw r || s (RFC 7518, section 3.4) as the DER sequence OpenSSL reads.
            $der = self::der("\x30", self::derInteger(substr($signature, 0, 32)) . self::derInteger(substr($signature, 32)));
            $valid = openssl_verify($input, $der, $key['key'], OPENSSL_ALGO_SHA256) === 1;
        } elseif (strlen($signature) !== intdiv($key['bits'] + 7, 8)) {
            return false;
        } elseif ($key['alg'] === 'RS256') {
            $valid = openssl_verify($input, $signature, $key['key'], OPENSSL_ALGO_SHA256) === 1;
        } else {
            // openssl_verify() of the PHP versions supported here has no PSS padding, so the encoded message is
            // recovered with the public key and checked below.
            $valid = openssl_public_decrypt($signature, $encoded, $key['key'], OPENSSL_NO_PADDING)
                && self::verifyPss($input, (string) $encoded, $key['bits'] - 1);
        }
        self::clearOpenSslErrors();
        return $valid;
    }

    /** EMSA-PSS-VERIFY (RFC 8017, section 9.1.2) with SHA-256, MGF1 with SHA-256 and a 32-byte salt. */
    private static function verifyPss(
        #[\SensitiveParameter] string $message,
        #[\SensitiveParameter] string $encoded,
        int $encodedBits,
    ): bool {
        $length = intdiv($encodedBits + 7, 8);
        // When the encoded message is one byte shorter than the modulus, the byte before it is zero.
        $encoded = str_pad($encoded, $length, "\x00", STR_PAD_LEFT);
        $extra = strlen($encoded) - $length;
        if (ltrim(substr($encoded, 0, $extra), "\x00") !== '') {
            return false;
        }
        $encoded = substr($encoded, $extra);
        if ($encoded[-1] !== "\xbc") {
            return false;
        }
        $dbLength = $length - 33;
        $maskedDb = substr($encoded, 0, $dbLength);
        $hash = substr($encoded, $dbLength, 32);
        $unused = 8 * $length - $encodedBits;
        if ((ord($maskedDb[0]) >> (8 - $unused)) !== 0) {
            return false;
        }
        $mask = '';
        for ($counter = 0; strlen($mask) < $dbLength; $counter++) {
            $mask .= hash('sha256', $hash . pack('N', $counter), true);
        }
        $db = $maskedDb ^ substr($mask, 0, $dbLength);
        $db[0] = chr(ord($db[0]) & (0xff >> $unused));
        $salt = substr($db, -32);
        if (substr($db, 0, -32) !== str_repeat("\x00", $dbLength - 33) . "\x01") {
            return false;
        }
        return hash_equals($hash, hash('sha256', str_repeat("\x00", 8) . hash('sha256', $message, true) . $salt, true));
    }

    private static function der(string $tag, string $content): string
    {
        $length = strlen($content);
        if ($length < 0x80) {
            return $tag . chr($length) . $content;
        }
        $bytes = ltrim(pack('N', $length), "\x00");
        return $tag . chr(0x80 | strlen($bytes)) . $bytes . $content;
    }

    /** An unsigned big-endian integer as a DER INTEGER. */
    private static function derInteger(string $bytes): string
    {
        $bytes = ltrim($bytes, "\x00");
        if ($bytes === '' || ord($bytes[0]) > 0x7f) {
            $bytes = "\x00" . $bytes;
        }
        return self::der("\x02", $bytes);
    }

    /** OpenSSL keeps its errors in a queue shared by the whole process; what this class put there is removed. */
    private static function clearOpenSslErrors(): void
    {
        while (openssl_error_string() !== false) {
        }
    }
}
