<?php

declare(strict_types=1);

namespace Rakomi;

use Psr\SimpleCache\CacheInterface;

/**
 * A client of one Rakomi issuer: the authorization code flow with PKCE, the callback check, the code exchange, refresh
 * with rotation, revocation, RP-initiated logout and access-token verification for an API.
 *
 *     $client = new Rakomi\Client(
 *         issuer: $issuer,             // e.g. https://api.rakomi.com/t/tn_...
 *         clientId: $clientId,
 *         clientSecret: $clientSecret, // leave out for a public client
 *     );
 *
 * Every failure is a RakomiException with a stable $errorCode.
 */
final class Client
{
    public const DEFAULT_SCOPE = 'openid profile email';
    public const DEFAULT_CLOCK_TOLERANCE = 30;
    public const MAX_CLOCK_TOLERANCE = 120;
    public const DEFAULT_TIMEOUT_SECONDS = 10.0;

    /** A refresh request never takes longer, whatever the client's timeout. */
    public const REFRESH_TIMEOUT_SECONDS = 6.0;

    /** Seconds after the first send within which a refresh whose answer was lost is sent once more. */
    private const RETRY_DEADLINE = 8;
    private const DISCOVERY_TTL = 300;
    private const JWKS_MAX_AGE = 3600;
    /** Age at which a key set that is still usable is read again, and the shortest time between two such reads. */
    private const JWKS_REFRESH_AGE = 300;
    private const JWKS_REFRESH_INTERVAL = 30;
    /** Seconds a failed read answers every call that needs its document, before the issuer is asked again. */
    private const FAILURE_PAUSE = 5;
    private const MAX_ACCESS_TOKEN_AGE = 3660;
    private const MAX_RETRY_AFTER = 120;
    private const PLATFORM_AUDIENCE = 'https://api.rakomi.com';

    private const AUTH_METHODS = ['client_secret_basic', 'client_secret_post'];
    private const EXTRA_PARAMETERS = ['prompt', 'login_hint', 'resource', 'ui_locales', 'max_age', 'acr_values'];
    private const TRANSIENT_STATUSES = [503, 521, 522, 523, 429, 408];
    private const DEFINITIVE_REFRESH_ERRORS = ['invalid_grant', 'invalid_client', 'unauthorized_client', 'access_denied'];
    private const ACCESS_TOKEN_TYPES = ['at+jwt', 'application/at+jwt'];

    /**
     * RFC 6749 section 5.2, RFC 7009, OpenID Connect Core 3.1.2.6, RFC 8707 and RFC 9449 error codes, kept as
     * oauth/<error>; any other value becomes oauth/server_error with the value in $error.
     */
    private const OAUTH_ERRORS = [
        'invalid_request', 'invalid_client', 'invalid_grant', 'unauthorized_client', 'unsupported_grant_type', 'invalid_scope',
        'access_denied', 'unsupported_response_type', 'server_error', 'temporarily_unavailable', 'unsupported_token_type',
        'invalid_token', 'insufficient_scope', 'interaction_required', 'login_required', 'account_selection_required',
        'consent_required', 'invalid_request_uri', 'invalid_request_object', 'request_not_supported',
        'request_uri_not_supported', 'registration_not_supported', 'invalid_target', 'invalid_dpop_proof', 'use_dpop_nonce',
    ];

    public readonly string $issuer;
    public readonly ?string $clientId;
    public readonly float $clockTolerance;

    /** @var (\Closure(): string)|null Holds the secret, so that no dump of the client shows it. */
    private readonly ?\Closure $clientSecret;
    private readonly string $authMethod;
    private readonly Transport $transport;
    private readonly float $timeout;
    /** @var \Closure(): (int|float) */
    private readonly \Closure $clock;
    /** @var \Closure(string): mixed */
    private readonly \Closure $logger;

    /** @var array{config: array<string, mixed>, maxAge: int|null, at: array{float, float}}|null */
    private ?array $discovery = null;
    /** @var array{error: DiscoveryException, at: array{float, float}}|null */
    private ?array $discoveryFailure = null;
    /** @var array{keys: list<mixed>, epoch: int|null, maxAge: int, uri: string, at: array{float, float}}|null */
    private ?array $keySet = null;
    /** @var array{message: string, at: array{float, float}}|null */
    private ?array $keySetFailure = null;
    private readonly ?IssuerCache $cache;
    /** @var array<string, true> The refresh tokens being sent now (their digests). */
    private array $refreshing = [];

    /**
     * @param string|null $issuer Required, no default: the exact `iss` of the environment. An https URL (plain http
     *        only for localhost, 127.0.0.1 or [::1]) without user information, query or fragment. Never normalised.
     * @param string|null $clientId Needed by every operation but discover() and verifyAccessToken().
     * @param string|null $clientSecret For a confidential client; without one the client is public.
     * @param string|null $clientAuthMethod "client_secret_basic" (default with a secret) or "client_secret_post".
     * @param Transport|null $transport Your own HTTP client; default CurlTransport.
     * @param float|null $timeout Seconds one request may take in all (name lookup, connect, TLS, headers and body), and
     *        one read of the metadata document with its key set. Default 10. A refresh request takes at most 6, so that
     *        its one retry still fits the time the server keeps a rotation whose answer was lost.
     * @param (callable(): (int|float))|null $clock The current time in seconds; default the system clock.
     * @param float $clockTolerance Seconds of clock skew accepted on exp, nbf and iat, kept within 0 to 120.
     * @param (callable(string): mixed)|null $logger Receives a warning when a token of a dropped answer could not be
     *        revoked, when the keys could not be read again and the ones kept are used, or when the cache failed or held
     *        an entry that was refused. Default error_log().
     * @param CacheInterface|null $cache A PSR-16 cache that shares the issuer's metadata and keys between PHP processes;
     *        default none. Whoever can write to it can replace the keys tokens are verified with. No token or secret is
     *        stored in it.
     * @throws ConfigurationException before any request
     */
    public function __construct(
        ?string $issuer,
        ?string $clientId = null,
        #[\SensitiveParameter] ?string $clientSecret = null,
        ?string $clientAuthMethod = null,
        ?Transport $transport = null,
        ?float $timeout = null,
        ?callable $clock = null,
        float $clockTolerance = self::DEFAULT_CLOCK_TOLERANCE,
        ?callable $logger = null,
        ?CacheInterface $cache = null,
    ) {
        try {
            Discovery::discoveryUrls($issuer ?? '');
        } catch (DiscoveryException $e) {
            $message = $e->errorCode === 'config/missing_issuer'
                ? 'The issuer is missing: pass the exact iss of the environment whose users sign in.'
                : $e->getMessage();
            throw new ConfigurationException($message, $e->errorCode);
        }
        if ($clientId === '' || $clientSecret === '') {
            throw new ConfigurationException(($clientId === '' ? 'clientId' : 'clientSecret') . ' must not be empty.');
        }
        if ($clientAuthMethod !== null && !in_array($clientAuthMethod, self::AUTH_METHODS, true)) {
            throw new ConfigurationException('clientAuthMethod must be client_secret_basic or client_secret_post.');
        }
        if ($clientAuthMethod !== null && $clientSecret === null) {
            throw new ConfigurationException("$clientAuthMethod needs a clientSecret.");
        }
        if ($timeout !== null && (!($timeout > 0) || is_infinite($timeout))) {
            throw new ConfigurationException('timeout must be a positive number of seconds.');
        }
        $this->issuer = (string) $issuer;
        $this->clientId = $clientId;
        $this->clientSecret = $clientSecret === null ? null : static fn (): string => $clientSecret;
        $this->authMethod = $clientAuthMethod ?? ($clientSecret === null ? 'none' : 'client_secret_basic');
        $this->transport = $transport ?? new CurlTransport();
        $this->timeout = $timeout ?? self::DEFAULT_TIMEOUT_SECONDS;
        $this->clock = $clock === null ? static fn (): float => microtime(true) : $clock(...);
        $this->clockTolerance = is_finite($clockTolerance)
            ? max(0.0, min((float) self::MAX_CLOCK_TOLERANCE, $clockTolerance))
            : (float) self::DEFAULT_CLOCK_TOLERANCE;
        $this->logger = $logger === null ? static fn (string $message): bool => error_log($message) : $logger(...);
        $this->cache = $cache === null ? null : new IssuerCache($cache, $this->issuer, $this->clock, $this->warn(...));
    }

    /** @return array<string, mixed> */
    public function __debugInfo(): array
    {
        return ['issuer' => $this->issuer, 'clientId' => $this->clientId, 'clientAuthMethod' => $this->authMethod];
    }

    /**
     * The issuer's metadata (RFC 8414, then OpenID Connect discovery) with its key set under `jwks`, kept by this
     * client, and by the cache when there is one, for 300 seconds. After a failed read the issuer is asked again 5 seconds later at the earliest.
     *
     * @return array<string, mixed>
     * @throws DiscoveryException
     */
    public function discover(): array
    {
        if ($this->discovery !== null && $this->age($this->discovery['at']) < self::DISCOVERY_TTL) {
            return $this->discovery['config'];
        }
        $cached = $this->cache?->metadata();
        if ($cached !== null && $this->age($cached['at']) < self::DISCOVERY_TTL) {
            $this->discoveryFailure = null;
            $this->discovery = $cached;
            return $cached['config'];
        }
        if ($this->discoveryFailure !== null && $this->age($this->discoveryFailure['at']) < self::FAILURE_PAUSE) {
            $e = $this->discoveryFailure['error'];
            throw new DiscoveryException($e->getMessage(), $e->getCode(), errorCode: $e->errorCode);
        }
        try {
            [$config, $maxAge, $source] = Discovery::read($this->issuer, $this->transport, $this->timeout);
        } catch (DiscoveryException $e) {
            $this->discoveryFailure = ['error' => $e, 'at' => $this->moment()];
            throw $e;
        }
        $this->discoveryFailure = null;
        $this->discovery = ['config' => $config, 'maxAge' => $maxAge, 'at' => $this->moment()];
        $this->cache?->keepMetadata($source, $maxAge, self::DISCOVERY_TTL);
        $this->cache?->keepKeySet($source['jwks'], $maxAge, $config['jwks_uri'], self::keysMaxAge($maxAge));
        return $config;
    }

    /**
     * A new authorization request: the URL to redirect the browser to, with PKCE S256 and a fresh state and nonce. Keep
     * state, nonce and codeVerifier in the user's session until the callback; this client keeps none of them.
     *
     * @param array<string, string|int> $extra prompt, login_hint, resource, ui_locales, max_age and acr_values only
     * @throws RakomiException
     */
    public function buildAuthorizationRequest(
        string $redirectUri,
        string $scope = self::DEFAULT_SCOPE,
        #[\SensitiveParameter] array $extra = [],
    ): AuthorizationRequest {
        $clientId = $this->requireClientId();
        foreach ($extra as $name => $value) {
            if (!in_array($name, self::EXTRA_PARAMETERS, true)) {
                throw new ConfigurationException('extra may set ' . implode(', ', self::EXTRA_PARAMETERS) . ' only.');
            }
            if (!is_string($value) && !is_int($value)) {
                throw new ConfigurationException("extra $name must be a string.");
            }
        }
        self::checkRedirectUri($redirectUri, 'redirectUri');
        if (trim($scope) === '') {
            throw new ConfigurationException('scope must not be empty.');
        }
        $codeVerifier = self::randomValue();
        $state = self::randomValue();
        $nonce = self::randomValue();
        $url = self::withQuery($this->discover()['authorization_endpoint'], [
            'response_type' => 'code',
            'client_id' => $clientId,
            'redirect_uri' => $redirectUri,
            'scope' => $scope,
            'state' => $state,
            'nonce' => $nonce,
            'code_challenge' => Jwt::base64UrlEncode(hash('sha256', $codeVerifier, true)),
            'code_challenge_method' => 'S256',
        ] + $extra);
        return new AuthorizationRequest($url, $state, $nonce, $codeVerifier);
    }

    /**
     * Checks the parameters the authorization server sent to the redirect URI and returns the authorization code. The
     * state must equal $expectedState (compared in constant time). When the issuer advertises RFC 9207, `iss` must be
     * present and equal the issuer exactly; when it is present it is always compared. An `error` parameter raises
     * OAuthException with its code.
     *
     * @param array<string, mixed>|string $query The query string ($_SERVER['QUERY_STRING']), in which a repeated code,
     *        state or iss is refused (RFC 6749 section 3.1), or the parsed parameters ($_GET), where PHP has already
     *        dropped a repeated one.
     * @param string|null $expectedState The state kept for this sign-in; null (no sign-in in the session) never matches.
     * @throws RakomiException
     */
    public function validateCallback(
        #[\SensitiveParameter] array|string $query,
        #[\SensitiveParameter] ?string $expectedState,
    ): string {
        $params = is_string($query) ? self::parseQuery($query) : $query;
        $state = $params['state'] ?? null;
        if (!is_string($state) || $expectedState === null || $expectedState === '' || !hash_equals($expectedState, $state)) {
            throw new StateMismatchException('The state of the callback is not the one kept for this sign-in.');
        }
        $iss = $params['iss'] ?? null;
        $refused = $iss === null
            ? ($this->discover()['authorization_response_iss_parameter_supported'] ?? null) === true
            : $iss !== $this->issuer;
        if ($refused) {
            throw new OAuthException('The callback does not name the configured issuer in iss.', 'oauth/issuer_mismatch');
        }
        if (array_key_exists('error', $params)) {
            throw self::oauthException(
                'The authorization server answered with an error',
                $params['error'],
                $params['error_description'] ?? null,
            );
        }
        $code = $params['code'] ?? null;
        if (!is_string($code) || $code === '') {
            throw new OAuthException('The callback carries no authorization code.', 'oauth/invalid_request');
        }
        return $code;
    }

    /**
     * Exchanges an authorization code at the token endpoint and verifies the ID token of the answer with the nonce kept
     * for this sign-in.
     *
     * @param string|null $nonce A missing or empty one is refused before any request (config/missing_nonce): without it
     *        the ID token's nonce would go unchecked.
     * @throws RakomiException
     */
    public function exchangeCode(
        #[\SensitiveParameter] string $code,
        #[\SensitiveParameter] string $codeVerifier,
        string $redirectUri,
        #[\SensitiveParameter] ?string $nonce,
    ): TokenSet {
        $this->requireClientId();
        if ($nonce === null || $nonce === '') {
            throw new ConfigurationException('exchangeCode() needs the nonce kept for this sign-in.', 'config/missing_nonce');
        }
        $endpoint = $this->discover()['token_endpoint'];
        $response = $this->post($endpoint, [
            'grant_type' => 'authorization_code',
            'code' => $code,
            'redirect_uri' => $redirectUri,
            'code_verifier' => $codeVerifier,
        ], $this->timeout);
        if ($response === null) {
            throw self::noAnswer();
        }
        return $this->tokenAnswer($response, $nonce, false);
    }

    /**
     * Refreshes tokens. Rakomi rotates the refresh token on every use: store the new refresh token BEFORE you use the
     * new access token.
     *
     * After a lost answer (none, or a 5xx other than 503 and 521 to 523, within 8 seconds) the request is sent once
     * more at once; if that does not settle it, RefreshOutcomeUnknownException: end the session and never present that
     * refresh token again. A request that was never sent (the issuer's name not found, no connection) is
     * OAuthException oauth/network_error: the refresh token is still good, try again later. So it is after a
     * DiscoveryException: nothing was sent.
     *
     * One process at a time refreshes a token: hold a lock of yours (PHP's session lock is one) from reading the
     * refresh token to storing the new one.
     *
     * @throws RakomiException
     */
    public function refreshToken(#[\SensitiveParameter] string $refreshToken, ?string $scope = null): TokenSet
    {
        $this->requireClientId();
        $key = hash('sha256', $refreshToken);
        if (isset($this->refreshing[$key])) {
            throw new ConfigurationException(
                'This refresh token is being refreshed by another fiber: wait for its result. Nothing was sent.',
                'config/unsupported_operation',
            );
        }
        $this->refreshing[$key] = true;
        try {
            return $this->refreshOnce($refreshToken, $scope);
        } finally {
            unset($this->refreshing[$key]);
        }
    }

    /**
     * Revokes a token (RFC 7009) with the client's authentication. A token the server does not know is a success too.
     *
     * @throws RakomiException
     */
    public function revokeToken(#[\SensitiveParameter] string $token, ?string $tokenTypeHint = 'refresh_token'): void
    {
        $this->requireClientId();
        $endpoint = $this->discover()['revocation_endpoint'] ?? null;
        if ($endpoint === null) {
            throw new ConfigurationException('The issuer publishes no revocation_endpoint.', 'config/unsupported_operation');
        }
        $form = ['token' => $token] + ($tokenTypeHint === null ? [] : ['token_type_hint' => $tokenTypeHint]);
        $response = $this->post($endpoint, $form, $this->timeout) ?? throw self::noAnswer();
        if ($response->status < 200 || $response->status > 299) {
            throw $this->endpointException($response, 'revocation_endpoint');
        }
    }

    /**
     * The RP-initiated logout URL (OpenID Connect RP-Initiated Logout 1.0). No request to the end-session endpoint is
     * sent: redirect the browser to it, and keep the state to compare with the one returned to $postLogoutRedirectUri.
     *
     * @throws RakomiException
     */
    public function buildEndSessionUrl(
        #[\SensitiveParameter] ?string $idTokenHint = null,
        ?string $postLogoutRedirectUri = null,
        ?string $state = null,
        ?string $uiLocales = null,
    ): EndSessionRequest {
        $params = ['client_id' => $this->requireClientId()];
        if ($postLogoutRedirectUri !== null) {
            self::checkRedirectUri($postLogoutRedirectUri, 'postLogoutRedirectUri');
        }
        $endpoint = $this->discover()['end_session_endpoint'] ?? null;
        if ($endpoint === null) {
            throw new ConfigurationException('The issuer publishes no end_session_endpoint.', 'config/unsupported_operation');
        }
        $state ??= self::randomValue();
        $params += array_filter([
            'id_token_hint' => $idTokenHint,
            'post_logout_redirect_uri' => $postLogoutRedirectUri,
            'ui_locales' => $uiLocales,
        ], static fn (?string $value): bool => $value !== null);
        return new EndSessionRequest(self::withQuery($endpoint, $params + ['state' => $state]), $state);
    }

    /**
     * Verifies an access token for an API (a resource server).
     *
     * @param string|null $audience The resource your API is registered as; `aud` must be exactly that string. Without
     *        it `aud` must be the Rakomi platform audience, and $requiredTenantId is mandatory.
     * @param string|null $requiredClientId Also pins the client the token was issued to.
     * @throws RakomiException TokenException for a token that does not verify
     */
    public function verifyAccessToken(
        #[\SensitiveParameter] string $token,
        ?string $audience = null,
        ?string $requiredTenantId = null,
        ?string $requiredClientId = null,
    ): VerifiedAccessToken {
        if ($audience === '' || $requiredTenantId === '' || $requiredClientId === '') {
            throw new ConfigurationException('audience, requiredTenantId and requiredClientId, when given, must not be empty.');
        }
        if ($audience === null && $requiredTenantId === null) {
            throw new ConfigurationException('Without an audience, requiredTenantId is mandatory.', 'config/missing_pin');
        }
        [$claims, $epoch] = $this->verifiedClaims($token, true);
        // iss and aud first: a token without one is a wrong issuer or audience.
        $this->checkIssuer($claims);
        if (($claims['aud'] ?? null) !== ($audience ?? self::PLATFORM_AUDIENCE)) {
            throw new TokenException('The token is not for this audience.', 'token/invalid_audience');
        }
        $clientId = self::tokenClientId($claims);
        $isM2m = ($claims['m2m'] ?? null) === true;
        // A guest (anonymous sign-in) has no email until the account is claimed.
        $isAnonymous = ($claims['is_anonymous'] ?? null) === true;
        if ($isM2m && $clientId === null) {
            throw new TokenException('A machine-to-machine token names no client.', 'token/missing_claims');
        }
        self::requireClaims($claims, array_merge(['sub', 'tenant_id', 'exp', 'iat', 'jti'], $isM2m ? [] : ['sid']));
        if (!$isM2m && !$isAnonymous && (!is_string($claims['email'] ?? null) || $claims['email'] === '')) {
            throw new TokenException('The token has no usable email.', 'token/missing_claims');
        }
        $this->checkTimes($claims);
        $now = ($this->clock)();
        if ($now - $claims['iat'] > self::MAX_ACCESS_TOKEN_AGE + $this->clockTolerance) {
            throw new TokenException('The token was issued too long ago.', 'token/expired');
        }
        if (!is_string($claims['rkm_env'] ?? null) || $claims['rkm_env'] === '') {
            throw new TokenException('The token names no environment.', 'auth/environment_mismatch');
        }
        if ($epoch !== null && $epoch <= $now && $claims['iat'] < $epoch) {
            throw new TokenException("The token was issued before the issuer's revocation epoch.", 'token/revoked');
        }
        if (is_array($claims['cnf'] ?? null) && array_key_exists('jkt', $claims['cnf'])) {
            throw new TokenException('DPoP-bound tokens are not verified by this method.', 'token/invalid_dpop_proof');
        }
        if ($requiredTenantId !== null && $claims['tenant_id'] !== $requiredTenantId) {
            throw new TokenException('The token is for another tenant.', 'token/tenant_mismatch');
        }
        if ($requiredClientId !== null && $clientId !== $requiredClientId) {
            throw new TokenException('The token was issued to another client.', 'token/client_mismatch');
        }
        if (!is_string($claims['sub']) || $claims['sub'] === '') {
            throw new TokenException('The token has no usable sub.', 'token/missing_claims');
        }
        return new VerifiedAccessToken($claims, $clientId, $isM2m ? null : $claims['sub'], $isM2m, $isAnonymous);
    }

    // ── time ─────────────────────────────────────────────────────────────────────────────────────────────────────

    /** @return array{float, float} The monotonic clock and the client's clock, now. */
    private function moment(): array
    {
        return [hrtime(true) / 1e9, (float) ($this->clock)()];
    }

    /**
     * Seconds since $moment: the larger of the two clocks' answers. The monotonic one can stop while the machine
     * sleeps, the other can be set back; either alone could allow a retry the server treats as reuse.
     *
     * @param array{float, float} $moment
     */
    private function age(array $moment): float
    {
        $now = $this->moment();
        return max($now[0] - $moment[0], $now[1] - $moment[1]);
    }

    // ── token endpoint ───────────────────────────────────────────────────────────────────────────────────────────

    private function refreshOnce(#[\SensitiveParameter] string $refreshToken, ?string $scope): TokenSet
    {
        $form = ['grant_type' => 'refresh_token', 'refresh_token' => $refreshToken] + ($scope === null ? [] : ['scope' => $scope]);
        $endpoint = $this->discover()['token_endpoint']; // its failure is not one of the refresh request
        $timeout = min($this->timeout, self::REFRESH_TIMEOUT_SECONDS);
        $started = $this->moment();
        $first = $this->post($endpoint, $form, $timeout); // throws when it was not sent: the token is still good
        if (!self::isLost($first)) {
            return $this->tokenAnswer($first, null, true);
        }
        if ($this->age($started) > self::RETRY_DEADLINE) {
            throw self::outcomeUnknown();
        }
        try {
            $second = $this->post($endpoint, $form, $timeout);
        } catch (OAuthException) {
            $second = null; // not sent, but the first one may have rotated the token
        }
        if (!self::isSettled($second)) {
            throw self::outcomeUnknown();
        }
        return $this->tokenAnswer($second, null, true);
    }

    /** No answer, or a 5xx after which the server may have rotated the token. */
    private static function isLost(?Response $response): bool
    {
        $status = $response?->status;
        return $status === null || ($status >= 500 && $status <= 599 && $status !== 503 && ($status < 521 || $status > 523));
    }

    /** A success or a rejection that ends the session. */
    private static function isSettled(?Response $response): bool
    {
        if ($response === null) {
            return false;
        }
        $status = $response->status;
        if ($status >= 200 && $status <= 299) {
            return true;
        }
        if ($status >= 500 || in_array($status, self::TRANSIENT_STATUSES, true)) {
            return false;
        }
        $error = self::body($response)['error'] ?? null;
        return in_array($error, self::DEFINITIVE_REFRESH_ERRORS, true) || ($status === 401 && $error === null);
    }

    /**
     * POSTs a form with the client's authentication (RFC 6749 section 2.3). Null when no answer arrived.
     *
     * @param array<string, string> $form
     * @throws OAuthException oauth/network_error when the request was certainly not sent
     */
    private function post(string $url, #[\SensitiveParameter] array $form, float $timeout): ?Response
    {
        $headers = ['content-type' => 'application/x-www-form-urlencoded', 'accept' => 'application/json'];
        $secret = $this->clientSecret === null ? '' : ($this->clientSecret)();
        if ($this->authMethod === 'client_secret_basic') {
            $headers['authorization'] = 'Basic ' . base64_encode(urlencode((string) $this->clientId) . ':' . urlencode($secret));
        } else {
            $form['client_id'] = (string) $this->clientId;
            if ($this->authMethod === 'client_secret_post') {
                $form['client_secret'] = $secret;
            }
        }
        try {
            return $this->transport->send('POST', $url, $headers, self::encode($form), $timeout);
        } catch (RequestNotSentException) {
            throw new OAuthException('The request was not sent to the authorization server.', 'oauth/network_error');
        } catch (\Throwable) {
            return null; // what it says may quote the request, so it is not kept
        }
    }

    private function tokenAnswer(Response $response, #[\SensitiveParameter] ?string $nonce, bool $refresh): TokenSet
    {
        if ($response->status < 200 || $response->status > 299) {
            throw $this->endpointException($response, 'token_endpoint');
        }
        $body = self::body($response);
        $successor = self::nonEmptyString($body['refresh_token'] ?? null);
        $idToken = $body['id_token'] ?? null;
        $scope = $body['scope'] ?? null;
        try {
            $reason = self::unusableReason($body, $refresh);
            if ($reason !== null) {
                throw new OAuthException("The token answer $reason.", 'oauth/invalid_token_response');
            }
            $claims = $idToken === null ? null : $this->verifyIdToken($idToken, $nonce);
        } catch (RakomiException $e) {
            // The tokens of an answer this client drops are revoked (RFC 7009), so the session it started does not
            // outlive the error: the refresh token first, then, on a code exchange, the access token, whether or not
            // the first revocation succeeded.
            $this->revokeDropped($successor, 'refresh_token');
            if (!$refresh) {
                $this->revokeDropped(self::nonEmptyString($body['access_token'] ?? null), 'access_token');
            }
            throw $e;
        }
        return new TokenSet(
            accessToken: $body['access_token'],
            tokenType: $body['token_type'],
            expiresIn: $body['expires_in'] ?? null,
            refreshToken: $successor,
            idToken: $idToken,
            scope: is_string($scope) ? $scope : null,
            idTokenClaims: $claims,
        );
    }

    /** @param array<string, mixed> $body */
    private static function unusableReason(#[\SensitiveParameter] array $body, bool $refresh): ?string
    {
        $type = $body['token_type'] ?? null;
        return match (true) {
            self::nonEmptyString($body['access_token'] ?? null) === null => 'has no access_token',
            !is_string($type) || !in_array(strtolower($type), ['bearer', 'dpop'], true) => 'has no usable token_type',
            !is_int($body['expires_in'] ?? 0) => 'has an expires_in that is not an integer',
            !is_string($body['id_token'] ?? '') => 'has an id_token that is not a string',
            $refresh && self::nonEmptyString($body['refresh_token'] ?? null) === null => 'has no new refresh_token',
            default => null,
        };
    }

    private function revokeDropped(#[\SensitiveParameter] ?string $token, string $tokenTypeHint): void
    {
        if ($token === null) {
            return;
        }
        try {
            $this->revokeToken($token, $tokenTypeHint);
        } catch (\Throwable $e) {
            $reason = $e instanceof RakomiException ? $e->errorCode : get_class($e);
            $this->warn('the ' . strtr($tokenTypeHint, '_', ' ') . " of a dropped token answer was not revoked ($reason)");
        }
    }

    /** A logger that throws changes nothing. */
    private function warn(string $message): void
    {
        try {
            ($this->logger)("rakomi: $message");
        } catch (\Throwable) {
        }
    }

    private function endpointException(Response $response, string $endpoint): OAuthException
    {
        $body = self::body($response);
        $status = $response->status;
        $requestId = self::nonEmptyString($response->headers['x-request-id'] ?? null) ?? self::nonEmptyString($body['request_id'] ?? null);
        $error = $body['error'] ?? null;
        if (in_array($status, self::TRANSIENT_STATUSES, true)) {
            return new OAuthException(
                "The $endpoint is temporarily unavailable (HTTP $status).",
                'oauth/temporarily_unavailable',
                status: $status,
                error: is_string($error) ? $error : null,
                requestId: $requestId,
                retryAfterSeconds: $this->retryAfter($response->headers['retry-after'] ?? null),
            );
        }
        return self::oauthException(
            "The $endpoint answered HTTP $status",
            $error ?? ($status === 401 ? 'invalid_client' : null),
            $body['error_description'] ?? null,
            $status,
            $requestId,
        );
    }

    private static function oauthException(
        string $message,
        #[\SensitiveParameter] mixed $error,
        #[\SensitiveParameter] mixed $description,
        ?int $status = null,
        ?string $requestId = null,
    ): OAuthException {
        $known = in_array($error, self::OAUTH_ERRORS, true);
        return new OAuthException(
            $message . ($known ? " ($error)." : '.'),
            $known ? "oauth/$error" : 'oauth/server_error',
            status: $status,
            error: self::nonEmptyString($error),
            errorDescription: is_string($description) ? $description : null,
            requestId: $requestId,
        );
    }

    private function retryAfter(?string $value): ?int
    {
        if ($value === null) {
            return null;
        }
        if (preg_match('/^\d{1,10}$/D', $value) === 1) {
            $seconds = (int) $value;
        } else {
            $date = \DateTimeImmutable::createFromFormat('!D, d M Y H:i:s \G\M\T', $value, new \DateTimeZone('UTC'));
            if ($date === false) {
                return null;
            }
            $seconds = (int) ceil($date->getTimestamp() - ($this->clock)());
        }
        return max(0, min(self::MAX_RETRY_AFTER, $seconds));
    }

    private static function noAnswer(): OAuthException
    {
        return new OAuthException('No answer arrived from the authorization server.', 'oauth/network_error');
    }

    private static function outcomeUnknown(): RefreshOutcomeUnknownException
    {
        return new RefreshOutcomeUnknownException(
            'The outcome of the refresh is unknown: end the session and never present this refresh token again.'
        );
    }

    // ── verification ─────────────────────────────────────────────────────────────────────────────────────────────

    /**
     * The payload of a token whose signature verifies with a key of the issuer, and the revocation epoch of the key set.
     *
     * @return array{0: array<string, mixed>, 1: int|null}
     */
    private function verifiedClaims(#[\SensitiveParameter] string $token, bool $accessToken): array
    {
        $jws = Jwt::decode($token);
        $header = $jws['header'];
        $alg = $header['alg'] ?? null;
        if (!in_array($alg, Jwt::ALGORITHMS, true)) {
            throw new TokenException('alg must be RS256, PS256 or ES256.', 'token/invalid_algorithm');
        }
        if (array_key_exists('crit', $header)) {
            // RFC 7515, section 4.1.11: a critical extension this library does not know must be refused.
            throw Jwt::malformed('The token has a critical header extension (crit).');
        }
        $kid = self::nonEmptyString($header['kid'] ?? null) ?? throw Jwt::malformed('The token names no kid.');
        $type = $header['typ'] ?? null;
        if ($accessToken && (!is_string($type) || !in_array(strtolower($type), self::ACCESS_TOKEN_TYPES, true))) {
            throw new TokenException('typ must be at+jwt.', 'token/invalid_type');
        }
        [$key, $epoch] = $this->keyFor($kid);
        if ($key['alg'] !== $alg) {
            throw new TokenException('alg differs from the algorithm of the key.', 'token/invalid_algorithm');
        }
        if (!Jwt::verify($key, $jws['input'], $jws['signature'])) {
            throw new TokenException('The signature does not verify.', 'token/invalid_signature');
        }
        return [$jws['payload'], $epoch];
    }

    /** @return array<string, mixed> */
    private function verifyIdToken(#[\SensitiveParameter] string $idToken, #[\SensitiveParameter] ?string $nonce): array
    {
        try {
            [$claims] = $this->verifiedClaims($idToken, false);
        } catch (DiscoveryException $e) {
            // A DiscoveryException would say that nothing was sent.
            throw self::keysUnavailable($e);
        }
        $this->checkIssuer($claims);
        $aud = $claims['aud'] ?? null;
        $ours = is_array($aud)
            ? in_array($this->clientId, $aud, true) && ($claims['azp'] ?? null) === $this->clientId
            : $aud === $this->clientId;
        if (!$ours) {
            throw new TokenException('The ID token is not for this client.', 'token/invalid_audience');
        }
        self::requireClaims($claims, ['sub', 'exp', 'iat']);
        $this->checkTimes($claims);
        if ($nonce !== null && (!is_string($claims['nonce'] ?? null) || !hash_equals($nonce, $claims['nonce']))) {
            throw new TokenException("The ID token's nonce is not the one kept for this sign-in.", 'token/invalid_nonce');
        }
        return $claims;
    }

    /** @param array<string, mixed> $claims */
    private function checkIssuer(#[\SensitiveParameter] array $claims): void
    {
        if (($claims['iss'] ?? null) !== $this->issuer) {
            throw new TokenException("The token's iss is not the configured issuer.", 'token/invalid_issuer');
        }
    }

    /**
     * The client the token was issued to: `client_id`, else `azp`; null when it names none. A claim that is there (even
     * null) is a non-empty string, and two different ones conflict.
     *
     * @param array<string, mixed> $claims
     */
    private static function tokenClientId(#[\SensitiveParameter] array $claims): ?string
    {
        $values = array_values(array_intersect_key($claims, ['client_id' => 1, 'azp' => 1]));
        foreach ($values as $value) {
            if (self::nonEmptyString($value) === null) {
                throw new TokenException('client_id and azp, when present, must be non-empty strings.', 'token/missing_claims');
            }
        }
        if (count($values) === 2 && $values[0] !== $values[1]) {
            throw new TokenException('client_id and azp name different clients.', 'token/client_id_conflict');
        }
        return $values[0] ?? null;
    }

    /**
     * @param array<string, mixed> $claims
     * @param list<string> $names
     */
    private static function requireClaims(#[\SensitiveParameter] array $claims, array $names): void
    {
        $missing = array_filter($names, static fn (string $name): bool => !isset($claims[$name]));
        if ($missing !== []) {
            throw new TokenException('The token lacks ' . implode(', ', $missing) . '.', 'token/missing_claims');
        }
    }

    /** @param array<string, mixed> $claims */
    private function checkTimes(#[\SensitiveParameter] array $claims): void
    {
        $nbf = $claims['nbf'] ?? null;
        foreach (['exp' => $claims['exp'], 'iat' => $claims['iat'], 'nbf' => $nbf ?? 0] as $name => $value) {
            if (!is_int($value) && !is_float($value)) {
                throw Jwt::malformed("$name must be a number.");
            }
        }
        $now = ($this->clock)();
        if ($now > $claims['exp'] + $this->clockTolerance) {
            throw new TokenException('The token has expired.', 'token/expired');
        }
        if (($nbf !== null && $nbf > $now + $this->clockTolerance) || $claims['iat'] > $now + $this->clockTolerance) {
            throw new TokenException('The token is not valid yet.', 'token/not_yet_valid');
        }
    }

    // ── keys ─────────────────────────────────────────────────────────────────────────────────────────────────────

    /**
     * The usable key with this kid and the revocation epoch of its set. For an unknown kid the key set is read again, at
     * most once per 30 seconds, counted over every process that shares the cache; while the last read is a failed one, the
     * kid may be a new key's, and that failure is raised.
     *
     * @return array{0: array{key: \OpenSSLAsymmetricKey, alg: string, bits: int}, 1: int|null}
     */
    private function keyFor(string $kid): array
    {
        $this->loadKeySet();
        $key = $this->findKey($kid);
        if ($key === null && $this->adoptCachedKeySet()) {
            $key = $this->findKey($kid);
        }
        if ($key === null && !$this->keysReadLately()) {
            $this->readKeySet($this->keySet['uri']);
            $key = $this->findKey($kid);
        }
        if ($key === null) {
            if ($this->keySetFailure !== null) {
                throw new TokenException($this->keySetFailure['message'], 'jwks/fetch_failed');
            }
            $asked = $this->cache?->keysAskedAt();
            if ($asked !== null && $asked[1] > $this->keySet['at'][1]) {
                throw new TokenException("Another process is reading the issuer's key set, or could not read it.", 'jwks/fetch_failed');
            }
            throw new TokenException("No usable key of the issuer has the token's kid.", 'jwks/no_matching_key');
        }
        return [$key, $this->keySet['epoch']];
    }

    /** @return array{key: \OpenSSLAsymmetricKey, alg: string, bits: int}|null */
    private function findKey(string $kid): ?array
    {
        foreach ($this->keySet['keys'] as $jwk) {
            if (is_array($jwk) && ($jwk['kid'] ?? null) === $kid) {
                return Jwt::signingKey($jwk);
            }
        }
        return null;
    }

    /** Leaves a usable key set in $keySet, or throws. */
    private function loadKeySet(): void
    {
        if ($this->keySet === null || $this->age($this->keySet['at']) >= min($this->keySet['maxAge'], self::JWKS_REFRESH_AGE)) {
            $this->adoptCachedKeySet();
        }
        if ($this->keySet !== null && $this->age($this->keySet['at']) < $this->keySet['maxAge']) {
            if ($this->age($this->keySet['at']) >= self::JWKS_REFRESH_AGE && !$this->keysReadLately()) {
                try {
                    $this->readKeySet($this->keySet['uri']);
                } catch (TokenException $e) {
                    $this->warn(rtrim($e->getMessage(), '.') . '; the keys kept are used until their max-age has passed');
                }
            }
            return;
        }
        if ($this->keySetFailure !== null && $this->age($this->keySetFailure['at']) < self::FAILURE_PAUSE) {
            throw new TokenException($this->keySetFailure['message'], 'jwks/fetch_failed');
        }
        $config = $this->discover();
        $discovered = $this->discovery;
        $last = $this->keySetFailure['at'] ?? $this->keySet['at'] ?? null;
        if ($last === null || $last[0] < $discovered['at'][0]) {
            // Discovery has read a key set nobody has used yet.
            $this->keepKeySet($config['jwks'], $discovered['maxAge'], $config['jwks_uri'], $discovered['at']);
            if ($this->age($this->keySet['at']) < $this->keySet['maxAge']) {
                return;
            }
        }
        $this->readKeySet($config['jwks_uri']);
    }

    /** Takes the key set of the cache when it is newer than the one kept here and its max-age has not passed. */
    private function adoptCachedKeySet(): bool
    {
        $cached = $this->cache?->keySet();
        if (
            $cached === null
            || ($this->keySet !== null && $cached['at'][1] <= $this->keySet['at'][1])
            || $this->age($cached['at']) >= self::keysMaxAge($cached['maxAge'])
        ) {
            return false;
        }
        $failure = $this->keySetFailure;
        $this->keepKeySet($cached['jwks'], $cached['maxAge'], $cached['uri'], $cached['at']);
        if ($failure !== null && $failure['at'][1] > $cached['at'][1]) {
            $this->keySetFailure = $failure;
        }
        return true;
    }

    private function keysReadLately(): bool
    {
        foreach ([$this->keySet, $this->keySetFailure] as $read) {
            if ($read !== null && $this->age($read['at']) < self::JWKS_REFRESH_INTERVAL) {
                return true;
            }
        }
        $asked = $this->cache?->keysAskedAt();
        return $asked !== null && $this->age($asked) < self::JWKS_REFRESH_INTERVAL;
    }

    private function readKeySet(string $uri): void
    {
        // Before the request, so that other processes do not start the same one.
        $this->cache?->keepKeysAsked(self::JWKS_REFRESH_INTERVAL);
        try {
            [$jwks, $maxAge, $body] = Discovery::readKeySet($uri, $this->transport, $this->timeout);
        } catch (DiscoveryException $e) {
            $failure = self::keysUnavailable($e);
            $this->keySetFailure = ['message' => $failure->getMessage(), 'at' => $this->moment()];
            throw $failure;
        }
        $this->keepKeySet($jwks, $maxAge, $uri, $this->moment());
        $this->cache?->keepKeySet($body, $maxAge, $uri, self::keysMaxAge($maxAge));
    }

    private static function keysMaxAge(?int $maxAge): int
    {
        return min($maxAge ?? self::JWKS_MAX_AGE, self::JWKS_MAX_AGE);
    }

    /**
     * @param array<string, mixed> $jwks
     * @param array{float, float} $at
     */
    private function keepKeySet(array $jwks, ?int $maxAge, string $uri, array $at): void
    {
        $epoch = $jwks['revocation_epoch'] ?? null;
        $this->keySet = [
            'keys' => $jwks['keys'],
            'epoch' => is_int($epoch) && $epoch > 0 ? $epoch : null,
            'maxAge' => self::keysMaxAge($maxAge),
            'uri' => $uri,
            'at' => $at,
        ];
        $this->keySetFailure = null;
    }

    private static function keysUnavailable(DiscoveryException $e): TokenException
    {
        return new TokenException("The issuer's key set could not be fetched ({$e->errorCode}).", 'jwks/fetch_failed');
    }

    // ── helpers ──────────────────────────────────────────────────────────────────────────────────────────────────

    private function requireClientId(): string
    {
        return $this->clientId ?? throw new ConfigurationException('This operation needs a clientId.', 'config/missing_client_id');
    }

    private static function checkRedirectUri(string $uri, string $name): void
    {
        $reason = RedirectUri::shapeError($uri);
        if ($reason !== null) {
            throw new OAuthException("$name $reason.", 'oauth/invalid_request');
        }
    }

    private static function randomValue(): string
    {
        return Jwt::base64UrlEncode(random_bytes(32));
    }

    private static function nonEmptyString(#[\SensitiveParameter] mixed $value): ?string
    {
        return is_string($value) && $value !== '' ? $value : null;
    }

    /** @return array<string, mixed> The members of the JSON object in the body; none when it is not one. */
    private static function body(Response $response): array
    {
        return Jwt::jsonObject($response->body) ?? [];
    }

    /** @param array<string, string|int> $pairs */
    private static function encode(#[\SensitiveParameter] array $pairs): string
    {
        $encoded = [];
        foreach ($pairs as $name => $value) {
            $encoded[] = urlencode($name) . '=' . urlencode((string) $value);
        }
        return implode('&', $encoded);
    }

    /**
     * The URL with its own query kept and $params appended.
     *
     * @param array<string, string|int> $params
     */
    private static function withQuery(string $url, #[\SensitiveParameter] array $params): string
    {
        $url = explode('#', $url, 2)[0];
        $separator = !str_contains($url, '?') ? '?' : (str_ends_with($url, '?') || str_ends_with($url, '&') ? '' : '&');
        return $url . $separator . self::encode($params);
    }

    /** @return array<string, string> */
    private static function parseQuery(#[\SensitiveParameter] string $query): array
    {
        if (preg_match('/^[\x21-\x7e]*$/D', $query) !== 1) {
            throw new OAuthException("The callback's query string is malformed.", 'oauth/invalid_request');
        }
        $params = [];
        foreach (explode('&', str_starts_with($query, '?') ? substr($query, 1) : $query) as $pair) {
            [$name, $value] = array_map('urldecode', explode('=', $pair, 2) + [1 => '']);
            if (!array_key_exists($name, $params)) {
                $params[$name] = $value;
            } elseif (in_array($name, ['code', 'state', 'iss'], true)) {
                throw new OAuthException("The callback repeats $name.", 'oauth/invalid_request');
            }
        }
        return $params;
    }
}
