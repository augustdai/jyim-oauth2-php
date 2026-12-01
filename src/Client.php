<?php

declare(strict_types=1);

namespace OrionJYIM\OAuth2Client;

use OrionJYIM\OAuth2Client\Exception\OAuthClientException;
use OrionJYIM\OAuth2Client\Exception\OAuthServerException;
use OrionJYIM\OAuth2Client\Http\CurlHttpClient;
use OrionJYIM\OAuth2Client\Http\HttpClientInterface;
use OrionJYIM\OAuth2Client\Store\SessionStateStore;
use OrionJYIM\OAuth2Client\Store\StateStoreInterface;
use OrionJYIM\OAuth2Client\Support\Base64Url;

/**
 * 授权码流程入口。
 *
 * 典型用法：
 *
 *   $oauth  = new Client(Config::fromArray([...]));
 *   header('Location: ' . $oauth->authorizationUrl());        // 1. 拉起授权
 *   $token  = $oauth->handleCallback($_GET);                   // 2. 回调换令牌
 *   $claims = $oauth->verifyIdToken($token->idToken, null, $token->accessToken);  // 3. 验 id_token
 *   $user   = $oauth->userinfo($token->accessToken);           // 4. 取用户信息
 */
final class Client
{
    private readonly Config $config;

    private readonly StateStoreInterface $store;

    private readonly HttpClientInterface $http;

    private readonly JwksCache $jwks;

    private readonly IdTokenVerifier $verifier;

    /** 最近一次授权使用的 nonce，供 verifyIdToken 默认校验 */
    private ?string $lastNonce = null;

    public function __construct(
        Config $config,
        ?StateStoreInterface $store = null,
        ?HttpClientInterface $http = null,
        ?JwksCache $jwks = null,
    ) {
        $this->config = $config;
        $this->http = $http ?? new CurlHttpClient();
        $this->store = $store ?? new SessionStateStore();
        $this->jwks = $jwks ?? new JwksCache($this->http, $config->jwksUri());
        $this->verifier = new IdTokenVerifier($config, $this->jwks);
    }

    public function config(): Config
    {
        return $this->config;
    }

    /**
     * 生成授权地址，并把 state / PKCE verifier / nonce 存进 StateStore。
     *
     * @param array{
     *     scopes?: list<string>,
     *     state?: string,
     *     nonce?: string,
     *     prompt?: string,
     *     login_hint?: string
     * } $options
     */
    public function authorizationUrl(array $options = []): string
    {
        $state = (string) ($options['state'] ?? self::randomString(24));
        $nonce = (string) ($options['nonce'] ?? self::randomString(24));

        /** @var list<string> $scopes */
        $scopes = $options['scopes'] ?? $this->config->scopes();
        if ($scopes === []) {
            throw new OAuthClientException('scopes 不能为空');
        }

        $params = [
            'response_type' => 'code',
            'client_id'     => $this->config->clientId(),
            'redirect_uri'  => $this->config->redirectUri(),
            'scope'         => implode(' ', $scopes),
            'state'         => $state,
        ];

        if (in_array('openid', $scopes, true)) {
            $params['nonce'] = $nonce;
        }

        $verifier = null;
        if ($this->config->isPublic()) {
            $verifier = self::randomString(48);
            $params['code_challenge'] = self::pkceChallenge($verifier);
            $params['code_challenge_method'] = 'S256';
        }

        if (isset($options['prompt']) && $options['prompt'] !== '') {
            $params['prompt'] = (string) $options['prompt'];
        }
        if (isset($options['login_hint']) && $options['login_hint'] !== '') {
            $params['login_hint'] = (string) $options['login_hint'];
        }

        $this->store->put($state, [
            'verifier'     => $verifier,
            'nonce'        => $params['nonce'] ?? null,
            'redirect_uri' => $this->config->redirectUri(),
        ]);

        return $this->config->authorizationEndpoint() . '?' . http_build_query($params);
    }

    /**
     * 处理授权回调：校验 state → 用 code 换令牌。
     *
     * 用户点「取消」时抛 OAuthServerException，请用 isAccessDenied() 判断。
     *
     * @param array<string, mixed>|null $query 默认取 $_GET
     */
    public function handleCallback(?array $query = null): TokenSet
    {
        $query ??= $_GET;
        /** @var array<string, mixed> $query */

        if (isset($query['error'])) {
            throw OAuthServerException::fromPayload([
                'error'             => (string) $query['error'],
                'error_description' => (string) ($query['error_description'] ?? ''),
            ], 400);
        }

        $state = (string) ($query['state'] ?? '');
        if ($state === '') {
            throw new OAuthClientException('回调缺少 state 参数，拒绝处理');
        }

        $payload = $this->store->pull($state);
        if ($payload === null) {
            throw new OAuthClientException('state 校验失败：已过期、已被使用或不属于当前会话');
        }

        $code = (string) ($query['code'] ?? '');
        if ($code === '') {
            throw new OAuthClientException('回调缺少 code 参数');
        }

        $form = [
            'grant_type'   => 'authorization_code',
            'code'         => $code,
            'redirect_uri' => (string) ($payload['redirect_uri'] ?? $this->config->redirectUri()),
        ];
        if (! empty($payload['verifier'])) {
            $form['code_verifier'] = (string) $payload['verifier'];
        }

        $this->lastNonce = isset($payload['nonce']) ? (string) $payload['nonce'] : null;

        return $this->requestToken($form);
    }

    /**
     * 刷新令牌。
     *
     * 平台启用了刷新轮换：返回的 refresh_token 是**新的**，必须立刻覆盖保存；
     * 继续使用旧 refresh_token 会让整条令牌链被撤销。
     */
    public function refresh(string $refreshToken): TokenSet
    {
        if ($refreshToken === '') {
            throw new OAuthClientException('refresh_token 不能为空');
        }

        // 刷新时不校验 nonce（本次签发不含 nonce）
        $previous = $this->lastNonce;
        $this->lastNonce = null;

        try {
            return $this->requestToken([
                'grant_type'    => 'refresh_token',
                'refresh_token' => $refreshToken,
            ]);
        } finally {
            $this->lastNonce = $previous;
        }
    }

    /** @return array<string, mixed> */
    public function userinfo(string $accessToken): array
    {
        if ($accessToken === '') {
            throw new OAuthClientException('access_token 不能为空');
        }

        $response = $this->http->request('GET', $this->config->userinfoEndpoint(), [
            'Authorization' => 'Bearer ' . $accessToken,
            'Accept'        => 'application/json',
        ]);

        if ($response->status === 401) {
            throw new OAuthServerException('invalid_token', 'access_token 无效或已过期', 401);
        }
        if (! $response->isSuccessful()) {
            throw new OAuthServerException(
                'server_error',
                '获取用户信息失败，HTTP ' . $response->status,
                $response->status
            );
        }

        return $response->json();
    }

    /**
     * 撤销令牌（RFC 7009）。按规范即使 token 不存在也视为成功。
     */
    public function revoke(string $token, string $hint = ''): void
    {
        $form = ['token' => $token];
        if ($hint === 'access_token' || $hint === 'refresh_token') {
            $form['token_type_hint'] = $hint;
        }

        $response = $this->http->request(
            'POST',
            $this->config->revocationEndpoint(),
            $this->authHeaders(),
            http_build_query($this->withClientId($form))
        );

        if (! $response->isSuccessful()) {
            $payload = $response->json();

            throw OAuthServerException::fromPayload($payload, $response->status);
        }
    }

    /**
     * 本地校验 id_token，返回 claims。
     *
     * 不传 $nonce 时自动使用本次授权生成的 nonce。
     *
     * @return array<string, mixed>
     */
    public function verifyIdToken(string $idToken, ?string $nonce = null, ?string $accessToken = null): array
    {
        return $this->verifier->verify($idToken, $nonce ?? $this->lastNonce, $accessToken);
    }

    /** PKCE S256：BASE64URL(SHA256(verifier)) */
    public static function pkceChallenge(string $verifier): string
    {
        return Base64Url::encode(hash('sha256', $verifier, true));
    }

    public static function randomString(int $bytes = 32): string
    {
        return Base64Url::encode(random_bytes($bytes));
    }

    /**
     * @param array<string, string> $form
     */
    private function requestToken(array $form): TokenSet
    {
        $response = $this->http->request(
            'POST',
            $this->config->tokenEndpoint(),
            $this->authHeaders(),
            http_build_query($this->withClientId($form))
        );

        $payload = $response->json();

        if (! $response->isSuccessful()) {
            throw OAuthServerException::fromPayload($payload, $response->status);
        }

        if (! isset($payload['access_token']) || (string) $payload['access_token'] === '') {
            throw new OAuthClientException('令牌响应缺少 access_token');
        }

        return TokenSet::fromArray($payload, $this->lastNonce);
    }

    /** @return array<string, string> */
    private function authHeaders(): array
    {
        $headers = [
            'Accept'       => 'application/json',
            'Content-Type' => 'application/x-www-form-urlencoded',
        ];

        if (! $this->config->isPublic()) {
            // RFC 6749 §2.3.1：client_id / secret 要先做 urlencode 再 base64
            $credentials = urlencode($this->config->clientId()) . ':' . urlencode($this->config->clientSecret());
            $headers['Authorization'] = 'Basic ' . base64_encode($credentials);
        }

        return $headers;
    }

    /**
     * 公共客户端没有 secret，按 RFC 6749 §3.2.1 必须在请求体里带上 client_id。
     *
     * @param array<string, string> $form
     *
     * @return array<string, string>
     */
    private function withClientId(array $form): array
    {
        if ($this->config->isPublic()) {
            $form['client_id'] = $this->config->clientId();
        }

        return $form;
    }
}