<?php

declare(strict_types=1);

namespace OrionJYIM\OAuth2Client;

/**
 * 一次授权/刷新得到的一组令牌。
 *
 * 注意：access_token 与 refresh_token 都是**不透明字符串**，不是 JWT，不要解析。
 */
final class TokenSet
{
    private function __construct(
        public readonly string $accessToken,
        public readonly string $refreshToken,
        public readonly string $idToken,
        public readonly int $expiresIn,
        public readonly string $scope,
        public readonly int $obtainedAt,
        public readonly ?string $nonce,
    ) {
    }

    /** @param array<string, mixed> $payload */
    public static function fromArray(array $payload, ?string $nonce = null): self
    {
        return new self(
            (string) ($payload['access_token'] ?? ''),
            (string) ($payload['refresh_token'] ?? ''),
            (string) ($payload['id_token'] ?? ''),
            (int) ($payload['expires_in'] ?? 0),
            (string) ($payload['scope'] ?? ''),
            time(),
            $nonce,
        );
    }

    /** 绝对过期时间戳（本地时钟） */
    public function expiresAt(): int
    {
        return $this->obtainedAt + $this->expiresIn;
    }

    /**
     * @param int $skew 提前多少秒视为过期（建议 60，避免边界失效）
     */
    public function isExpired(int $skew = 60): bool
    {
        return $this->expiresIn > 0 && time() >= $this->expiresAt() - $skew;
    }

    public function hasRefreshToken(): bool
    {
        return $this->refreshToken !== '';
    }

    /** @return list<string> */
    public function scopes(): array
    {
        return array_values(array_filter(explode(' ', $this->scope)));
    }

    /**
     * 持久化用。refresh_token 每次刷新都会变，务必覆盖保存。
     *
     * @return array<string, mixed>
     */
    public function toArray(): array
    {
        return [
            'access_token'  => $this->accessToken,
            'refresh_token' => $this->refreshToken,
            'id_token'      => $this->idToken,
            'expires_in'    => $this->expiresIn,
            'scope'         => $this->scope,
            'obtained_at'   => $this->obtainedAt,
        ];
    }

    /** 还原（例如从 session / 数据库读出的数组） */
    public static function fromStorage(array $data): self
    {
        return new self(
            (string) ($data['access_token'] ?? ''),
            (string) ($data['refresh_token'] ?? ''),
            (string) ($data['id_token'] ?? ''),
            (int) ($data['expires_in'] ?? 0),
            (string) ($data['scope'] ?? ''),
            (int) ($data['obtained_at'] ?? 0),
            null,
        );
    }
}