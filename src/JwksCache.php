<?php

declare(strict_types=1);

namespace OrionJYIM\OAuth2Client;

use OrionJYIM\OAuth2Client\Exception\OAuthClientException;
use OrionJYIM\OAuth2Client\Http\HttpClientInterface;

/**
 * JWKS 公钥缓存。
 *
 * 认证服务器可能轮换密钥，因此策略是：
 * 1. 内存命中直接用；
 * 2. 文件缓存未过期直接用；
 * 3. 都未命中则回源，回源失败但有过期缓存时**降级使用**（避免一次网络抖动导致全站登录失败）。
 */
final class JwksCache
{
    /** @var list<array<string, mixed>> */
    private array $keys = [];

    private int $fetchedAt = 0;

    public function __construct(
        private readonly HttpClientInterface $http,
        private readonly string $jwksUri,
        private readonly ?string $cacheFile = null,
        private readonly int $ttl = 3600,
    ) {
    }

    /**
     * 按 kid 取公钥；找不到时强制回源一次（可能是密钥轮换）。
     *
     * @return array<string, mixed>
     */
    public function key(string $kid): array
    {
        $this->ensureLoaded();

        $found = $this->find($kid);
        if ($found !== null) {
            return $found;
        }

        $this->refresh(true);

        $found = $this->find($kid);
        if ($found === null) {
            throw new OAuthClientException('JWKS 中找不到 kid=' . $kid . ' 的公钥');
        }

        return $found;
    }

    /** @return array<string, mixed>|null */
    private function find(string $kid): ?array
    {
        foreach ($this->keys as $key) {
            if (($key['kid'] ?? null) === $kid) {
                return $key;
            }
        }

        // 只有一个密钥且未标 kid 时，按唯一候选处理
        if (count($this->keys) === 1 && ! isset($this->keys[0]['kid'])) {
            return $this->keys[0];
        }

        return null;
    }

    private function ensureLoaded(): void
    {
        if ($this->keys !== [] && time() - $this->fetchedAt < $this->ttl) {
            return;
        }

        if ($this->loadFromFile()) {
            return;
        }

        $this->refresh(false);
    }

    private function loadFromFile(): bool
    {
        if ($this->cacheFile === null || ! is_file($this->cacheFile)) {
            return false;
        }

        $raw = @file_get_contents($this->cacheFile);
        if ($raw === false) {
            return false;
        }

        $data = json_decode($raw, true);
        if (! is_array($data) || ! isset($data['keys'], $data['fetched_at'])) {
            return false;
        }

        $this->keys = is_array($data['keys']) ? array_values($data['keys']) : [];
        $this->fetchedAt = (int) $data['fetched_at'];

        return true;
    }

    private function refresh(bool $throwOnFailure): void
    {
        try {
            $response = $this->http->request('GET', $this->jwksUri, ['Accept' => 'application/json']);
            if (! $response->isSuccessful()) {
                throw new OAuthClientException('获取 JWKS 失败，HTTP ' . $response->status);
            }

            $data = $response->json();
            $keys = $data['keys'] ?? null;
            if (! is_array($keys) || $keys === []) {
                throw new OAuthClientException('JWKS 响应中没有可用公钥');
            }

            $this->keys = array_values($keys);
            $this->fetchedAt = time();

            if ($this->cacheFile !== null) {
                @file_put_contents(
                    $this->cacheFile,
                    json_encode(['fetched_at' => $this->fetchedAt, 'keys' => $this->keys]),
                    LOCK_EX
                );
            }
        } catch (OAuthClientException $e) {
            if ($this->keys !== []) {
                return; // 降级使用过期缓存
            }
            if ($throwOnFailure) {
                throw $e;
            }

            throw $e;
        }
    }
}