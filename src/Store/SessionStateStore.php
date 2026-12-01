<?php

declare(strict_types=1);

namespace OrionJYIM\OAuth2Client\Store;

/**
 * 基于 PHP session 的默认实现，适合传统 Web 应用。
 *
 * 使用前必须已 session_start()。
 */
final class SessionStateStore implements StateStoreInterface
{
    private const KEY = 'orion_oauth2_states';

    public function __construct(private readonly string $namespace = self::KEY)
    {
    }

    public function put(string $state, array $payload): void
    {
        $bucket = $this->bucket();
        $bucket[$state] = $payload + ['created_at' => time()];
        $_SESSION[$this->namespace] = $bucket;
    }

    public function pull(string $state): ?array
    {
        $bucket = $this->bucket();
        if (! isset($bucket[$state])) {
            return null;
        }

        $payload = $bucket[$state];
        unset($bucket[$state]);
        $_SESSION[$this->namespace] = $bucket;

        // 超过 10 分钟的状态一律视为过期
        if (isset($payload['created_at']) && time() - (int) $payload['created_at'] > 600) {
            return null;
        }

        return is_array($payload) ? $payload : null;
    }

    /** @return array<string, array<string, mixed>> */
    private function bucket(): array
    {
        $bucket = $_SESSION[$this->namespace] ?? [];

        return is_array($bucket) ? $bucket : [];
    }
}