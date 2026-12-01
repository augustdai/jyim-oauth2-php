<?php

declare(strict_types=1);

namespace OrionJYIM\OAuth2Client\Store;

/**
 * 进程内实现，用于 CLI、单元测试，或自定义持久化前的占位。
 *
 * 注意：跨请求不可用，Web 场景请用 SessionStateStore 或自行实现 Redis 版本。
 */
final class ArrayStateStore implements StateStoreInterface
{
    /** @var array<string, array<string, mixed>> */
    private array $items = [];

    public function put(string $state, array $payload): void
    {
        $this->items[$state] = $payload;
    }

    public function pull(string $state): ?array
    {
        $payload = $this->items[$state] ?? null;
        unset($this->items[$state]);

        return $payload;
    }
}