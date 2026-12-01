<?php

declare(strict_types=1);

namespace OrionJYIM\OAuth2Client\Store;

/**
 * 存放「发起授权时的临时状态」（state、PKCE verifier、nonce）。
 *
 * 必须在回调时能取回并**删除**，保证 state 一次性使用。
 */
interface StateStoreInterface
{
    /** @param array<string, mixed> $payload */
    public function put(string $state, array $payload): void;

    /**
     * 取出并删除；不存在返回 null。
     *
     * @return array<string, mixed>|null
     */
    public function pull(string $state): ?array;
}