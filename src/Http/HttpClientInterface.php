<?php

declare(strict_types=1);

namespace OrionJYIM\OAuth2Client\Http;

/**
 * HTTP 传输接口。
 *
 * 项目里已有 Guzzle / PSR-18 时，实现这个接口即可替换默认的 curl 实现，
 * SDK 不强依赖任何第三方 HTTP 库。
 */
interface HttpClientInterface
{
    /**
     * @param array<string, string> $headers
     */
    public function request(string $method, string $url, array $headers = [], ?string $body = null): HttpResponse;
}