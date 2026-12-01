<?php

declare(strict_types=1);

namespace OrionJYIM\OAuth2Client\Http;

use OrionJYIM\OAuth2Client\Exception\OAuthClientException;

/**
 * 默认传输实现，仅依赖 ext-curl。
 */
final class CurlHttpClient implements HttpClientInterface
{
    public function __construct(
        private readonly int $timeout = 10,
        private readonly bool $verifyPeer = true,
    ) {
    }

    public function request(string $method, string $url, array $headers = [], ?string $body = null): HttpResponse
    {
        $ch = curl_init($url);
        if ($ch === false) {
            throw new OAuthClientException('无法初始化 HTTP 请求');
        }

        $lines = [];
        foreach ($headers as $name => $value) {
            $lines[] = $name . ': ' . $value;
        }

        curl_setopt_array($ch, [
            CURLOPT_CUSTOMREQUEST  => strtoupper($method),
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_FOLLOWLOCATION => false,
            CURLOPT_CONNECTTIMEOUT => $this->timeout,
            CURLOPT_TIMEOUT        => $this->timeout,
            CURLOPT_SSL_VERIFYPEER => $this->verifyPeer,
            CURLOPT_SSL_VERIFYHOST => $this->verifyPeer ? 2 : 0,
            CURLOPT_HTTPHEADER     => $lines,
            CURLOPT_HEADER         => false,
        ]);

        if ($body !== null) {
            curl_setopt($ch, CURLOPT_POSTFIELDS, $body);
        }

        $responseBody = curl_exec($ch);
        if ($responseBody === false) {
            $error = curl_error($ch);
            curl_close($ch);

            throw new OAuthClientException('请求授权服务器失败：' . $error);
        }

        $status = (int) curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
        curl_close($ch);

        return new HttpResponse($status, (string) $responseBody);
    }
}