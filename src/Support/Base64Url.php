<?php

declare(strict_types=1);

namespace OrionJYIM\OAuth2Client\Support;

use OrionJYIM\OAuth2Client\Exception\OAuthClientException;

final class Base64Url
{
    public static function decode(string $value): string
    {
        $normalized = strtr($value, '-_', '+/');
        $padded = str_pad($normalized, (int) (ceil(strlen($normalized) / 4) * 4), '=');
        $decoded = base64_decode($padded, true);

        if ($decoded === false) {
            throw new OAuthClientException('Base64Url 解码失败');
        }

        return $decoded;
    }

    public static function encode(string $value): string
    {
        return rtrim(strtr(base64_encode($value), '+/', '-_'), '=');
    }
}