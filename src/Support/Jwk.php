<?php

declare(strict_types=1);

namespace OrionJYIM\OAuth2Client\Support;

use OrionJYIM\OAuth2Client\Exception\VerificationException;

/**
 * 把 JWKS 里的 RSA 公钥（n / e）还原成 PEM。
 *
 * 只支持 RSA，且只用于验签 —— 这是 OIDC 的常规路径。
 */
final class Jwk
{
    /** @param array<string, mixed> $jwk */
    public static function toPublicKeyPem(array $jwk): string
    {
        $kty = (string) ($jwk['kty'] ?? '');
        if ($kty !== 'RSA') {
            throw new VerificationException('不支持的密钥类型：' . $kty);
        }

        $n = Base64Url::decode((string) ($jwk['n'] ?? ''));
        $e = Base64Url::decode((string) ($jwk['e'] ?? ''));
        if ($n === '' || $e === '') {
            throw new VerificationException('JWKS 缺少 RSA 模数或指数');
        }

        $rsaKey = self::sequence(self::integer($n) . self::integer($e));

        // AlgorithmIdentifier: rsaEncryption (1.2.840.113549.1.1.1) + NULL
        $algorithm = self::sequence("\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x01\x01\x05\x00");
        $bitString = "\x03" . self::length(strlen($rsaKey) + 1) . "\x00" . $rsaKey;
        $spki = self::sequence($algorithm . $bitString);

        return "-----BEGIN PUBLIC KEY-----\n"
            . chunk_split(base64_encode($spki), 64, "\n")
            . "-----END PUBLIC KEY-----\n";
    }

    private static function sequence(string $content): string
    {
        return "\x30" . self::length(strlen($content)) . $content;
    }

    private static function integer(string $bytes): string
    {
        $bytes = ltrim($bytes, "\x00");
        if ($bytes === '') {
            $bytes = "\x00";
        }
        if (ord($bytes[0]) > 0x7f) {
            $bytes = "\x00" . $bytes;
        }

        return "\x02" . self::length(strlen($bytes)) . $bytes;
    }

    private static function length(int $length): string
    {
        if ($length < 0x80) {
            return chr($length);
        }

        $bytes = ltrim(pack('N', $length), "\x00");

        return chr(0x80 | strlen($bytes)) . $bytes;
    }
}