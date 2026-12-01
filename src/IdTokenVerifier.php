<?php

declare(strict_types=1);

namespace OrionJYIM\OAuth2Client;

use OrionJYIM\OAuth2Client\Exception\VerificationException;
use OrionJYIM\OAuth2Client\Support\Base64Url;
use OrionJYIM\OAuth2Client\Support\Jwk;

/**
 * id_token 本地校验：签名 + iss + aud + exp + nonce + at_hash。
 *
 * 这是**安全边界**：任何一项不通过都必须抛异常，不得使用 payload 中的任何内容。
 */
final class IdTokenVerifier
{
    public function __construct(
        private readonly Config $config,
        private readonly JwksCache $jwks,
    ) {
    }

    /**
     * @param string|null $expectedNonce 授权时传给授权端点的 nonce
     * @param string|null $accessToken   传入时会校验 at_hash（若 token 中含该 claim）
     *
     * @return array<string, mixed> 校验通过的 claims
     */
    public function verify(string $idToken, ?string $expectedNonce = null, ?string $accessToken = null): array
    {
        if ($idToken === '') {
            throw new VerificationException('id_token 为空');
        }

        $parts = explode('.', $idToken);
        if (count($parts) !== 3) {
            throw new VerificationException('id_token 不是合法的 JWS 格式');
        }

        [$encodedHeader, $encodedPayload, $encodedSignature] = $parts;

        $header = $this->decodeJson($encodedHeader, 'JOSE header');
        $claims = $this->decodeJson($encodedPayload, 'JWT payload');

        $alg = (string) ($header['alg'] ?? '');
        if ($alg !== 'RS256') {
            throw new VerificationException('拒绝非 RS256 签名算法：' . ($alg !== '' ? $alg : '(缺失)'));
        }

        $kid = (string) ($header['kid'] ?? '');
        if ($kid === '') {
            throw new VerificationException('JOSE header 缺少 kid');
        }

        $publicKey = Jwk::toPublicKeyPem($this->jwks->key($kid));
        $signature = Base64Url::decode($encodedSignature);
        $verified = openssl_verify(
            $encodedHeader . '.' . $encodedPayload,
            $signature,
            $publicKey,
            OPENSSL_ALGO_SHA256
        );
        if ($verified !== 1) {
            throw new VerificationException('id_token 签名校验失败');
        }

        $this->assertIssuer($claims);
        $this->assertAudience($claims);
        $this->assertLifetime($claims);
        $this->assertNonce($claims, $expectedNonce);

        if ($accessToken !== null && isset($claims['at_hash'])) {
            $this->assertAccessTokenHash($claims, $accessToken);
        }

        return $claims;
    }

    /** @param array<string, mixed> $claims */
    private function assertIssuer(array $claims): void
    {
        $issuer = (string) ($claims['iss'] ?? '');
        if ($issuer !== $this->config->issuer()) {
            throw new VerificationException(
                sprintf('iss 不匹配：期望 %s，实际 %s', $this->config->issuer(), $issuer !== '' ? $issuer : '(缺失)')
            );
        }
    }

    /** @param array<string, mixed> $claims */
    private function assertAudience(array $claims): void
    {
        $audience = $claims['aud'] ?? null;
        $allowed = is_array($audience) ? array_map('strval', $audience) : [(string) $audience];

        if (! in_array($this->config->clientId(), $allowed, true)) {
            throw new VerificationException('aud 不包含当前 client_id，该 id_token 不是签发给你的');
        }

        // 多受众时必须校验 azp
        if (is_array($audience) && count($allowed) > 1) {
            $azp = (string) ($claims['azp'] ?? '');
            if ($azp !== $this->config->clientId()) {
                throw new VerificationException('aud 为多值但 azp 不是当前 client_id');
            }
        }
    }

    /** @param array<string, mixed> $claims */
    private function assertLifetime(array $claims): void
    {
        $now = time();
        $skew = $this->config->clockSkew();

        if (! isset($claims['exp'])) {
            throw new VerificationException('id_token 缺少 exp');
        }
        if ($now - $skew >= (int) $claims['exp']) {
            throw new VerificationException('id_token 已过期');
        }

        if (isset($claims['iat']) && (int) $claims['iat'] > $now + $skew) {
            throw new VerificationException('id_token 的 iat 在未来，可能时钟不同步或被伪造');
        }

        if (isset($claims['nbf']) && $now + $skew < (int) $claims['nbf']) {
            throw new VerificationException('id_token 尚未生效（nbf）');
        }
    }

    /** @param array<string, mixed> $claims */
    private function assertNonce(array $claims, ?string $expectedNonce): void
    {
        if ($expectedNonce === null || $expectedNonce === '') {
            return;
        }

        $actual = (string) ($claims['nonce'] ?? '');
        if (! hash_equals($expectedNonce, $actual)) {
            throw new VerificationException('nonce 不匹配，可能是重放的 token');
        }
    }

    /** @param array<string, mixed> $claims */
    private function assertAccessTokenHash(array $claims, string $accessToken): void
    {
        $expected = Base64Url::encode(substr(hash('sha256', $accessToken, true), 0, 16));
        if (! hash_equals($expected, (string) $claims['at_hash'])) {
            throw new VerificationException('at_hash 不匹配，id_token 与 access_token 不是同一次签发');
        }
    }

    /** @return array<string, mixed> */
    private function decodeJson(string $encoded, string $what): array
    {
        $decoded = json_decode(Base64Url::decode($encoded), true);
        if (! is_array($decoded)) {
            throw new VerificationException($what . ' 不是合法 JSON');
        }

        return $decoded;
    }
}