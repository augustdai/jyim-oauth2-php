<?php

declare(strict_types=1);

namespace OrionJYIM\OAuth2Client;

use InvalidArgumentException;

/**
 * 客户端配置。构造时一次性校验，避免把错误配置带到运行时。
 */
final class Config
{
    /** @param list<string> $scopes */
    private function __construct(
        private readonly string $issuer,
        private readonly string $clientId,
        private readonly string $clientSecret,
        private readonly string $redirectUri,
        private readonly array $scopes,
        private readonly int $clockSkew,
    ) {
    }

    /**
     * @param array{
     *     issuer: string,
     *     client_id: string,
     *     client_secret?: string,
     *     redirect_uri: string,
     *     scopes?: list<string>,
     *     clock_skew?: int
     * } $options
     */
    public static function fromArray(array $options): self
    {
        $issuer = rtrim(trim((string) ($options['issuer'] ?? '')), '/');
        if ($issuer === '' || ! preg_match('#^https?://#i', $issuer)) {
            throw new InvalidArgumentException('issuer 必须是完整地址，例如 https://oauth2.amin.wiki');
        }

        $clientId = trim((string) ($options['client_id'] ?? ''));
        if ($clientId === '') {
            throw new InvalidArgumentException('client_id 不能为空');
        }

        $redirectUri = trim((string) ($options['redirect_uri'] ?? ''));
        if ($redirectUri === '') {
            throw new InvalidArgumentException('redirect_uri 不能为空');
        }

        /** @var list<string> $scopes */
        $scopes = array_values(array_filter(array_map(
            static fn ($s): string => trim((string) $s),
            (array) ($options['scopes'] ?? ['openid', 'profile'])
        )));
        if ($scopes === []) {
            throw new InvalidArgumentException('scopes 至少需要一项，且必须包含 openid');
        }

        return new self(
            $issuer,
            $clientId,
            trim((string) ($options['client_secret'] ?? '')),
            $redirectUri,
            $scopes,
            max(0, (int) ($options['clock_skew'] ?? 60)),
        );
    }

    public function issuer(): string
    {
        return $this->issuer;
    }

    public function clientId(): string
    {
        return $this->clientId;
    }

    public function clientSecret(): string
    {
        return $this->clientSecret;
    }

    public function redirectUri(): string
    {
        return $this->redirectUri;
    }

    /** @return list<string> */
    public function scopes(): array
    {
        return $this->scopes;
    }

    public function clockSkew(): int
    {
        return $this->clockSkew;
    }

    /** 公共客户端（SPA / 原生 App / 桌面端）没有 secret，必须走 PKCE */
    public function isPublic(): bool
    {
        return $this->clientSecret === '';
    }

    public function authorizationEndpoint(): string
    {
        return $this->issuer . '/oauth/authorize';
    }

    public function tokenEndpoint(): string
    {
        return $this->issuer . '/oauth/token';
    }

    public function userinfoEndpoint(): string
    {
        return $this->issuer . '/oauth/userinfo';
    }

    public function revocationEndpoint(): string
    {
        return $this->issuer . '/oauth/revoke';
    }

    public function jwksUri(): string
    {
        return $this->issuer . '/oauth/jwks.json';
    }
}