<?php

declare(strict_types=1);

namespace OrionJYIM\OAuth2Client\Exception;

/**
 * 授权服务器按 RFC 6749 §5.2 返回的协议错误。
 *
 * $error 形如 invalid_grant / invalid_client / access_denied，
 * 处理逻辑应基于 $error 而不是 $description（后者是给人看的）。
 */
final class OAuthServerException extends OAuthClientException
{
    public function __construct(
        private readonly string $error,
        string $description = '',
        private readonly int $status = 400,
    ) {
        parent::__construct($description !== '' ? $description : $error, $status);
    }

    /** @param array<string, mixed> $payload */
    public static function fromPayload(array $payload, int $status = 400): self
    {
        $error = (string) ($payload['error'] ?? 'server_error');
        $description = (string) ($payload['error_description'] ?? '');

        return new self($error, $description, $status);
    }

    public function getError(): string
    {
        return $this->error;
    }

    public function getDescription(): string
    {
        return $this->getMessage();
    }

    public function getStatus(): int
    {
        return $this->status;
    }

    /** 用户点了「取消」，属于正常业务分支，不应记为异常 */
    public function isAccessDenied(): bool
    {
        return $this->error === 'access_denied';
    }

    /** 授权码/刷新令牌失效，需要引导用户重新登录 */
    public function isInvalidGrant(): bool
    {
        return $this->error === 'invalid_grant';
    }
}