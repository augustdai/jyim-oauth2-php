<?php

declare(strict_types=1);

namespace OrionJYIM\OAuth2Client\Exception;

/**
 * id_token 校验失败（签名、iss、aud、exp、nonce 任一不通过）。
 *
 * 这是**安全边界**：抛出即意味着不得信任该 token 中的任何内容。
 */
final class VerificationException extends OAuthClientException
{
}