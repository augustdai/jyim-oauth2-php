<?php

declare(strict_types=1);

namespace OrionJYIM\OAuth2Client\Exception;

use RuntimeException;

/**
 * SDK 本地问题（配置错误、state 校验失败、网络异常等），不是服务器返回的协议错误。
 */
class OAuthClientException extends RuntimeException
{
}