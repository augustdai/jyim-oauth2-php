<?php

declare(strict_types=1);

/**
 * SDK 端到端集成测试：真实跑一遍「登录 → 授权 → 换令牌 → 验签 → 用户信息 → 刷新 → 撤销」。
 *
 * 用法：
 *   php tests/integration.php
 *
 * 可用环境变量：
 *   IDP_BASE      授权服务器地址，默认 http://127.0.0.1:9502
 *   IDP_APP_DIR   后端项目目录（用于自动创建测试客户端/用户），默认 ../oAuth2.0-api-php
 *   IDP_PHP       PHP 可执行文件，默认当前 PHP
 *   IDP_USER      IdP 用户账号（不填则自动创建 sdk_e2e_<ts>，密码 Test1234）
 *   IDP_PASS      上述账号密码
 *   CLIENT_ID     已有客户端 ID（提供则跳过创建）
 *   CLIENT_SECRET 上述客户端密钥（公共客户端留空）
 */

require __DIR__ . '/../vendor/autoload.php';

use OrionJYIM\OAuth2Client\Client;
use OrionJYIM\OAuth2Client\Config;
use OrionJYIM\OAuth2Client\Exception\OAuthServerException;
use OrionJYIM\OAuth2Client\Store\ArrayStateStore;

$base = rtrim(getenv('IDP_BASE') ?: 'http://127.0.0.1:9502', '/');
$appDir = getenv('IDP_APP_DIR') ?: realpath(__DIR__ . '/../../oAuth2.0-api-php');
$phpBin = getenv('IDP_PHP') ?: PHP_BINARY;
$redirectUri = 'http://127.0.0.1:18923/callback';

$passed = 0;
$failed = 0;

function check(string $label, string $expected, string $actual): void
{
    global $passed, $failed;
    if ($expected === $actual) {
        ++$passed;
        echo "PASS  {$label}\n";

        return;
    }
    ++$failed;
    echo "FAIL  {$label}\n        期望: {$expected}\n        实际: {$actual}\n";
}

/** @return array{0:int,1:string,2:string} status, location, body */
function http(string $method, string $url, array $options = []): array
{
    $ch = curl_init($url);
    curl_setopt_array($ch, [
        CURLOPT_CUSTOMREQUEST  => $method,
        CURLOPT_RETURNTRANSFER => true,
        CURLOPT_FOLLOWLOCATION => false,
        CURLOPT_HEADER         => false,
        CURLOPT_TIMEOUT        => 15,
        CURLOPT_HTTPHEADER     => $options['headers'] ?? [],
    ]);
    if (isset($options['jar'])) {
        curl_setopt($ch, CURLOPT_COOKIEJAR, $options['jar']);
        curl_setopt($ch, CURLOPT_COOKIEFILE, $options['jar']);
    }
    if (isset($options['body'])) {
        curl_setopt($ch, CURLOPT_POSTFIELDS, $options['body']);
    }
    $body = (string) curl_exec($ch);
    $status = (int) curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
    $location = (string) (curl_getinfo($ch, CURLINFO_REDIRECT_URL) ?: '');
    curl_close($ch);

    return [$status, $location, $body];
}

function jsonOf(string $body): array
{
    $decoded = json_decode($body, true);

    return is_array($decoded) ? $decoded : [];
}

function createFixture(string $appDir, string $phpBin, string $redirectUri): array
{
    $name = 'sdk-e2e-' . time();
    $cmd = sprintf(
        'cd %s && %s bin/hyperf.php oauth:create-client --name=%s --redirect-uri=%s --scopes=openid,profile,email 2>&1',
        escapeshellarg($appDir),
        escapeshellarg($phpBin),
        escapeshellarg($name),
        escapeshellarg($redirectUri)
    );
    $output = (string) shell_exec($cmd);

    if (! preg_match('/client_id\s*:\s*(\S+)/', $output, $idMatch)) {
        throw new RuntimeException("创建测试客户端失败：\n" . $output);
    }

    // email / phone 属敏感权限：注册时声明只是「登记」，还必须走审批才能被授权
    shell_exec(sprintf(
        'cd %s && %s bin/hyperf.php oauth:approve-scope --client=%s --scope=email,phone 2>&1',
        escapeshellarg($appDir),
        escapeshellarg($phpBin),
        escapeshellarg($idMatch[1])
    ));

    return [
        'client_id'     => $idMatch[1],
        'client_secret' => preg_match('/client_secret\s*:\s*(\S+)/', $output, $sMatch) ? $sMatch[1] : '',
        'name'          => $name,
    ];
}

function createUser(string $appDir, string $phpBin, string $username): void
{
    $cmd = sprintf(
        'cd %s && %s bin/hyperf.php oauth:create-user --username=%s --password=Test1234 --nickname=%s --email=%s 2>&1',
        escapeshellarg($appDir),
        escapeshellarg($phpBin),
        escapeshellarg($username),
        escapeshellarg('SDK 测试'),
        escapeshellarg($username . '@example.com')
    );
    shell_exec($cmd);
}

echo "== SDK 集成测试 ==\n目标：{$base}\n\n";

// 以 discovery 文档中的 issuer 为准（本地 IdP 可能登记为 localhost 而非 127.0.0.1）
[, , $discoveryBody] = http('GET', $base . '/.well-known/openid-configuration');
$discovery = jsonOf($discoveryBody);
$issuer = (string) ($discovery['issuer'] ?? '');
if ($issuer === '') {
    fwrite(STDERR, "无法从 {$base}/.well-known/openid-configuration 取得 issuer\n");

    exit(1);
}
// 后续所有请求都走 issuer 主机：SDK 按 issuer 拼端点，
// 混用 127.0.0.1 / localhost 会导致两份 oauth_sid Cookie，登录态与授权请求落在不同会话上。
$base = $issuer;
echo "issuer：{$issuer}\n\n";
check('discovery 返回 issuer', 'yes', preg_match('#^https?://#', $issuer) ? 'yes' : 'no');
check('discovery token_endpoint 可用', 'yes', isset($discovery['token_endpoint']) ? 'yes' : 'no');

$clientId = (string) (getenv('CLIENT_ID') ?: '');
$clientSecret = (string) getenv('CLIENT_SECRET') ?: '';

if ($clientId === '') {
    if (! is_string($appDir) || ! is_dir($appDir)) {
        fwrite(STDERR, "找不到后端目录（IDP_APP_DIR），且未提供 CLIENT_ID\n");

        exit(1);
    }
    $fixture = createFixture($appDir, $phpBin, $redirectUri);
    $clientId = $fixture['client_id'];
    $clientSecret = $fixture['client_secret'];
    echo "已创建测试客户端：{$clientId}\n\n";
}

$username = (string) (getenv('IDP_USER') ?: '');
$password = (string) (getenv('IDP_PASS') ?: 'Test1234');
if ($username === '') {
    $username = 'sdk_e2e_' . time();
    createUser((string) $appDir, $phpBin, $username);
    echo "已创建测试用户：{$username}\n\n";
}

$config = Config::fromArray([
    'issuer'        => $issuer,
    'client_id'     => $clientId,
    'client_secret' => $clientSecret,
    'redirect_uri'  => $redirectUri,
    'scopes'        => ['openid', 'profile', 'email'],
]);

$store = new ArrayStateStore();
$oauth = new Client($config, $store);

// ── 1. 生成授权地址 ────────────────────────────────────────
$authUrl = $oauth->authorizationUrl();
$query = [];
parse_str((string) parse_url($authUrl, PHP_URL_QUERY), $query);
$state = (string) ($query['state'] ?? '');

check('授权地址含 response_type=code', 'code', (string) ($query['response_type'] ?? ''));
check('授权地址含 state', 'yes', $state !== '' ? 'yes' : 'no');
check('授权地址含 nonce', 'yes', isset($query['nonce']) ? 'yes' : 'no');
check('机密客户端不带 PKCE', 'no', isset($query['code_challenge']) ? 'yes' : 'no');

// ── 2. 走登录流程 ──────────────────────────────────────────
$jar = tempnam(sys_get_temp_dir(), 'sdkjar');

[$status] = http('GET', $authUrl, ['jar' => $jar]);
check('未登录时 authorize 重定向', '302', (string) $status);

[, , $sessBody] = http('GET', $base . '/api/idp/session', ['jar' => $jar]);
$csrf = (string) (jsonOf($sessBody)['data']['csrf'] ?? '');

[$loginStatus] = http('POST', $base . '/api/idp/login', [
    'jar'     => $jar,
    'headers' => ['X-CSRF-Token: ' . $csrf],
    'body'    => http_build_query(['username' => $username, 'password' => $password]),
]);
check('JSON API 登录成功', '200', (string) $loginStatus);

[, , $sessBody] = http('GET', $base . '/api/idp/session', ['jar' => $jar]);
$csrf = (string) (jsonOf($sessBody)['data']['csrf'] ?? '');

// 登录后再访问一次 authorize，服务端才会把待确认请求写入会话（pending）
[$afterLoginStatus, $afterLoginLocation] = http('GET', $authUrl, ['jar' => $jar]);
check('登录后进入授权确认页', '302', (string) $afterLoginStatus);
check('确认页地址为 /consent', 'yes', str_contains($afterLoginLocation, '/consent') ? 'yes' : 'no');
if (! str_contains($afterLoginLocation, '/consent')) {
    echo '        实际 Location: ' . substr($afterLoginLocation, 0, 160) . "\n";
}

// ── 3. 同意授权，拿 code ──────────────────────────────────
[$decisionStatus, , $decisionBody] = http('POST', $base . '/api/idp/decision', [
    'jar'     => $jar,
    'headers' => ['X-CSRF-Token: ' . $csrf],
    'body'    => http_build_query(['decision' => 'approve']),
]);
check('授权决定提交成功', '200', (string) $decisionStatus);
if ($decisionStatus !== 200) {
    echo '        响应: ' . substr($decisionBody, 0, 300) . "\n";
}

$redirect = (string) (jsonOf($decisionBody)['data']['redirect'] ?? '');
$callbackQuery = [];
parse_str((string) parse_url($redirect, PHP_URL_QUERY), $callbackQuery);
check('回调地址带 code', 'yes', isset($callbackQuery['code']) ? 'yes' : 'no');
check('回调 state 与请求一致', $state, (string) ($callbackQuery['state'] ?? ''));

// ── 4. 换令牌 ─────────────────────────────────────────────
$token = $oauth->handleCallback($callbackQuery);
check('拿到 access_token', 'yes', $token->accessToken !== '' ? 'yes' : 'no');
check('拿到 refresh_token', 'yes', $token->hasRefreshToken() ? 'yes' : 'no');
check('拿到 id_token', 'yes', $token->idToken !== '' ? 'yes' : 'no');
check('expires_in 为 7200', '7200', (string) $token->expiresIn);

// ── 5. 验 id_token ────────────────────────────────────────
$claims = $oauth->verifyIdToken($token->idToken, null, $token->accessToken);
check('iss 校验通过', $issuer, (string) ($claims['iss'] ?? ''));
check('aud 校验通过', $clientId, (string) ($claims['aud'] ?? ''));
check('nonce 校验通过', (string) ($query['nonce'] ?? ''), (string) ($claims['nonce'] ?? ''));
check('sub 非空', 'yes', ($claims['sub'] ?? '') !== '' ? 'yes' : 'no');

// 篡改签名必须失败
$parts = explode('.', $token->idToken);
$tampered = $parts[0] . '.' . $parts[1] . '.' . substr($parts[2], 0, -4) . 'AAAA';
$tamperRejected = 'no';
try {
    $oauth->verifyIdToken($tampered);
} catch (Throwable) {
    $tamperRejected = 'yes';
}
check('篡改签名被拒绝', 'yes', $tamperRejected);

// 错误 aud 必须失败
$otherAudience = new Client(Config::fromArray([
    'issuer'        => $issuer,
    'client_id'     => 'client_not_yours',
    'client_secret' => $clientSecret,
    'redirect_uri'  => $redirectUri,
]), $store);
$audRejected = 'no';
try {
    $otherAudience->verifyIdToken($token->idToken);
} catch (Throwable) {
    $audRejected = 'yes';
}
check('aud 不匹配被拒绝', 'yes', $audRejected);

// ── 6. 用户信息 ───────────────────────────────────────────
$userinfo = $oauth->userinfo($token->accessToken);
check('userinfo sub 与 id_token 一致', (string) ($claims['sub'] ?? ''), (string) ($userinfo['sub'] ?? ''));
check('userinfo 含邮箱', 'yes', isset($userinfo['email']) ? 'yes' : 'no');
check('userinfo 含昵称', 'yes', isset($userinfo['name']) ? 'yes' : 'no');

// ── 7. 刷新轮换 ───────────────────────────────────────────
$refreshed = $oauth->refresh($token->refreshToken);
check('刷新得到新 access_token', 'yes', $refreshed->accessToken !== $token->accessToken ? 'yes' : 'no');
check('刷新轮换出新 refresh_token', 'yes', $refreshed->refreshToken !== $token->refreshToken ? 'yes' : 'no');

$reuseRejected = 'no';
$reuseCode = '';
try {
    $oauth->refresh($token->refreshToken);
} catch (OAuthServerException $e) {
    $reuseRejected = 'yes';
    $reuseCode = $e->getError();
}
check('旧 refresh_token 复用被拒', 'yes', $reuseRejected);
check('错误码为 invalid_grant', 'invalid_grant', $reuseCode);

// 复用触发整链撤销
$revokedAfterReuse = 'no';
try {
    $oauth->userinfo($refreshed->accessToken);
} catch (Throwable) {
    $revokedAfterReuse = 'yes';
}
check('复用后整链失效', 'yes', $revokedAfterReuse);

// ── 8. 撤销 ───────────────────────────────────────────────
$fresh = null;
try {
    // 重新走一次授权拿干净令牌
    $oauth2 = new Client($config, $store);
    $authUrl2 = $oauth2->authorizationUrl();

    // 已授权过会直接 302 回回调地址并带 code；首次则需再确认一次
    [, $location2] = http('GET', $authUrl2, ['jar' => $jar]);
    $q2 = [];
    parse_str((string) parse_url($location2, PHP_URL_QUERY), $q2);

    if (! isset($q2['code'])) {
        [, , $sessBody] = http('GET', $base . '/api/idp/session', ['jar' => $jar]);
        $csrf = (string) (jsonOf($sessBody)['data']['csrf'] ?? '');
        [, , $decisionBody] = http('POST', $base . '/api/idp/decision', [
            'jar'     => $jar,
            'headers' => ['X-CSRF-Token: ' . $csrf],
            'body'    => http_build_query(['decision' => 'approve']),
        ]);
        $q2 = [];
        parse_str(
            (string) parse_url((string) (jsonOf($decisionBody)['data']['redirect'] ?? ''), PHP_URL_QUERY),
            $q2
        );
    }

    $fresh = $oauth2->handleCallback($q2);

    $oauth2->revoke($fresh->accessToken, 'access_token');
    $afterRevoke = 'no';
    try {
        $oauth2->userinfo($fresh->accessToken);
    } catch (Throwable) {
        $afterRevoke = 'yes';
    }
    check('撤销后 userinfo 401', 'yes', $afterRevoke);
} catch (Throwable $e) {
    check('撤销流程', 'ok', '异常：' . $e->getMessage());
}

// ── 9. 公共客户端 PKCE ────────────────────────────────────
$publicClient = new Client(Config::fromArray([
    'issuer'       => $issuer,
    'client_id'    => $clientId, // 用同一 client 演示，实际应为 public 类型
    'redirect_uri' => $redirectUri,
]));
$pkceUrl = $publicClient->authorizationUrl();
$pkceQuery = [];
parse_str((string) parse_url($pkceUrl, PHP_URL_QUERY), $pkceQuery);
check('公共客户端带 code_challenge', 'yes', isset($pkceQuery['code_challenge']) ? 'yes' : 'no');
check('challenge 方法为 S256', 'S256', (string) ($pkceQuery['code_challenge_method'] ?? ''));
check(
    'challenge 计算正确',
    'yes',
    Client::pkceChallenge('abc123') === rtrim(strtr(base64_encode(hash('sha256', 'abc123', true)), '+/', '-_'), '=')
        ? 'yes' : 'no'
);

@unlink($jar);

echo "\n================ 汇总 ================\n";
echo "PASS: {$passed}    FAIL: {$failed}\n";
echo $failed === 0 ? "全部通过\n" : "存在失败\n";

exit($failed === 0 ? 0 : 1);