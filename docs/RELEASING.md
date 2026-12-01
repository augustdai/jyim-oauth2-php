# 发布 SDK 到 Packagist

本仓库已按 Composer 库规范整理好元数据，剩下的是「打 tag → 推远端 → 提交 Packagist」三步。
Packagist 需要**仓库可公开访问**。本仓库托管在 GitHub：`https://github.com/augustdai/jyim-oauth2-php`。

---

## 0. 发布前自检

```bash
cd oauth2-client-php

# 1) composer.json 合法
composer validate --strict

# 2) 真实跑一遍端到端（会自建测试客户端与用户）
php tests/integration.php      # 期望 PASS: 35  FAIL: 0

# 3) 干跑打包，确认没把 vendor/tests 带进去
composer archive --format=zip --dir=/tmp/dist
unzip -l /tmp/dist/*.zip | head -30
```

`tests/`、`.gitignore`、`.gitattributes` 已通过 `export-ignore` 从发布包中排除，
`vendor/` 在 `.gitignore` 里，不会被提交。

---

## 1. 打 tag 并推送

```bash
git add -A
git commit -m "chore: 发布 v1.0.0"
git tag -a v1.0.0 -m "v1.0.0 首个稳定版"
git push origin main --tags
```

> 版本号遵循语义化版本：修 bug 发 `1.0.1`，加能力发 `1.1.0`，破坏性改动发 `2.0.0`。
> Packagist 只认 **tag**，不认分支；tag 名要与 `composer.json` 里不冲突（`version` 字段留空即可）。

---

## 2. 提交到 Packagist

1. 用 GitHub / Gitee 账号登录 <https://packagist.org>
2. 打开 <https://packagist.org/packages/submit>
3. 填仓库地址：`https://github.com/augustdai/jyim-oauth2-php`
4. 点 **Check** → **Submit**
5. 首次提交后建议给仓库加 **webhook**，之后打 tag 自动更新版本：
   - 页面里复制 `https://packagist.org/api/github?username=<你的用户名>&apiToken=<你的 token>`
   - 到 GitHub 仓库 → Settings → Webhooks → Add webhook，
     Payload URL 填上面的地址，Content type 选 `application/json`，
     事件只勾 **Let me select individual events** → **Branch or tag creation**

---

## 3. 安装验证

```bash
composer require augustdai/jyim-oauth2-php
```

最小用法：

```php
use OrionJYIM\OAuth2Client\Client;
use OrionJYIM\OAuth2Client\Config;
use OrionJYIM\OAuth2Client\Store\SessionStateStore;

$config = Config::fromArray([
    'issuer'        => 'https://oauth2.amin.wiki',
    'client_id'     => getenv('ORION_CLIENT_ID'),
    'client_secret' => getenv('ORION_CLIENT_SECRET'),   // 公共客户端留空
    'redirect_uri'  => 'https://your-app.com/oauth/callback',
    'scopes'        => ['openid', 'profile'],
]);

$client = new Client($config, new SessionStateStore());
```

> 目录里 `composer.json` 的 `name` 字段决定包名，当前是 `augustdai/jyim-oauth2-php`。
> 若要改包名，必须在**第一次提交 Packagist 之前**改完——包名一旦注册不能改。

---

## 4. 每次发版的固定动作

```bash
# 1. 改代码 + 跑测试
php tests/integration.php

# 2. 更新 README 里的版本说明与 CHANGELOG（如有）
git commit -am "feat: xxx"

# 3. 打 tag 推送
git tag -a v1.1.0 -m "v1.1.0"
git push origin main --tags
```

配了 webhook 的话，推 tag 后 Packagist 会在几秒内自动拉取新版本；
没配就去包页面点 **Update**。

---

## 5. 常见坑

| 现象 | 原因 |
|---|---|
| Packagist 报 `Could not find a composer.json` | 仓库根不是库根，或仓库私有 |
| 提交后没有版本 | 没打 tag，只有分支 |
| `composer require` 找不到包 | 存在几分钟延迟；确认包名大小写与 Packagist 一致（全小写） |
| 安装下来缺文件 | `export-ignore` 写错了，用 `composer archive` 干跑验证 |
| 用户 PHP 8.1 装不上 | `require.php` 与实际语法不符，CI 里跑一下 8.1 |