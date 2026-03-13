# Synology Secure SignIn OTP 备份导出工具

一键从 Synology Secure SignIn 云端导出 OTP 备份数据。

## 功能

- ✅ OAuth 授权登录（自动浏览器授权）
- ✅ 下载加密备份数据
- ✅ 自动解密（libsodium XSalsa20-Poly1305）
- ✅ 导出 `otp_export.json`
- ✅ 生成二维码图片目录

## 快速开始

### 1. 安装依赖

```bash
pip install requests PyNaCl qrcode[pil]
```

### 2. 运行脚本

```bash
python synology_otp_export.py
```

### 3. 提供 Access Token 或完成授权

1. 脚本会自动打开浏览器（或显示授权 URL）
2. 更推荐直接提供现成的 `Access Token`
3. 如果走 OAuth 授权流程，浏览器会跳转到类似这样的 URL：
   ```
   https://securesignin.synology.com/account/login?code=<AUTH_CODE>&scope=...&state=...
   ```
4. 建议直接粘贴完整回调 URL，脚本会自动提取 `code`

   **示例**：
   ```
   完整 URL:
   https://securesignin.synology.com/account/login?code=<AUTH_CODE>&scope=...&state=...

   只需复制这部分:
   <AUTH_CODE>
   ```

5. 粘贴到终端并回车

### 4. 获取结果

默认只生成 2 类输出：

| 文件 | 说明 |
|------|------|
| `otp_export.json` | JSON 导出结果，包含 `otpauth_uri` |
| `otp_qr_codes/` | 每个 OTP 一张二维码图片 |

如果需要保留下载和解密中间文件，可使用：

```bash
python synology_otp_export.py --keep-intermediate --save-tokens
```

## 导入到其他应用

### 方法 1: 使用脚本生成的二维码图片

脚本默认会生成 `otp_qr_codes/` 目录，可直接逐个扫码导入。

### 方法 2: 使用 `otp_export.json`

从 `otp_export.json` 中读取 `otpauth_uri` 字段，导入或二次转换。

## 技术细节

### OAuth 配置（不涉及个人敏感信息）

OAUTH_CONFIG = {
    'issuer': 'https://identity.synology.com',
    'client_id': '0f3ab9a0-83ec-4190-b2cc-882faf0f6182',
    'redirect_uri': 'https://securesignin.synology.com/account/login',
    'scope': 'openid userinfo offline_access key storage'
}

### 加密算法

- **算法**: libsodium crypto_secretbox (XSalsa20-Poly1305)
- **密钥**: 32 字节（256 位）
- **Nonce**: 24 字节
- **格式**: Base64 URL-safe(nonce[24] + ciphertext + MAC)

### API 端点

```
基础 URL: https://account.synology.com

GET /oauth2/api/v1/storage/authenticator        # 备份数据
GET /oauth2/api/v1/storage/authenticator/metadata  # 元数据
GET /oauth2/api/v1/keyservice/key               # 加密密钥
```

## 故障排除

### PyNaCl 安装失败

```bash
# Windows
pip install PyNaCl

# Linux
sudo apt install python3-dev libsodium-dev
pip install PyNaCl

# macOS
brew install libsodium
pip install PyNaCl
```

### 浏览器未自动打开

手动复制终端显示的 URL 到浏览器。

### 找不到授权码

授权后的 URL 格式：
```
https://securesignin.synology.com/account/login?code=<AUTH_CODE>&scope=...
```

复制 `code=` 和 `&scope` 之间的部分。

### Token 交换失败

1. 确保复制的授权码完整且正确
2. 授权码只能使用一次，如果失败需要重新授权
3. 授权码与 `redirect_uri / client_id / code_verifier` 必须匹配
4. 更推荐直接使用 `Access Token`

### 401 Unauthorized

Token 已过期，重新运行脚本。

## 安全提示

⚠️ **重要**

- 生成的文件包含 OTP 密钥（敏感信息）
- 使用后请妥善保管或删除
- 不要上传到公共位置


## 使用场景

### 更换手机

1. 运行脚本导出 OTP
2. 生成二维码
3. 新手机扫描导入
4. 验证后删除文件


### 定期备份

1. 运行脚本导出
2. 加密存储 `otp_export.json`
3. 保存到安全位置

## 常见问题

**Q: 这个工具安全吗？**
A: 是的。所有操作在本地进行，使用官方 API 和真实加密算法。

**Q: 会被封号吗？**
A: 不会。使用标准 OAuth 流程和官方 API。

**Q: 导出后原来的 OTP 还能用吗？**
A: 能。导出只是复制数据，不影响原有 OTP。

**Q: 可以导出别人的 OTP 吗？**
A: 不可以。必须使用自己的账户登录。

## 许可

仅用于个人数据导出，遵守 Synology 服务条款。

- ✅ 允许：导出自己的 OTP 备份
- ❌ 禁止：未经授权访问他人数据
- ❌ 禁止：商业用途

## 版本

**v1.0** (2026-03-13)

- OAuth 授权登录
- 自动下载和解密
- 多格式导出
- 一键完成全流程

---

**免责声明**: 本工具仅供学习和个人数据导出使用。使用本工具即表示你同意自行承担所有风险。
