#!/usr/bin/env python3
"""
Synology Secure SignIn - OTP 备份完整导出工具
功能：OAuth 登录 → 下载备份 → 解密数据 → 导出标准格式

作者：codex & claude
版本：1.0
"""

import requests
import argparse
import urllib.parse
import secrets
import hashlib
import base64
import json
import os
import re
import sys
import webbrowser

try:
    from nacl.secret import SecretBox
    NACL_AVAILABLE = True
except ImportError:
    NACL_AVAILABLE = False
    print("[!] 警告: PyNaCl 未安装，无法解密数据")
    print("    安装命令: pip install PyNaCl")

try:
    import qrcode
    QRCODE_AVAILABLE = True
except ImportError:
    QRCODE_AVAILABLE = False
    print("[!] 警告: qrcode 未安装，无法生成二维码图片")
    print("    安装命令: pip install qrcode[pil]")

# ============================================================================
# OAuth 配置
# ============================================================================

OAUTH_CONFIG = {
    'issuer': 'https://identity.synology.com',
    'client_id': '0f3ab9a0-83ec-4190-b2cc-882faf0f6182',
    'redirect_uri': 'https://securesignin.synology.com/account/login',
    'scope': 'openid userinfo offline_access key storage'
}

API_BASE_URL = 'https://account.synology.com'
BACKUP_ENDPOINTS = {
    'data': '/oauth2/api/v1/storage/authenticator',
    'metadata': '/oauth2/api/v1/storage/authenticator/metadata',
    'key': '/oauth2/api/v1/keyservice/key'
}

# ============================================================================
# OAuth 授权码流程
# ============================================================================

class SynologyOAuthClient:
    """Synology OAuth 客户端"""

    def __init__(self):
        self.config = OAUTH_CONFIG
        self.issuer = self.config['issuer']
        self.client_id = self.config['client_id']
        self.redirect_uri = self.config['redirect_uri']
        self.scope = self.config['scope']

        self.authorization_endpoint = f"{self.issuer}/oauth2/auth"
        self.token_endpoint = f"{self.issuer}/oauth2/token"

        self.code_verifier = None
        self.code_challenge = None
        self.state = None
        self.access_token = None
        self.refresh_token = None

        self.session = requests.Session()

    def generate_pkce(self):
        """生成 PKCE 参数"""
        self.code_verifier = base64.urlsafe_b64encode(secrets.token_bytes(32)).decode('utf-8').rstrip('=')
        challenge_bytes = hashlib.sha256(self.code_verifier.encode('utf-8')).digest()
        self.code_challenge = base64.urlsafe_b64encode(challenge_bytes).decode('utf-8').rstrip('=')
        self.state = secrets.token_urlsafe(32)

    def get_authorization_url(self):
        """构建授权 URL"""
        self.generate_pkce()
        params = {
            'client_id': self.client_id,
            'response_type': 'code',
            'redirect_uri': self.redirect_uri,
            'scope': self.scope,
            'state': self.state,
            'code_challenge': self.code_challenge,
            'code_challenge_method': 'S256',
            'prompt': 'consent',
        }
        return f"{self.authorization_endpoint}?{urllib.parse.urlencode(params)}"

    @staticmethod
    def extract_authorization_code(user_input):
        """从授权码或完整回调 URL 中提取 code 参数"""
        user_input = user_input.strip()
        if not user_input:
            return ""
        if "code=" not in user_input:
            return user_input.split('&')[0].split('#')[0]

        parsed = urllib.parse.urlparse(user_input)
        query = urllib.parse.parse_qs(parsed.query)
        code_values = query.get('code')
        if code_values:
            return code_values[0]

        fragment = urllib.parse.parse_qs(parsed.fragment)
        code_values = fragment.get('code')
        if code_values:
            return code_values[0]
        return user_input

    def explain_exchange_failure(self, response):
        """输出更清晰的授权码交换失败原因"""
        print(f"[!] Token 交换失败: {response.status_code}")
        try:
            payload = response.json()
        except Exception:
            payload = None

        print(f"    响应: {response.text}")
        if not isinstance(payload, dict):
            return

        error = payload.get('error')
        description = payload.get('error_description', '')
        if error == 'invalid_grant':
            print("    说明: 授权码无效、已过期、已被使用，或与本次请求参数不匹配。")
            print("    常见原因:")
            print("      - 复制的 code 不是本次脚本刚生成授权链接得到的")
            print("      - 该 code 已被回调页或浏览器流程先兑换过一次")
            print("      - redirect_uri / client_id / code_verifier 与签发 code 时不一致")
            print("      - code 过期（授权码通常生命周期很短）")
            if 'already been used' in description:
                print("    重点: 这次报错明确提示该授权码已经被使用过。")
        elif error == 'invalid_client':
            print("    说明: client_id 或客户端配置不被服务端接受。")
        elif error == 'invalid_request':
            print("    说明: 请求参数缺失或格式不正确。")

    def exchange_code(self, code):
        """交换授权码获取 token"""
        data = {
            'grant_type': 'authorization_code',
            'code': code,
            'redirect_uri': self.redirect_uri,
            'client_id': self.client_id,
            'code_verifier': self.code_verifier,
        }

        try:
            response = self.session.post(self.token_endpoint, data=data)
            if response.status_code == 200:
                token_data = response.json()
                self.access_token = token_data.get('access_token')
                self.refresh_token = token_data.get('refresh_token')
                return True
            else:
                self.explain_exchange_failure(response)
                return False
        except Exception as e:
            print(f"[!] 异常: {e}")
            return False

    def login_manual(self):
        """手动登录（用户复制授权码）"""
        auth_url = self.get_authorization_url()

        print("\n" + "="*70)
        print("请在浏览器中打开以下 URL 进行授权:")
        print("="*70)
        print(f"\n{auth_url}\n")
        print("="*70)
        print("\n授权后，浏览器会跳转到一个新的 URL，格式如下:")
        print("https://securesignin.synology.com/account/login?code=XXXXX&scope=...&state=...")
        print("\n建议直接粘贴完整回调 URL；脚本会自动提取 code。")
        print("如果只粘贴授权码本身，也可以。")
        print("\n注意: 该方式不稳定，code 很可能被回调页先消费。能直接拿到 access_token 时，优先使用 access_token。")
        print("="*70 + "\n")

        # 尝试自动打开浏览器
        try:
            webbrowser.open(auth_url)
            print("[*] 已尝试自动打开浏览器")
        except:
            print("[!] 无法自动打开浏览器，请手动复制上面的 URL")

        print()
        code = input("请粘贴授权码: ").strip()

        if not code:
            print("[!] 授权码不能为空")
            return False

        code = self.extract_authorization_code(code)

        print(f"\n[*] 正在交换授权码...")
        return self.exchange_code(code)


# ============================================================================
# 备份下载
# ============================================================================

class SynologyBackupDownloader:
    """Synology 备份下载器"""

    def __init__(self, access_token):
        self.access_token = access_token
        self.session = requests.Session()
        self.session.headers.update({
            'Authorization': f'Bearer {access_token}',
            'User-Agent': 'Synology Secure SignIn/1.3.0',
            'Accept': 'application/json'
        })

    @staticmethod
    def explain_api_failure(response, action):
        print(f"[!] {action}失败: HTTP {response.status_code}")
        if response.text:
            print(f"    响应: {response.text[:500]}")
        if response.status_code == 401:
            print("    说明: access_token 无效、过期，或 scope 不足。")
        elif response.status_code == 403:
            print("    说明: 当前 token 没有访问备份服务的权限。")

    def download_backup_data(self):
        """下载备份数据"""
        url = f"{API_BASE_URL}{BACKUP_ENDPOINTS['data']}"
        try:
            response = self.session.get(url)
            if response.status_code != 200:
                self.explain_api_failure(response, "下载备份数据")
                return None
            return response.json()
        except Exception as e:
            print(f"[!] 下载备份数据失败: {e}")
            return None

    def download_metadata(self):
        """下载元数据"""
        url = f"{API_BASE_URL}{BACKUP_ENDPOINTS['metadata']}"
        try:
            response = self.session.get(url)
            if response.status_code != 200:
                self.explain_api_failure(response, "下载元数据")
                return None
            return response.json()
        except Exception as e:
            print(f"[!] 下载元数据失败: {e}")
            return None

    def download_key(self):
        """下载加密密钥"""
        url = f"{API_BASE_URL}{BACKUP_ENDPOINTS['key']}"
        try:
            response = self.session.get(url)
            if response.status_code != 200:
                self.explain_api_failure(response, "下载加密密钥")
                return None
            return response.json()
        except Exception as e:
            print(f"[!] 下载密钥失败: {e}")
            return None

    def save_to_file(self, data, filename):
        """保存到文件"""
        with open(filename, 'w', encoding='utf-8') as f:
            json.dump(data, f, indent=2, ensure_ascii=False)
        print(f"    [+] 已保存: {filename}")

    def download_all(self, output_dir='.', keep_intermediate=False):
        """下载所有数据"""
        print("\n" + "="*70)
        print("步骤 2: 下载备份数据")
        print("="*70 + "\n")

        results = {}

        print("[1/3] 下载备份数据...")
        backup_data = self.download_backup_data()
        if backup_data:
            if keep_intermediate:
                self.save_to_file(backup_data, f"{output_dir}/backup_data.json")
            results['backup_data'] = backup_data
        else:
            print("    [!] 失败")
            return None

        print("\n[2/3] 下载元数据...")
        metadata = self.download_metadata()
        if metadata:
            if keep_intermediate:
                self.save_to_file(metadata, f"{output_dir}/backup_metadata.json")
            results['metadata'] = metadata
        else:
            print("    [!] 失败")

        print("\n[3/3] 下载加密密钥...")
        key = self.download_key()
        if key:
            if keep_intermediate:
                self.save_to_file(key, f"{output_dir}/encryption_key.json")
            results['key'] = key
        else:
            print("    [!] 失败")
            return None

        return results


# ============================================================================
# 数据解密
# ============================================================================

class SynologyBackupDecryptor:
    """Synology 备份解密器（libsodium XSalsa20-Poly1305）"""

    @staticmethod
    def decrypt_backup(backup_data, encryption_key):
        """
        解密 Synology 备份数据

        算法: libsodium crypto_secretbox (XSalsa20-Poly1305)
        格式: Base64 URL-safe(nonce[24] + ciphertext + MAC)
        """
        if not NACL_AVAILABLE:
            print("\n[!] PyNaCl 未安装，无法解密")
            print("    安装命令: pip install PyNaCl")
            return None

        print("\n" + "="*70)
        print("步骤 3: 解密备份数据")
        print("="*70 + "\n")

        try:
            # 1. 解码密钥（标准 Base64）
            print("[1/4] 解码加密密钥...")
            key = base64.b64decode(encryption_key['key'])
            print(f"    密钥长度: {len(key)} 字节 ({len(key)*8} 位)")

            # 2. 解码备份数据（URL-safe Base64）
            print("[2/4] 解码备份数据...")
            enc = backup_data['data']
            raw = base64.urlsafe_b64decode(enc + "=" * ((4 - len(enc) % 4) % 4))
            print(f"    加密数据长度: {len(raw)} 字节")

            # 3. 提取 nonce 和密文
            print("[3/4] 提取 nonce 和密文...")
            nonce = raw[:24]
            ciphertext = raw[24:]
            print(f"    Nonce: {len(nonce)} 字节")
            print(f"    密文: {len(ciphertext)} 字节")

            # 4. 解密（XSalsa20-Poly1305）
            print("[4/4] 使用 XSalsa20-Poly1305 解密...")
            box = SecretBox(key)
            plaintext = box.decrypt(ciphertext, nonce).decode('utf-8')
            print("    [+] 解密成功！")

            # 解析 JSON
            result = json.loads(plaintext)
            return result

        except Exception as e:
            print(f"\n[!] 解密失败: {e}")
            import traceback
            traceback.print_exc()
            return None


# ============================================================================
# 数据导出
# ============================================================================

class OTPExporter:
    """OTP 数据导出器"""

    @staticmethod
    def build_records(decrypted_data):
        """构建导出记录，默认包含 otpauth URI"""
        otp_list = decrypted_data.get('otp_list', [])

        if not otp_list:
            return []

        records = []
        for otp in otp_list:
            issuer = otp.get('issuer', 'Unknown')
            label = otp.get('label', otp.get('account', 'Unknown'))
            secret = otp.get('secret', '')
            algorithm = otp.get('algorithm', 'SHA1')
            digits = otp.get('digits', 6)
            period = otp.get('period', 30)
            custom_name = otp.get('custom_name', '')

            if not secret:
                continue

            display_label = custom_name if custom_name else label
            label_part = f"{issuer}:{display_label}" if issuer else display_label
            params = {
                'secret': secret,
                'issuer': issuer,
                'algorithm': algorithm,
                'digits': str(digits),
                'period': str(period)
            }

            uri = f"otpauth://totp/{urllib.parse.quote(label_part)}?{urllib.parse.urlencode(params)}"
            records.append({
                'name': display_label,
                'issuer': issuer,
                'label': label,
                'secret': secret,
                'algorithm': algorithm,
                'digits': digits,
                'period': period,
                'type': 'TOTP',
                'otpauth_uri': uri,
            })
        return records

    @staticmethod
    def export_to_json(records, output_file='otp_export.json'):
        """导出为简化 JSON 格式"""
        with open(output_file, 'w', encoding='utf-8') as f:
            json.dump(records, f, indent=2, ensure_ascii=False)

        return records

    @staticmethod
    def sanitize_filename(name):
        """生成适合文件系统的二维码文件名"""
        name = re.sub(r'[\\\\/:*?\"<>|]+', '_', name)
        name = re.sub(r'\\s+', '_', name).strip('._ ')
        return name or 'otp'

    @staticmethod
    def export_qr_images(records, output_dir='otp_qr_codes'):
        """导出二维码图片"""
        if not records:
            print("\n[!] 没有找到 OTP 条目")
            return 0

        if not QRCODE_AVAILABLE:
            print("\n[!] qrcode 未安装，无法生成二维码图片")
            print("    安装命令: pip install qrcode[pil]")
            return 0

        os.makedirs(output_dir, exist_ok=True)
        exported = 0
        for index, record in enumerate(records, start=1):
            base_name = record.get('issuer') or record.get('name') or f'otp_{index}'
            if record.get('name') and record.get('issuer'):
                base_name = f"{record['issuer']}_{record['name']}"
            filename = f"{index:02d}_{OTPExporter.sanitize_filename(base_name)}.png"
            path = os.path.join(output_dir, filename)
            img = qrcode.make(record['otpauth_uri'])
            img.save(path)
            exported += 1
        return exported


def save_tokens(access_token, refresh_token, token_file='synology_tokens.json'):
    """保存 OAuth tokens 到本地文件"""
    with open(token_file, 'w', encoding='utf-8') as f:
        json.dump({
            'access_token': access_token,
            'refresh_token': refresh_token
        }, f, indent=2, ensure_ascii=False)
    print(f"    [+] Tokens 已保存到: {token_file}")


def resolve_access_token(token_file='synology_tokens.json', save_token_file=None):
    """
    优先级:
      1. 环境变量 SYNOLOGY_ACCESS_TOKEN
      2. 本地 token 文件
      3. 用户手工粘贴 access_token
      4. 回退到 OAuth 授权码流程
    """
    env_token = os.environ.get('SYNOLOGY_ACCESS_TOKEN', '').strip()
    if env_token:
        print("[+] 使用环境变量 SYNOLOGY_ACCESS_TOKEN")
        return env_token

    if os.path.exists(token_file):
        try:
            with open(token_file, 'r', encoding='utf-8') as f:
                token_data = json.load(f)
            file_token = (token_data.get('access_token') or '').strip()
            if file_token:
                print(f"[+] 使用本地 token 文件: {token_file}")
                return file_token
        except Exception as e:
            print(f"[!] 读取 {token_file} 失败: {e}")

    print("\n" + "="*70)
    print("步骤 1: 选择认证方式")
    print("="*70)
    print("推荐: 直接粘贴现成的 access_token，或设置环境变量 SYNOLOGY_ACCESS_TOKEN。")
    print("只有在拿不到 access_token 时，才建议回退到授权码流程。")
    print()

    manual_token = input("请粘贴 Access Token（直接回车则走 OAuth 授权码流程）: ").strip()
    if manual_token:
        return manual_token

    print("\n[*] 未提供 access_token，回退到 OAuth 授权码流程")
    client = SynologyOAuthClient()
    success = client.login_manual()
    if not success:
        return None

    print(f"\n[+] 登录成功！")
    print(f"    Access Token: {client.access_token[:50]}...")
    if save_token_file:
        save_tokens(client.access_token, client.refresh_token, save_token_file)
    return client.access_token


def parse_args():
    parser = argparse.ArgumentParser(
        description="Synology Secure SignIn OTP 备份导出工具"
    )
    parser.add_argument(
        "--output-json",
        default="otp_export.json",
        help="导出的 OTP JSON 文件路径，默认: otp_export.json",
    )
    parser.add_argument(
        "--qr-dir",
        default="otp_qr_codes",
        help="二维码输出目录，默认: otp_qr_codes",
    )
    parser.add_argument(
        "--token-file",
        default="synology_tokens.json",
        help="读取本地 token 的文件路径，默认: synology_tokens.json",
    )
    parser.add_argument(
        "--save-tokens",
        action="store_true",
        help="OAuth 成功后保存 token 到 --token-file",
    )
    parser.add_argument(
        "--keep-intermediate",
        action="store_true",
        help="额外保存 backup_data.json / backup_metadata.json / encryption_key.json / decrypted_backup.json / otp_uris.txt",
    )
    parser.add_argument(
        "--output-dir",
        default=".",
        help="中间文件输出目录，仅在 --keep-intermediate 时使用，默认当前目录",
    )
    return parser.parse_args()


# ============================================================================
# 主流程
# ============================================================================

def main():
    args = parse_args()
    print("="*70)
    print("Synology Secure SignIn - OTP 备份完整导出工具")
    print("="*70)

    save_token_file = args.token_file if args.save_tokens else None
    access_token = resolve_access_token(args.token_file, save_token_file)
    if not access_token:
        print("\n[!] 登录失败或未提供有效 access_token")
        sys.exit(1)

    # 步骤 2: 下载备份
    downloader = SynologyBackupDownloader(access_token)
    download_results = downloader.download_all(args.output_dir, args.keep_intermediate)

    if not download_results:
        print("\n[!] 下载失败")
        sys.exit(1)

    # 步骤 3: 解密备份
    decryptor = SynologyBackupDecryptor()
    decrypted_data = decryptor.decrypt_backup(
        download_results['backup_data'],
        download_results['key']
    )

    if not decrypted_data:
        print("\n[!] 解密失败")
        sys.exit(1)

    if args.keep_intermediate:
        decrypted_path = os.path.join(args.output_dir, 'decrypted_backup.json')
        with open(decrypted_path, 'w', encoding='utf-8') as f:
            json.dump(decrypted_data, f, indent=2, ensure_ascii=False)
        print(f"\n[+] 解密数据已保存到: {decrypted_path}")

    # 显示摘要
    print("\n" + "="*70)
    print("数据摘要")
    print("="*70)

    otp_count = len(decrypted_data.get('otp_list', []))
    auth_count = len(decrypted_data.get('auth_list', []))

    print(f"  OTP 条目: {otp_count}")
    print(f"  认证条目: {auth_count}")

    if otp_count > 0:
        print(f"\n  示例 OTP 条目:")
        sample = decrypted_data['otp_list'][0]
        print(f"    发行者: {sample.get('issuer', 'N/A')}")
        print(f"    标签: {sample.get('label', 'N/A')}")
        print(f"    算法: {sample.get('algorithm', 'N/A')}")
        print(f"    位数: {sample.get('digits', 'N/A')}")
        print(f"    周期: {sample.get('period', 'N/A')} 秒")

    # 步骤 4: 导出标准格式
    print("\n" + "="*70)
    print("步骤 4: 导出标准格式")
    print("="*70 + "\n")

    exporter = OTPExporter()
    records = exporter.build_records(decrypted_data)
    if not records:
        print("[!] 没有找到可导出的 OTP 条目")
        sys.exit(1)

    print("[1/2] 导出为 JSON 格式...")
    exported_json = exporter.export_to_json(records, args.output_json)
    print(f"    [+] 已导出 {len(exported_json)} 个条目到: {args.output_json}")

    print("\n[2/2] 生成二维码图片...")
    qr_count = exporter.export_qr_images(records, args.qr_dir)
    if qr_count > 0:
        print(f"    [+] 已生成 {qr_count} 张二维码到: {args.qr_dir}")

    if args.keep_intermediate:
        uri_path = os.path.join(args.output_dir, 'otp_uris.txt')
        with open(uri_path, 'w', encoding='utf-8') as f:
            for record in records:
                f.write(record['otpauth_uri'] + '\n')
        print(f"    [+] 已导出 {len(records)} 个 URI 到: {uri_path}")

    # 完成
    print("\n" + "="*70)
    print("完成！")
    print("="*70)

    print("\n生成的文件:")
    print(f"  - {args.output_json}           OTP 导出 JSON")
    print(f"  - {args.qr_dir}\\               OTP 二维码图片目录")
    if args.keep_intermediate:
        print(f"  - {args.output_dir}\\               中间文件目录")
    if args.save_tokens:
        print(f"  - {args.token_file}           OAuth tokens")

    print("\n下一步:")
    print("  1. 使用二维码图片逐个扫码导入")
    print("  2. 或使用 otp_export.json 继续做批量转换")
    print("  3. 妥善保管这些文件（包含敏感信息）")


if __name__ == "__main__":
    main()
