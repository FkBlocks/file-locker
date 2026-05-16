#!/usr/bin/env python3
"""
文件加密器 - lock/unlock
用法:
    python locker.py lock <文件>    # 加密文件
    python locker.py unlock <文件>  # 解密文件
"""

import sys
import os
import secrets
import getpass
from pathlib import Path
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes

# 常量配置
SALT_SIZE = 32          # 盐值长度 (256 bits)
NONCE_SIZE = 12         # IV 长度 (96 bits, GCM 推荐)
KEY_SIZE = 32           # AES-256 密钥长度
ITERATIONS = 600000     # PBKDF2 迭代次数 (OWASP 2023 推荐)


def derive_key(password: str, salt: bytes) -> bytes:
    """从密码和盐值派生 AES 密钥"""
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=KEY_SIZE,
        salt=salt,
        iterations=ITERATIONS,
    )
    return kdf.derive(password.encode("utf-8"))


def encrypt_file(filepath: str, password: str):
    """加密文件并覆盖原文件"""
    path = Path(filepath)
    if not path.exists():
        print(f"错误: 文件不存在: {filepath}")
        sys.exit(1)

    # 读取原文件内容
    plaintext = path.read_bytes()

    # 生成随机盐值和 nonce
    salt = secrets.token_bytes(SALT_SIZE)
    nonce = secrets.token_bytes(NONCE_SIZE)

    # 派生密钥并加密
    key = derive_key(password, salt)
    aesgcm = AESGCM(key)
    ciphertext = aesgcm.encrypt(nonce, plaintext, None)

    # 格式: [盐值(32)] + [nonce(12)] + [密文+tag]
    encrypted_data = salt + nonce + ciphertext

    # 覆盖原文件
    path.write_bytes(encrypted_data)
    print(f"✓ 已加密: {filepath}")
    print(f"  原大小: {len(plaintext)} bytes")
    print(f"  加密后: {len(encrypted_data)} bytes")


def decrypt_file(filepath: str, password: str):
    """解密文件并覆盖原文件"""
    path = Path(filepath)
    if not path.exists():
        print(f"错误: 文件不存在: {filepath}")
        sys.exit(1)

    encrypted_data = path.read_bytes()

    # 检查最小长度
    min_len = SALT_SIZE + NONCE_SIZE + 16  # salt + nonce + minimum tag
    if len(encrypted_data) < min_len:
        print("错误: 文件格式不正确或已损坏")
        sys.exit(1)

    # 解析格式
    salt = encrypted_data[:SALT_SIZE]
    nonce = encrypted_data[SALT_SIZE:SALT_SIZE + NONCE_SIZE]
    ciphertext = encrypted_data[SALT_SIZE + NONCE_SIZE:]

    # 派生密钥并解密
    key = derive_key(password, salt)
    aesgcm = AESGCM(key)

    try:
        plaintext = aesgcm.decrypt(nonce, ciphertext, None)
    except Exception:
        print("错误: 密码错误或文件已损坏")
        sys.exit(1)

    # 覆盖原文件
    path.write_bytes(plaintext)
    print(f"✓ 已解密: {filepath}")
    print(f"  恢复大小: {len(plaintext)} bytes")


def main():
    if len(sys.argv) != 3:
        print("用法:")
        print("  python locker.py lock <文件>    # 加密")
        print("  python locker.py unlock <文件>  # 解密")
        sys.exit(1)

    command = sys.argv[1]
    filepath = sys.argv[2]

    if command not in ("lock", "unlock"):
        print(f"错误: 未知命令 '{command}'，请使用 lock 或 unlock")
        sys.exit(1)

    # 输入密码（隐藏显示）
    if command == "lock":
        password = getpass.getpass("设置加密密码: ")
        confirm = getpass.getpass("确认密码: ")
        if password != confirm:
            print("错误: 两次输入的密码不一致")
            sys.exit(1)
        if len(password) < 4:
            print("警告: 密码过短，建议至少 8 位")
        encrypt_file(filepath, password)
    else:
        password = getpass.getpass("输入解密密码: ")
        decrypt_file(filepath, password)


if __name__ == "__main__":
    main()
