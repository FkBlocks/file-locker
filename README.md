# 文件加密器

### 简介
纯Python制作
**AES-GCM**加密算法

### 使用方法
1. 使用Python的venv创建虚拟环境，激活并更新pip
```bash
python -m venv venv
source ./venv/bin/activate
pip install --upgrade pip
```
2. 安装依赖（使用清华源下载）
```bash
pip install -r requirements.txt -i https://pypi.tuna.tsinghua.edu.cn/simple/
```

### 使用
激活并安装依赖后，使用`python3 locker.py lock /path/to/file`加密文件；`python3 locker.py unlock /path/to/file`解锁文件
