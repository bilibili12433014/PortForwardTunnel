# 转发隧道

## 目录
- `服务端/server.py` 服务端入口
- `服务端/config.yaml` 服务端配置
- `客户端/main.py` 客户端入口
- `客户端/runtime.py` 客户端运行时
- `客户端/ui.py` urwid 终端界面
- `客户端/config.yaml` 客户端配置
- `客户端/linux_manage.sh` Linux 服务与 UI 管理脚本
- `shared/` 共享协议、加密、配置、日志模块

## 依赖
```bash
pip install -r requirements.txt
```

## 服务端
1. 编辑 `服务端/config.yaml`，填入允许登录的客户端名字和密钥。
2. 运行：
```bash
python 服务端/server.py
```
3. 默认绑定 `0.0.0.0:4000`。

## 客户端 Windows
1. 编辑 `客户端/config.yaml`，填入服务端地址、当前客户端名字和密钥。
2. 运行：
```bash
python 客户端/main.py
```
3. 进入 UI 后可查看在线客户端、保存配对、连接或断开配对。

## 客户端 Linux
1. 编辑 `客户端/config.yaml`。
2. 安装守护服务：
```bash
bash 客户端/linux_manage.sh install
```
3. 查看状态：
```bash
bash 客户端/linux_manage.sh status
```
4. 进入 UI：
```bash
bash 客户端/linux_manage.sh attach
```
5. 从 UI 会话分离：
```bash
bash 客户端/linux_manage.sh detach
```

## 配对说明
- A 端配置远程客户端名、本地监听端口、远程转发端口、远程主机密钥。
- A 发起连接后，服务端把密钥摘要转给 B。
- B 用自己的密钥校验通过后建立隧道。
- A 本地监听端口收到数据后，经服务端中继转发到 B 的目标端口。

## 协议说明
- 登录认证使用 `sha256(secret + salt + timestamp)`，时间偏差限制为 10 秒。
- 客户端登录后由服务端使用客户端 RSA 公钥加密会话密钥。
- 业务数据通过 AES-GCM 会话层传输。
- 流量按包发送，10 秒未收到 ACK 会触发重传。

## 注意
- `server.clients` 中必须包含所有可登录客户端及其各自密钥。
- `客户端/config.yaml` 中的 `pairings` 会在 UI 中增删并持久化。
- `use_socks_proxy: true` 且安装 `PySocks` 后，会优先使用 `localhost:10808`。
