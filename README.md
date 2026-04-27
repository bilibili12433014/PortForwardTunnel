# 转发隧道

## 核心安全模型
- TLS 负责链路加密与服务端身份认证，服务端证书在握手中直接下发给客户端。
- 客户端不再从本地文件读取服务端公钥，而是校验服务端证书的 SHA-256 指纹。
- `tls.server_fingerprint` 留空时，客户端首次连接会记录当前服务端证书指纹并写回 `客户端/config.yaml`。
- 后续连接会优先校验该指纹；如果服务端证书变化，客户端会要求服务端完成一次基于登录密钥的身份回证，验证通过后自动更新指纹。
- 服务端自己有一个 `server_secret`，客户端登录服务端时，用这个 `server_secret` 生成慢哈希证明。
- 每个客户端自己也有一个本地 `client.secret`，用于客户端之间配对认证。
- 服务端不保存任何客户端 secret，也不保存任何客户端 secret 的哈希。

## 两类认证
### 1. 登录服务端
- 客户端从 `客户端/config.yaml` 读取 `server.auth_secret`。
- 客户端生成 `salt + timestamp + proof_salt + proof`，其中 `proof` 是基于 `server.auth_secret` 的慢哈希证明。
- 服务端用自己的 `auth.server_secret` 校验这份证明。
- 这一步证明“客户端知道服务端约定的登录密钥”。

### 2. 客户端之间配对
- A 端使用配置里保存的 `remote_secret`，生成 `salt + timestamp + proof_salt + proof` 发给 B。
- B 用自己的本地 `client.secret` 校验。
- 这一步证明“A 确实知道 B 的客户端密钥”。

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
1. 编辑 `服务端/config.yaml`。
2. 设置 `auth.server_secret`。
3. 在 `clients` 中填允许出现的客户端名字。
4. 服务端首次启动会自动生成 TLS 证书和私钥到 `服务端/keys/`，并在 TLS 握手时把证书发给客户端。
5. 运行：
```bash
python 服务端/server.py
```

## 客户端
1. 编辑 `客户端/config.yaml`。
2. `server.auth_secret` 要和服务端的 `auth.server_secret` 一致。
3. `client.secret` 是当前客户端自己的密钥，只用于别人访问这个客户端时的配对认证。
4. `pairings[*].remote_secret` 是目标客户端的密钥。
5. `tls.server_fingerprint` 可以手工预填；留空时首次连接会自动记录服务端证书指纹。
6. `client.max_stream_buffer_bytes` 用于限制单条流在本地写入变慢时的排队缓存上限。
7. 运行：
```bash
python 客户端/main.py
```

## 协议说明
- TLS 负责传输层加密与服务端认证，客户端通过证书 SHA-256 指纹固钉校验服务端身份。
- 登录服务端使用 `server_secret` 的慢哈希证明。
- 客户端配对使用目标客户端 `secret` 的慢哈希证明。
- 两种证明都带 `salt + timestamp + proof_salt`，并要求时间偏差小于 10 秒。
- 登录成功后仍保留应用层会话密钥加密。
- 流量按包发送，10 秒未收到 ACK 会触发重传。
- 单包超过 `max_resend_attempts` 仍未确认会关闭该流。

## 生产级增强
- 服务端断线后客户端会自动重连。
- 已标记为运行中的配对会自动重新建隧道。
- 隧道断开时会自动释放本地监听并在恢复后重建。
- 流支持 ACK、超时重传、失败上限、EOF 半关闭和错误回传。
- 对端掉线、隧道关闭、流异常都会同步通知另一端。
- 可以用 `python tools/pressure_test.py` 做本地多连接压测，观察延迟、吞吐和卡顿情况。
