# 转发隧道

## 安装依赖

在项目根目录执行以下命令。Linux 上通常使用 `python3` 代替 `python`。

```bash
python -m pip install -r requirements.txt
```

## 配置和启动服务端

编辑 `server/config.yaml`，将示例中的密钥替换成自己的值。

```yaml
server:
  host: 0.0.0.0
  port: 4000
  timeout_seconds: 10
  super_auth_secret: ""
auth:
  server_secret: "<全局登录密钥>"
clients:
  - node-a: "<node-a 的专属连接密钥>"
```

`clients` 为需要发起转发的客户端配置专属密钥，条目名称须与客户端的 `client.name` 一致。仅接收转发的客户端可直接使用全局密钥登录。

```bash
python server/server.py
```

确保客户端可访问服务端的 TCP `4000` 端口。更改 `server.port` 后，同步调整客户端的端口。首次启动时，默认在 `server/keys/` 下生成 TLS 证书和私钥。使用已有证书时，配置 `tls.cert_file` 和 `tls.key_file`，相对路径以配置文件所在目录为准。可通过环境变量 `TUNNEL_SERVER_CONFIG` 指定另一份服务端配置。

## 配置客户端

每台客户端编辑各自的 `client/config.yaml`，使用不同的 `client.name`。以下是发起转发的 `node-a` 配置示例。

```yaml
server:
  host: relay.example.com
  port: 4000
  auth_secret: "<node-a 的专属连接密钥>"
client:
  name: node-a
  secret: "<node-a 的配对密钥>"
  forward_host: 127.0.0.1
tls:
  server_fingerprint: ""
```

将 `server.host` 换成服务端实际 IP 或域名，再按权限填写 `server.auth_secret`。

| 使用场景 | `server.auth_secret` 填写内容 |
| --- | --- |
| 仅接收转发 | 服务端 `auth.server_secret` 的全局登录密钥 |
| 发起和接收转发 | 服务端 `clients` 中同名客户端的专属连接密钥 |
| 首次自动注册为可发起转发的客户端 | 服务端非空的 `server.super_auth_secret` |

使用超级密钥注册时，服务端生成专属密钥并写入 `clients`，客户端将新密钥写回 `server.auth_secret`。启用自动注册时，两端运行用户都需要配置文件写权限。

`client.secret` 是本机的配对密钥，其他客户端添加指向本机的转发时需提供这个值。`client.forward_host` 指定接收转发时要连接的服务地址，目标服务在本机时通常用 `127.0.0.1`。

`tls.server_fingerprint` 可预填服务端证书指纹。留空时，客户端在首次登录成功后自动写入。证书更换后，服务端身份验证通过时会更新指纹。客户端配置文件需可写，以保存指纹和转发规则。

## 启动客户端

### Windows

```powershell
python client/main.py
```

默认同时运行转发和界面，按 `q` 退出。需要读取其他配置时，使用 `python client/main.py --config 路径`。

### Linux

使用 systemd 后台运行客户端，并在当前终端打开界面。

```bash
bash client/linux_manage.sh install
bash client/linux_manage.sh ui
```

`install` 会启动服务并设为开机自启。安装时可用 `PYTHON_BIN=/path/to/python3 bash client/linux_manage.sh install` 指定已安装依赖的解释器。退出界面后，服务继续运行。

| 子命令 | 用途 |
| --- | --- |
| `ui` | 在当前窗口打开界面，按 `q` 退出 |
| `attach` | 进入 tmux 界面，需要安装 tmux |
| `detach` | 分离 tmux 界面 |
| `status` | 查看后台进程状态，也是默认命令 |
| `start`、`stop`、`restart` | 启动、停止或重启服务 |
| `logs` | 实时查看默认的 `client/client.log` |

修改登录配置后可执行 `bash client/linux_manage.sh restart`。服务端连接状态以客户端界面为准。日志文件改过路径时，查看 `client.log_file` 对应的文件。

## 添加转发

以访问 `node-b` 上的 TCP `8080` 端口为例。

1. 在 `node-b` 启动目标服务，再启动客户端。仅接收转发时，`node-b` 的 `server.auth_secret` 填服务端全局登录密钥。
2. 在 `node-a` 界面的“服务器客户端”中选中 `node-b`，输入 `node-b` 的 `client.secret`，点“保存密钥”。
3. 在“转发设置”填写本地监听端口 `18080` 和远程转发端口 `8080`，点“保存转发”。默认为启动时自动连接。
4. 在“转发组”选中这条规则，按需点“连接转发”。状态变成 `active` 后，通过 `node-a` 的 `127.0.0.1:18080` 访问目标服务。

选中已有转发可修改端口和访问范围，再点“保存转发”。同一对端可重复添加不同的端口组合。默认只允许发起端本机访问监听端口。需要从其他机器访问时，在该转发勾选“允许其他机器访问”，保存后用发起端的网卡 IP 和监听端口连接。

也可以直接在发起端配置文件的顶层添加 `remotes` 和 `forwards`。

```yaml
remotes:
  - target_name: node-b
    remote_secret: "<node-b 的配对密钥>"
forwards:
  - target_name: node-b
    local_port: 18080
    remote_port: 8080
    auto_connect: true
    allow_external_access: false
```

## 可选配置

| 配置文件 | 字段 | 用途 |
| --- | --- | --- |
| 两端 | `server.timeout_seconds` | 登录校验时间窗口，默认 10 秒。客户端还用作转发确认超时时间 |
| 服务端 | `server.heartbeat_timeout_seconds` | 客户端失联判定时间，默认配置下为 30 秒 |
| 客户端 | `client.heartbeat_interval_seconds`、`client.heartbeat_timeout_seconds` | 心跳发送间隔、服务端失联判定时间，默认分别为 5 秒和 20 秒 |
| 客户端 | `client.reconnect_interval_seconds` | 连接重试间隔，默认 5 秒 |
| 客户端 | `client.max_resend_attempts`、`client.max_stream_buffer_bytes` | 分片重传上限和单条流写入缓存上限，默认 3 次和 4 MiB |
| 客户端 | `client.control_port`、`client.control_socket` | Windows 本地控制端口和 Linux 控制 socket。同机运行多个实例时分别设置 |
| 客户端 | `server.use_socks_proxy`、`server.socks_proxy` | 通过 SOCKS5 连接服务端时设为 `true` 并填写 `主机:端口`。客户端解释器需安装 `PySocks` |
| 两端 | `server.log_file`（服务端）、`client.log_file`（客户端） | 日志路径，默认分别为 `server.log` 和 `client.log`，相对路径以配置文件所在目录为准 |
