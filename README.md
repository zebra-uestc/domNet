# domNet

面向 `http://10.253.0.237` 的校园网有线认证与监控工具。Go 单二进制，内嵌中文 WebUI，无外部前端资源、数据库服务或 OCR 运行时依赖。本分支固定使用 AC ID `1` 和原始校园账号，已移除运营商认证、账号绑定和 8800 自服务流程。

该入口已实际验证不要求图形验证码，采用原生二进制部署。若服务端以后启用验证码，程序会显示“需要图形验证码”并暂停自动认证重试；当前版本不含识别能力，也不提供未经验证的 Docker OCR 方案。届时应先适配其验证码流程，再改用包含视觉识别依赖的 Docker 镜像。

## 快速开始

需要 Linux，以及已获取地址、能访问认证服务器的以太网接口。

```sh
# 构建需要 Go 1.24.4 或更新版本；运行时只需要这个二进制。
CGO_ENABLED=0 go build -trimpath -ldflags='-s -w' -o domnet .
cp .env.example .env
chmod 600 .env
# 编辑 .env，填写 DOMNET_CAMPUS_USERNAME / DOMNET_CAMPUS_PASSWORD 和接口名。
./domnet
```

打开 <http://127.0.0.1:8080>。如果未设置 `DOMNET_WEB_PASSWORD`，首次启动会生成管理密码，保存在 `data/web-password`：

```sh
cat data/web-password
```

管理密码与校园网密码相互独立。也可以不预填校园账号，启动后在 WebUI 配置。默认只在本机监听；从另一台电脑管理可使用 SSH 转发：

```sh
ssh -L 8080:127.0.0.1:8080 user@运行domnet的主机
```

如需直接在可信局域网监听，可设置 `DOMNET_WEB_LISTEN=0.0.0.0:8080`。内置 WebUI 使用 HTTP，跨不可信网络时使用 SSH 转发或 HTTPS 反向代理。不要把它直接暴露到公网。

## WebUI

- 展示在线状态、实际在线账号、接口 IPv4、最近检查、认证和认证成功时间。
- 修改校园账号、密码、接口、源地址、检查间隔、请求超时、认证冷却与自动认证开关。
- 手动检查只读取会话；“立即认证”使用当前配置登录，也遵守认证冷却时间。
- 密码留空保留原值。更换账号时必须填写对应的新密码，密码不回显到 API 或页面。
- 自动保留最近 200 条状态变化、认证及配置事件，重启后可查看。
- “恢复环境配置”删除 WebUI 覆盖，恢复本次启动时读取的环境配置。

界面每 5 秒刷新一次，编辑中的表单不会被刷新覆盖。关闭浏览器不影响后台监控。

## 配置优先级与存储

认证配置优先级为：

```text
WebUI 保存的 settings.json > 进程环境变量 > .env > 内置默认值
```

首次启动没有 `settings.json`，因此使用环境配置；点击保存后，完整有效配置会作为覆盖写入文件。之后重启仍使用这份配置，不因环境变量变动而丢失账号修改。恢复环境配置后可重新使用环境变量；需要读取修改后的 `.env` 时重启程序。

`.env` 作为数据解析，不会执行 shell 命令，也不会展开 `$变量`、反引号或反斜线。支持 `KEY=value` 以及包围整个值的单/双引号，不支持多行值和行尾注释。进程中已设置的同名变量优先。

| 环境变量 | 默认值 | 用途 |
| --- | --- | --- |
| `DOMNET_INTERFACE` | `enp3s0` | 所有认证和探测请求绑定此接口 |
| `DOMNET_SOURCE_IP` | 空 | DHCP 时留空，由内核选择接口地址 |
| `DOMNET_CAMPUS_USERNAME` | 空 | 原始校园账号，不追加运营商后缀 |
| `DOMNET_CAMPUS_PASSWORD` | 空 | 校园网认证密码 |
| `DOMNET_AUTO_AUTH` | `true` | 离线时自动认证，关闭后仍监控状态 |
| `DOMNET_PROBE_INTERVAL` | `30` | 检查间隔，5–3600 秒 |
| `DOMNET_REQUEST_TIMEOUT` | `8` | 单次 HTTP 请求超时，1–60 秒 |
| `DOMNET_LOGIN_COOLDOWN` | `60` | 两次认证至少间隔，10–3600 秒 |
| `DOMNET_WEB_LISTEN` | `127.0.0.1:8080` | WebUI 监听地址，仅启动时读取 |
| `DOMNET_WEB_PASSWORD` | 空 | 独立管理密码，无最小长度限制；空值时使用密码文件，不存在则自动生成 |
| `DOMNET_DATA_DIR` | `./data` | 数据目录，仅启动时读取 |

旧版 `DOMNET_MOBILE_*`、`DOMNET_AUTH_MODE`、`DOMNET_CAPTCHA_*`、`DOMNET_BINDING_*`、`DOMNET_CAMPUS_AUTH_URL` 等配置已不再使用。认证服务器和 AC ID 在这个验证分支中固定，不需要配置。

数据量很小，使用原子替换的 JSON 明文文件：

```text
data/
  settings.json   # 仅在 WebUI 保存后创建，含认证账号及明文密码
  events.json     # 最多 200 条事件，不记录密码、token 或认证请求 URL
  web-password    # 未设置管理密码环境变量时生成
  .lock           # 防止两个进程同时使用同一目录
```

数据目录权限为 `0700`，新写入的数据文件为 `0600`，并已加入 Git 忽略规则。配置写入失败不会改变正在使用的配置。文件损坏会明确报错，不会悄悄回退到另一套账号。复制程序到其他路径时，应保持 `--data-dir` 指向原数据目录才能保留 WebUI 修改。

## 命令行

```sh
./domnet --env-file /etc/domnet/.env --data-dir /var/lib/domnet
./domnet --listen 127.0.0.1:8080
./domnet --once
```

`--env-file` 默认 `.env`，不存在时仅使用进程环境变量和默认值；传空字符串可禁用 dotenv 文件。`--listen` / `--data-dir` 优先于对应环境变量。

`--once` 不启动 WebUI，执行一次检查，必要时依据自动认证配置登录并复核会话。退出码：`0` 为所配置账号在线，`1` 为未确认在线，`2` 为启动或配置错误。后台服务运行时请通过 WebUI 操作；同一数据目录不允许再启动第二个进程。

所有认证请求禁用代理并使用 `SO_BINDTODEVICE`。Wi-Fi 可以继续提供系统默认路由。有线只有 `169.254.*` 地址时，必须先配置 DHCP 或正确的静态网络；WebUI 不负责修改系统网络配置。

## 认证与监控流程

1. 通过有线接口请求 `/cgi-bin/rad_user_info`，验证返回的会话账号和 IP。
2. 未在线且允许自动认证时，读取 `/srun_portal_pc?ac_id=1&theme=pro` 获取客户端 IP。
3. 请求 `/cgi-bin/get_challenge`，使用 HMAC-MD5、SRBX1 编码与 SHA-1 校验构造登录请求。
4. 请求 `/cgi-bin/srun_portal`，登录被接受后最多检查三次在线会话，检查间隔一秒。
5. 仅当返回的在线账号与配置一致时才显示认证成功；网络错误不会触发无意义的登录提交。

如果更换账号时旧账号仍在线，工具会显示不一致，不会自动踢掉或注销旧会话。先从原认证页退出旧账号，再点击“立即认证”。

管理 API 需要登录会话，Cookie 为 HttpOnly / SameSite=Strict。修改请求检查来源和专用请求头，登录错误进行限速。服务重启后需重新登录管理页。

## systemd 部署

示例见 [deploy/domnet.service](deploy/domnet.service)。将二进制安装为 `/usr/local/bin/domnet`，环境文件放在 `/etc/domnet/domnet.env`，然后安装服务：

```sh
sudo install -m 0755 domnet /usr/local/bin/domnet
sudo install -d -m 0700 /etc/domnet
sudo install -m 0600 .env /etc/domnet/domnet.env
sudo install -m 0644 deploy/domnet.service /etc/systemd/system/domnet.service
sudo systemctl daemon-reload
sudo systemctl enable --now domnet
sudo journalctl -u domnet -n 30
sudo cat /var/lib/domnet/web-password
```

示例使用 systemd 动态用户、`StateDirectory=domnet` 和绑定接口所需的 `CAP_NET_RAW`。环境文件由 systemd 加载，其语法由 systemd 定义，建议使用 `.env.example` 的简单 `KEY=value` 格式。数据由服务账号持有。默认 WebUI 仍仅监听本机，使用 SSH 转发即可远程访问。

## 开发验证

```sh
go test ./...
go test -race ./...
go vet ./...
CGO_ENABLED=0 go build -trimpath -o domnet .
```

测试使用本地模拟认证接口，不使用真实账号。覆盖加密向量、会话解析、校园网请求、账号不一致、延迟上线、重试冷却、配置覆盖/重启/恢复、写入失败、过期结果隔离、日志脱敏、WebUI 登录及来源检查。
