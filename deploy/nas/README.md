# NAS 部署（单容器 + 自有反代）

前置条件：NAS 上已经有反向代理在跑，并且证书由它管理（fnOS 自带反代、1Panel、宝塔、Nginx Proxy Manager、Cloudflare 隧道之类都行）。本服务不做 TLS，容器只监听 HTTP。

## 一、准备目录

在 NAS 的 Docker 数据盘上建一个目录，例如 `/vol1/1000/docker/shiguang-vault`，把本目录的 `docker-compose.yml` 和 `.env.example` 拷进去，再把 `.env.example` 复制成 `.env`，只需填一个后台口令。

```
shiguang-vault/
├── docker-compose.yml
├── .env            # 从 .env.example 复制，只填 ADMIN_TOKEN
└── data/           # 首次启动自动创建，存放数据库和密钥
```

`data/` 由容器内进程直接写入，镜像以 root 身份运行，一般不用改属主。如果目录是别的账号建的、启动时报 `Permission denied`，再执行一次：

```bash
mkdir -p data && sudo chown -R 1000:1000 data
```

用图形界面建目录的情况，记得在文件属性里给「读写」权限，否则启动会报 `Permission denied`。

## 二、填写 .env

只有一个变量：

| 变量 | 填什么 |
| --- | --- |
| `ADMIN_TOKEN` | 后台口令，建议 `openssl rand -base64 24` 生成 |

其余设置（访问地址、注册开关、邮箱验证、邮件服务器、备份、回收站天数）全部放在后台
`/admin` 可视化维护，改完即时生效，不用改文件、不用重启容器。

## 三、拉镜像

镜像在 GitHub Container Registry，仓库首次构建默认是**私有包**，NAS 拉取前二选一：

- 在 GitHub 仓库 → Packages → 对应的包 → Settings 里把可见性改成 public；
- 或者在 NAS 上登录一次：

```bash
docker login ghcr.io -u fulei073877
# 密码填 GitHub 的 Personal Access Token，勾选 read:packages
```

然后启动：

```bash
docker compose up -d
docker compose logs -f --tail=50
```

日志出现 `Rocket has launched from http://0.0.0.0:80` 就说明起来了。

## 四、配置反向代理

在 NAS 的反代里新增一条规则：

| 项 | 值 |
| --- | --- |
| 域名 | `vault.073877.xyz` |
| 上游 / 回源 | `http://127.0.0.1:8080`（反代在别的机器时填 NAS 的内网 IP） |
| 协议 | HTTP（不要在容器侧再套一层 TLS） |
| 证书 | 由反代申请 Let's Encrypt，或使用你已有的证书 |

四条必须满足的细节：

1. **保留原始 Host 头**：回源请求头要带 `Host: vault.073877.xyz`，否则服务端按 `DOMAIN` 校验不通过。
2. **透传 `X-Forwarded-For`**：否则限流把所有人当成同一个 IP，一次失败就集体被锁。
3. **支持 WebSocket Upgrade**：路径 `/notifications/hub`。Nginx 需要 `proxy_set_header Upgrade $http_upgrade; proxy_set_header Connection "upgrade";`，NPM/1Panel 一般有「WebSocket 支持」开关。
4. **请求体上限 ≥ 10MB**：导入密码库、批量操作时需要，留足余量。

容器里不要设置 `ROCKET_TLS`，否则变成 TLS 套 TLS，浏览器报 502 或证书错误。

## 五、建第一个账号

1. 浏览器打开 `https://vault.073877.xyz`；
2. 点「创建账户」，邮箱 + 主密码（主密码服务端不保存，丢了谁也找不回，务必自己记牢）；
3. 打开 `https://vault.073877.xyz/admin`，输入 `ADMIN_TOKEN` 进后台；
4. 在「设置 → 基础设置」把「访问地址」填成 `https://vault.073877.xyz`，把「允许注册」关掉；
5. 之后要加人，直接在「用户 → 添加用户」里填邮箱和初始密码即可，不需要开注册，也不需要邮件服务。

## 六、备份

只有一处数据：`./data` 目录。

```bash
# 停容器再打包，保证 SQLite 一致
docker compose stop
tar czf shiguang-vault-$(date +%F).tar.gz data/
docker compose start
```

建议挂到 NAS 的定时任务，异地再存一份。`rsa_key.pem` 丢了，所有人的密码条目都无法解密，没有补救手段。

## 七、常见问题

| 现象 | 原因 |
| --- | --- |
| `Permission denied` 启动失败 | `data/` 属主不是 1000，按第一步改权限 |
| 登录后一直跳回登录页 | `DOMAIN` 与浏览器地址不一致（http/https、端口、域名拼写） |
| 后台 404 | 没设 `ADMIN_TOKEN`，后台默认关闭 |
| 提示 `Insecure URL` | 用 `http://` 访问了非 localhost 地址，必须走反代的 https |
| 多端不同步、要刷新才更新 | 反代没转发 WebSocket，检查 `/notifications/hub` |
| 拉镜像 `denied` | GHCR 包还是私有，按第三步改可见性或登录 |
