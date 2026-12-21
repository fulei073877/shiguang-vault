# 拾光密码库（shiguang-vault）

自托管的个人密码库服务，兼容 Bitwarden 官方客户端（浏览器扩展、手机 App、桌面端）。
每个账号一个独立密码库，没有组织、团队共享和临时分享。

## 功能范围

保留：

- 密码库条目（登录、支付卡、身份、安全笔记、SSH 密钥）、文件夹、收藏、回收站
- 浏览器扩展 / 手机 App / 桌面端同步
- 两步登录（TOTP、邮箱、WebAuthn）、修改主密码、API 密钥
- 后台可视化管理：访问地址、注册开关、邮箱验证、邮件服务器、用户增删、备份

界面已移除：

- 组织 / 集合 / 群组 / 策略（导航、筛选栏、后台入口均已删除）
- Sends 临时分享、紧急访问、SSO 登录入口、图标代理、手机推送
- 附件上传与下载
- 网页端语言切换（控件从页面 DOM 删除，固定中文）

说明：组织与紧急访问的上游接口仍随服务端保留（约 5.5k 行，涉及数据库表与外键），
只是没有任何界面入口，正常使用不会触达。彻底删除需要同时改动数据库迁移与客户端同步
协议，属于破坏性变更，是否执行请先评估已有数据。

## 部署

只需要一个容器，TLS 交给 NAS 上已有的反向代理终止。完整步骤见
[`deploy/nas/README.md`](deploy/nas/README.md)。

```bash
# 1. 建目录，放入 compose 与 .env.example
# 2. 复制环境文件，只填一个后台口令
cp .env.example .env
# 3. 启动
docker compose up -d
```

环境变量只有 `ADMIN_TOKEN`（后台登录口令）。访问地址、是否允许注册、是否强制邮箱验证、
邮件服务器、备份策略全部在后台 `/admin` 里修改，保存即时生效，不需要改文件或重启容器。

首次启动后：

1. 打开 `https://你的域名/`，点「创建账户」注册第一个账号（或先在后台关掉注册）；
2. 打开 `https://你的域名/admin`，用 `ADMIN_TOKEN` 登录；
3. 在「设置 → 基础设置」把「访问地址」改成实际域名，按需关闭注册；
4. 之后加人用「用户 → 添加用户」，填邮箱和初始密码即可。

## 备份

全部数据都在 `./data`：SQLite 数据库、`rsa_key.pem`、配置。`rsa_key.pem` 丢失后所有人的
条目都无法解密，没有补救手段。

```bash
docker compose stop
tar czf shiguang-vault-$(date +%F).tar.gz data/
docker compose start
```

建议挂 NAS 定时任务，并异地保存一份。

## 网页端

网页端是本仓库自有的纯静态实现，位于 [`web/`](web/)，不依赖上游 web-vault 产物，也不使用
任何补丁脚本：

| 文件 | 作用 |
| --- | --- |
| `web/index.html` | 单一入口，页面内容由 `app.js` 渲染 |
| `web/app.css` | 全站样式，含浅色与玻璃两套主题 |
| `web/app.js` | 加解密、接口调用与全部页面逻辑 |
| `web/assets/logo.png` | 品牌盾标（favicon 与登录页共用） |

本地运行时用 `WEB_VAULT_FOLDER=./web` 指向该目录；镜像构建时由 Dockerfile 直接
`COPY web ./web-vault` 打进镜像。

改动前端后必须递增 `index.html` 里 `app.css?v=` 与 `app.js?v=` 的版本号（Rocket 静态资源
缓存 600 秒），否则浏览器会继续用旧文件。

## 本地开发

Windows 本机直接运行 `run-local.ps1`：固定端口 8090，后台口令、邮件参数都写在该脚本里
（脚本内含口令明文，已加入 `.gitignore`，不入库）。

手动编译：

```bash
export PATH=$HOME/.cargo/bin:$PATH
cargo check --features sqlite -j2      # 编译检查
cargo build --features sqlite -j2      # 本地可执行文件
ROCKET_PORT=8102 DATA_FOLDER=./data WEB_VAULT_FOLDER=./web ADMIN_TOKEN=你的口令 ./target/debug/shiguang-vault
```

## 许可

AGPL-3.0，见 `LICENSE.txt`；修改说明与归属声明见 `NOTICE`。对外提供服务时需要公开本仓库源码。
