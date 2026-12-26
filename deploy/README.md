# icloud2 生产部署

- 地址：https://icloud2.shuangdeng.space/admin/
- 服务器：`muhaoxing@140.238.56.209`，SSH 密钥 `~/.ssh/arm`
- 源码：`/opt/icloud-mail/src`，仓库 `StarHosea/icloud-mail` 的 `main`
- 状态：`/opt/icloud-mail/state`；升级备份：`/opt/icloud-mail/backups`
- Web/API：仅监听 `127.0.0.1:18082`；使用服务器现有 OpenResty HTTPS 站点。
- 启用虚拟设备 sidecar；API/PostgreSQL 原生 ARM64，边车通过已有 QEMU 运行 x86_64 镜像。

`icloud-mail-deploy.timer` 每分钟检查主分支，发现新提交后在服务器构建该提交的三个镜像。服务器繁忙时，边车构建前最多等待约 10 分钟让负载回落。镜像构建完成后执行成组备份，再更新服务并等待健康检查。构建失败不会切换运行镜像；启动失败会保留上一成功提交记录及升级前备份，同一个失败提交不会无限重试。构建和备份耗时不计入一分钟检查间隔，升级备份及容器切换期间可能有短暂中断。数据库迁移后不自动降级，恢复应使用升级前的成组备份。

GitHub Actions 的 `Deploy production` 工作流在 `main` 的 `CI` 成功后自动执行，也支持手动运行。仅部署仍为主分支最新提交的版本；部署与现有定时器共用服务器构建锁、备份和健康检查，完成后核对部署记录、运行容器的提交标签与公网健康检查。`Publish container images` 负责独立发布镜像，不作为生产部署完成的依据。

在 GitHub `production` environment 中配置 Secrets `ICLOUD_DEPLOY_SSH_KEY`（部署用户的 SSH 私钥）和 `ICLOUD_DEPLOY_KNOWN_HOSTS`（已核验的服务器 SSH 公钥记录），并配置 Variables `ICLOUD_DEPLOY_HOST`、`ICLOUD_DEPLOY_USER`、`ICLOUD_DEPLOY_URL`。工作流固定主机指纹，不在仓库或日志中存放 SSH 私钥。`CI` 支持手动触发；工作流会跳过已被后续提交替代的版本。

初次部署需将仓库克隆到上述路径、给部署用户目录和 Docker 权限，创建权限为 `0600` 的 `.env`，设置 `COMPOSE_PROJECT_NAME=icloud-mail`、`COMPOSE_FILE=compose.yaml:compose.sidecar.yaml:deploy/compose.production.yaml`、`ICLOUD_API_PORT=18082`、`ICLOUD_API_COOKIE_SECURE=true`、`ICLOUD_API_ADMIN_PATH=/admin` 和随机生成的 `ICLOUD_API_DEVICE_SIDECAR_TOKEN`。启动前确认 `linux/amd64` binfmt 已注册。初始管理员密码由应用生成，保存在 keys 数据卷，不提交仓库。

安装自动部署：

```sh
sudo install -m 0755 deploy/deploy.sh /usr/local/bin/icloud-mail-deploy
sudo install -m 0644 deploy/icloud-mail-deploy.{service,timer} /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now icloud-mail-deploy.timer
sudo systemctl start --no-block icloud-mail-deploy.service
```

检查进度、版本和服务：

```sh
sudo journalctl -u icloud-mail-deploy.service -n 100 --no-pager
systemctl list-timers icloud-mail-deploy.timer
cat /opt/icloud-mail/state/deployed-commit
cd /opt/icloud-mail/src
export ICLOUD_DEPLOY_REVISION=$(cat /opt/icloud-mail/state/deployed-commit)
docker compose ps
docker compose exec -T icloud-api cat /app/keys/admin-password
```

排除失败原因后手动重试：

```sh
sudo -u muhaoxing /usr/local/bin/icloud-mail-deploy --retry
```

暂停自动部署：`sudo systemctl disable --now icloud-mail-deploy.timer`。部署脚本及 systemd 单元安装在仓库之外，后续修改它们需重新安装；应用、边车、Dockerfile 和 Compose 配置的主分支变更会自动生效。旧镜像保留供恢复使用，需按磁盘情况定期清理；不要执行 `docker compose down -v`。

现有 HTTPS 配置：`/opt/1panel/www/conf.d/icloud2.conf`，对应仓库模板 `deploy/nginx-icloud2.conf`，证书续期沿用服务器现有机制。该站点只信任 Cloudflare 公布的网段恢复真实客户端地址，并覆写传入的 `X-Forwarded-For`。站点模板修改后需单独安装并检查、重新加载 OpenResty。不要把边车端口暴露公网。真机 Mac OABS 硬件证明仍需自有真机导出，部署不包含凭据或账号。
