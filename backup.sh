#!/usr/bin/env bash
# 拾光密码库 备份脚本：整目录打包，保留最近 14 份
# 用法：放到项目根目录，chmod +x backup.sh，配 cron：
#   30 3 * * * /opt/shiguang-vault/backup.sh >> /var/log/sgvault-backup.log 2>&1
set -euo pipefail

APP_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
DATA_DIR="${APP_DIR}/data"
BACKUP_DIR="${APP_DIR}/backups"
KEEP=14
STAMP="$(date +%Y%m%d-%H%M%S)"

mkdir -p "${BACKUP_DIR}"

if [ ! -d "${DATA_DIR}" ]; then
  echo "[$(date '+%F %T')] 数据目录不存在：${DATA_DIR}" >&2
  exit 1
fi

# 先做一份 sqlite 一致性快照（容器内有 sqlite3 时），失败则退回整目录打包
TMP_DIR="$(mktemp -d)"
trap 'rm -rf "${TMP_DIR}"' EXIT

if docker exec shiguang-vault sh -c 'command -v sqlite3' >/dev/null 2>&1; then
  docker exec shiguang-vault sqlite3 /data/db.sqlite3 ".backup '/data/.db.snapshot'"
  docker cp shiguang-vault:/data/.db.snapshot "${TMP_DIR}/db.sqlite3"
  docker exec shiguang-vault rm -f /data/.db.snapshot
  tar czf "${BACKUP_DIR}/vault-${STAMP}.tar.gz" -C "${DATA_DIR}" --exclude=db.sqlite3 --exclude='db.sqlite3-*' . -C "${TMP_DIR}" db.sqlite3
else
  tar czf "${BACKUP_DIR}/vault-${STAMP}.tar.gz" -C "${DATA_DIR}" .
fi

chmod 600 "${BACKUP_DIR}/vault-${STAMP}.tar.gz"

# 清理旧备份
ls -1t "${BACKUP_DIR}"/vault-*.tar.gz 2>/dev/null | tail -n +$((KEEP + 1)) | xargs -r rm -f

echo "[$(date '+%F %T')] 备份完成：vault-${STAMP}.tar.gz ($(du -h "${BACKUP_DIR}/vault-${STAMP}.tar.gz" | cut -f1))"
