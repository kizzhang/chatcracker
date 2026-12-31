# 个人微信 4.x 本地读取

使用统一入口 `scripts/wecomcracker.py`，在子命令后加 `--app wechat`。现有企微命令和兼容入口不变。本实现已在 Windows 微信 4.1.15.51 验证；不同版本可能改变内存配置布局，无法校验时应停止，不注入客户端或修改权限。

## 环境与发现

需要 64 位 Windows、正常权限的 Python 3.14，以及本用户登录中的 `Weixin.exe`。压缩正文使用标准库 `compression.zstd`；不安装第三方 Python 依赖。

```powershell
python scripts/wecomcracker.py doctor --app wechat
python scripts/wecomcracker.py discover --app wechat
python scripts/wecomcracker.py discover --app wechat --data-root 'E:\WeChat'
```

自动发现读取当前用户的配置和注册表，也支持传入保存根目录、账号目录或 `db_storage`。多个账号时先明确用户要读取的账号。数据库密钥仅从当前 Windows 会话中可读的 `Weixin.exe` 恢复，并须通过所选目录各库的首个页 HMAC 校验；不保存密钥或内存内容。

## 创建快照

```powershell
python scripts/wecomcracker.py decrypt --app wechat `
  --db-dir '<账号目录>\db_storage' `
  --out-dir '<源目录以外的全新目录>' --timeout 120
```

脚本拒绝现存输出路径、与源相交的路径和经过重解析点的输出路径。先验证所有待读取库的密钥，随后逐库复制稳定的加密数据库、WAL 与 WAL-index 头，再按 SQLCipher 4 的 4096 字节页进行 AES-256-CBC 解密与 HMAC-SHA512 认证。仅跳过无进程内密钥、查询不使用的保留库 `migrate/unspportmsg.db`，在清单的 `skipped_databases` 中记录路径与原因；其他数据库仍须全部验证。

WAL 检查头、代次、连续校验和及提交边界；存在稳定 WAL-index 时，先将其 `aSalt` 与 WAL 头的 salt 逐字节核对，再以其 `mxFrame` 为已提交边界。代次不一致时拒绝快照，避免把旧代次帧数当作当前提交边界；清单的 `wal_index` 同时保留帧数和代次标识。只应用已提交帧，处理数据库截断，拒绝丢帧或损坏的当前代次。此模式不接受 `--base-only`。

成功要求 `success:true`、`complete:true`、`failed:0`，每库 `quick_check:ok`。结果在 `db/`，清单在 `snapshot_manifest.json`。报告输出路径、`complete` 和 `wal_processed`。

所有数据库先写入输出路径旁的唯一临时目录；全部校验通过后，才通过目录重命名发布最终快照。失败或键盘中断会删除临时目录，使原输出路径可用于重试。若系统拒绝清理，错误会明确列出残留临时目录，不能将其视为成功快照。

捕获期间 WAL/SHM 被微信删除或替换时，会将该次捕获视为不稳定并重试，最多尝试 12 次；权限错误等其他读取错误仍会中止。

微信的三个 FTS 库依赖 `MMFtsTokenizer`。标准 SQLite 无法验证其分词器语义时，脚本校验所有物理表和 schema，在 `quick_check_scope` 明确标注范围；聊天正文保留在普通消息库中。逐库稳定捕获不保证整个账号各库属于同一个原子事务；清单记录各库时间，`cross_database_atomic:false`。

## 查询

```powershell
python scripts/wecomcracker.py inspect --app wechat --decrypted-dir '<快照>'
python scripts/wecomcracker.py sessions --app wechat --decrypted-dir '<快照>' --keyword '项目'
python scripts/wecomcracker.py messages --app wechat --decrypted-dir '<快照>' --conversation-id '<username 或会话哈希>' --limit 100
python scripts/wecomcracker.py search --app wechat --decrypted-dir '<快照>' --keyword '待办' --limit 100
```

`messages`、`search` 支持包含边界的 Unix 秒 `--since`、`--until`；`search` 也可加 `--conversation-id`。先用 `sessions` 将显示名称解析为准确会话 ID。查询合并普通聊天和公众号各分片，按时间从新到旧返回，同秒消息按 `sort_seq` 从大到小排序；不需要额外导出索引。

查询仅接受成功的快照，使用不可变只读 SQLite，并拒绝非空明文 WAL。输出含 `complete`、`wal_processed`、消息来源库和表、`local_id`、`server_id`、发送者、UTC 时间、正文与解析状态。文件传输密钥和类似令牌在文本输出中遮盖。`scanned_unresolved_messages` 表示扫描中未解出的正文，不能把空解析当成不存在消息。

`inspect` 会重新执行不可变只读完整性检查，并将每个数据库的当前 SHA-256 与快照清单核对；损坏、修改、缺少记录哈希或存在非空明文 WAL 时拒绝报告成功。`quick_check_scope` 来自本次实际检查；微信专用 FTS 库仍明确标注物理表检查范围。若压缩备用正文未能解析，消息保留 `compress_content:..._unresolved` 状态，并计入未解析消息数量，即使未恢复出文本。

## 数据模型与整理

- `contact/contact.db` 的 `contact` 提供备注和昵称；其中含群和公众号，不等于好友总数。
- `session/session.db` 的 `SessionTable` 提供会话身份。
- `message/message_*.db` 与 `biz_message_*.db` 的 `Msg_<MD5(username)>` 保存消息。
- 发送者编号必须关联**消息所在分片**的 `Name2Id.rowid`，不可套用其他库的编号。
- `message_content`、`compress_content` 可能为 UTF-8 或 Zstandard；复合 `local_type` 的低 32 位表示基础类型。
- 收藏、朋友圈和媒体数据库随快照保留；常规 `messages`/`search` 查询不自动转写语音、识别图片或读取附件。

## 按需查看图片

个人微信 4.x 将本地图片以加密 `.dat` 文件保存在 `<账号目录>\msg\attach\<会话哈希>\<YYYY-MM>\Img\`（常见变体：`_h.dat` 高清原图、`.dat` 常规图、`_b.dat` 大图、`_t.dat` 缩略图）。仅在用户明确需要查看某条图片消息时，使用 `image --app wechat` 按需解密到全新独立目录：

```powershell
# 1. 先列出某会话中的图片消息及元数据（不解密、不写文件）
python scripts/wecomcracker.py image --app wechat `
  --decrypted-dir '<快照>' --conversation-id '<username 或会话哈希>' --list --limit 20

# 2. 按需解密指定消息的图片到全新输出目录（默认自动优先高清变体；跨分片存在相同 local_id 时请使用 --message-id）
python scripts/wecomcracker.py image --app wechat `
  --decrypted-dir '<快照>' --conversation-id '<username 或会话哈希>' `
  --message-id 'message_0.db:Msg_<会话哈希>:42' --out-dir '<源目录和快照目录以外的全新目录>'

# 3. 也可直接解密单个本地 .dat 文件（无需明文快照）
python scripts/wecomcracker.py image --app wechat `
  --dat '<账号目录>\msg\attach\<会话哈希>\2026-12\Img\<文件名>.dat' `
  --out-dir '<全新输出目录>'
```

- **支持的格式**：支持微信 4.x V2（`07 08 V2 08 07`，覆盖 JPEG/PNG/GIF/WebP/BMP/WXGF）、V1（`07 08 V1 08 07`，含尾字节推断的 JPEG/PNG/GIF）、旧版单字节 XOR 及明文图片。
- **离线密钥派生**：V2 图片密钥仅通过当前 Windows 用户的本地 `xwechat` `kvcomm` 统计文件与账号目录名在进程内存中离线派生，无需扫描 `Weixin.exe` 内存；派生出的密钥与 UIN 绝不打印、记录或落盘。快照模式导出明文图片时始终要求 `snapshot_manifest.json` 中保留有效且可验证的本地 `source` 字段以确认源账号隔离边界；若原账号目录已迁移、原 `db_storage` 已被删除或附件位于其他本地账号副本，可显式传入 `--account-dir` 覆盖附件查找位置（仍受原 `source` 隔离校验约束；罕见自定义环境下还可配合 `--kvcomm-dir` / `--wxid`）。仅列出消息的 `--list` 不导出明文，因此不依赖可用的 `source` 字段。
- **WXGF（HEVC）转码**：部分微信 4.x 图片解密后为微信私有 `wxgf`（HEVC）容器。若系统 `PATH` 中存在 `ffmpeg`（可通过 `doctor --app wechat` 的 `ffmpeg_available` 检查，不搜索当前工作目录），脚本会按 HEVC 分段长度启发式优先尝试主视频流并转为 PNG；未安装 `ffmpeg` 时会明确提示，或可添加 `--raw-wxgf` 输出原始 `.wxgf`。
- **安全边界**：`--out-dir` 必须尚不存在，且不得位于源账号目录、明文快照目录或其祖先目录下，也不得经过重解析点/目录联接或使用扩展/网络路径；先写入临时目录，校验后再原子发布。

做工作生活回顾时，先明确日期和时区，优先检查本人参与的对话与点名事项。群公告、推送和转发并不自动构成本人的承诺。核对后续回复后再区分完成、取消、替代和未确认事项，证据保留会话、时间和消息来源 ID。不要把沉默判定为完成，也不要把聊天中的提议写成已经达成的结果。
