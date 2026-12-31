# macOS 个人微信 4.x 读取与权限说明

本工具面向 **macOS 个人微信 4.x**（Apple Silicon `arm64` 与 Intel `x86_64` 均支持），底层使用 SQLCipher 4（AES-256-CBC + 每页 4096 字节 + Reserve 80 字节 + HMAC-SHA512）。不支持旧版微信 3.x（`2.0b4.0.9` 目录）。

## 1. 数据目录位置

macOS 微信 4.x 的本地加密数据库通常位于：

```text
~/Library/Containers/com.tencent.xinWeChat/Data/Documents/xwechat_files/<账号目录>/db_storage/
```

核心结构：
- `contact/contact.db`：联系人、群名称与备注
- `session/session.db`：会话列表
- `message/message_*.db`、`message/biz_message_*.db`：普通聊天与公众号消息分片
- `migrate/unspportmsg.db`：保留库（无内存密钥，解密时自动跳过并记录于 `skipped_databases`）

## 2. macOS 系统权限与前提条件

与 Windows 不同，macOS 有两层内核/隐私保护需要用户本人显式授权：

### 条件 A：完全磁盘访问权限（读取微信容器目录）

macOS 的 TCC 隐私框架默认禁止外部应用和终端读取 `~/Library/Containers/com.tencent.xinWeChat/`（会报 `Operation not permitted`）。

解决方法（二选一）：
1. **推荐**：打开 **系统设置 → 隐私与安全性 → 完全磁盘访问权限（Full Disk Access）**，把你用来运行命令的 **终端（Terminal.app / iTerm2）**（以及如需直接让 Agent 访问则加上 **Antigravity**）开关打开，然后重启终端。
2. 或者在访达（Finder）中进入上述 `db_storage` 目录，将整个 `db_storage` 文件夹复制到你有读取权限的目录后再传入 `--db-dir`（注意复制时尽量保持微信静止，并连同 `-wal`/`-shm` 一起复制以保证最新消息完整）。

### 条件 B：允许读取运行中微信进程的内存（Hardened Runtime / SIP）

官方 `/Applications/WeChat.app` 启用了 **Hardened Runtime（`flags=runtime`）** 且不含 `get-task-allow`。当系统开启 SIP（`csrutil status` 为 `enabled`，macOS 默认状态）时，内核会拒绝 `task_for_pid()` 读取其进程内存。

> **⚠️ 微信 4.2.x 重要提醒**：实测新版微信 **4.2.2** 带有更严格的签名/容器自检，直接对 `/Applications/WeChat.app` 执行 `codesign --force --deep --sign -` 会导致微信启动即退出（`exit 255` / `lstat: No such file or directory`）。**请勿对微信 4.2.x 原地重签名**，以免影响日常使用。

推荐的两种合规方案：

1. **方案 1（适用于微信 4.2.x，不修改任何微信文件）**：
   - 在恢复模式（Apple Silicon 关机后长按电源键 → 选项 → 实用工具 → 终端）临时执行 `csrutil disable` 并重启。
   - 保持原版官方微信正常登录运行，在终端执行 `decrypt` 创建明文快照：
     ```bash
     sudo python3 scripts/chatcracker_mac.py decrypt \
       --db-dir "$HOME/Library/Containers/com.tencent.xinWeChat/Data/Documents/xwechat_files/<账号>/db_storage" \
       --out-dir "$HOME/WeChatSnapshots/snap-$(date +%Y%m%d)" \
       --verbose
     ```
   - 快照创建完成后，可随时回到恢复模式执行 `csrutil enable` 重新开启 SIP。
   - **后续所有查询命令都不需要 `sudo`，也不依赖关闭 SIP**。
2. **方案 2（早期微信 4.0.x / 4.1.x 官网版无自检时）**：
   - 若确认所用旧版本允许对副本重签名，应先复制独立副本测试，切勿破坏 `/Applications/WeChat.app`。

### 备选方案：通过 `--keys-stdin` 传入外部提取的密钥（不落盘）

如果某个较新的微信 4.2.x 小版本调整了内存中的密钥驻留形态，纯内存扫描未能命中全部数据库，可以通过 `lldb` 挂钩 `sqlite3_key` / `CCCryptorCreate` 等方式在内存中捕获密钥，并直接通过管道传入（无需写入任何密钥文件）：

```bash
<你的密钥输出命令> | python3 scripts/chatcracker_mac.py decrypt \
  --db-dir "$HOME/Library/Containers/com.tencent.xinWeChat/Data/Documents/xwechat_files/<账号>/db_storage" \
  --out-dir "$HOME/WeChatSnapshots/snap-$(date +%Y%m%d)" \
  --keys-stdin
```

`--keys-stdin` 支持：
- JSON 字典：`{"contact/contact.db": "x'<64位key><32位salt>'", ...}` 或 `{"contact.db": {"enc_key": "..."}}`
- JSON 数组或逐行 64 位 / 96 位 Hex 字符串

所有传入密钥都会逐库通过 **SQLCipher 4 页 1 HMAC-SHA512 校验**（同时兼容已派生 32 字节 Raw Key 和 256,000 轮 PBKDF2 派生前密钥），且绝不输出或写入磁盘。

## 3. 压缩正文（Zstandard）支持

微信 4.x 的部分长消息、引用消息和 XML 卡片正文使用 Zstandard（魔数 `28 b5 2f fd`）压缩。

本脚本在 macOS 上会自动按以下顺序寻找 Zstd 解码后端：
1. Python 3.14+ 标准库 `compression.zstd`
2. Python 第三方包 `zstandard`（可选：`pip3 install --user zstandard`）
3. 系统 / Homebrew `libzstd.dylib`（可选：`brew install zstd`）
4. `zstd` 命令行工具

如果当前 Mac（如自带 Python 3.9）未安装任何 Zstd 后端：
- **所有未压缩的普通文字聊天记录仍可正常解密与读取**；
- 查询遇到压缩消息时会报错停止，并提示安装 Zstandard 解码后端（`pip3 install --user zstandard`、`brew install zstd` 或使用 Python 3.14），避免静默遗漏压缩正文；
- 安装好后端后，直接重新查询**同一个已有快照**即可解出全部压缩正文，无需重新解密。

## 4. 快照一致性与校验机制

- **稳定捕获**：对每个库同时比对主 `.db` 大小/修改时间、`-wal` 内容与 `-shm` WAL-index 双头；写入期间自动重试最多 12 次。
- **WAL 合并**：校验 WAL 头校验和、代次 salt、帧连续校验和、每帧 SQLCipher 4 HMAC-SHA512 以及 WAL-index `mxFrame` 提交边界；只应用已提交帧，拒绝截断或损坏的 WAL。
- **FTS5 特殊库**：微信的三个全文索引库使用专有 `MMFtsTokenizer`；脚本会校验其全部物理表与 schema，并在 `quick_check_scope` 中明确标注范围。
- **原子发布**：所有解密库先写入同级隐藏暂存目录，全部通过 `PRAGMA quick_check` 后再原子重命名到 `--out-dir`；中途失败自动清理暂存目录。
