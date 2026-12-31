#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
CLI="$SCRIPT_DIR/chatcracker_mac.py"

echo "============================================================"
echo "  ChatCracker for macOS — 微信 4.x 本地快照一键向导"
echo "============================================================"
echo ""

DOCTOR_JSON="$(python3 "$CLI" doctor)"

CONTAINER_ACCESS="$(python3 -c 'import json,sys; print(json.loads(sys.argv[1]).get("container_access",""))' "$DOCTOR_JSON")"
HARDENED="$(python3 -c 'import json,sys; print(str(json.loads(sys.argv[1]).get("wechat_app",{}).get("hardened_runtime")).lower())' "$DOCTOR_JSON")"
SIP_ENABLED="$(python3 -c 'import json,sys; print(str(json.loads(sys.argv[1]).get("sip_enabled")).lower())' "$DOCTOR_JSON")"
ZSTD_BACKEND="$(python3 -c 'import json,sys; print(json.loads(sys.argv[1]).get("zstd_backend","none"))' "$DOCTOR_JSON")"
WECHAT_VER="$(python3 -c 'import json,sys; print(json.loads(sys.argv[1]).get("wechat_app",{}).get("version") or "unknown")' "$DOCTOR_JSON")"

echo "当前环境：WeChat ${WECHAT_VER} | Zstd=${ZSTD_BACKEND} | SIP=${SIP_ENABLED} | HardenedRuntime=${HARDENED}"
echo ""

# 1. 检查完全磁盘访问权限
if [ "$CONTAINER_ACCESS" = "permission_denied" ]; then
  echo "[步骤 1/3] macOS 当前拦截了终端对微信容器目录的读取。"
  echo "即将为你打开「系统设置 → 隐私与安全性 → 完全磁盘访问权限」。"
  echo "请在列表中开启【终端 (Terminal)】（以及如需 Agent 直接读取可开启 Antigravity），"
  echo "然后按系统提示重启终端，再次运行本脚本即可继续。"
  echo ""
  open "x-apple.systempreferences:com.apple.preference.security?Privacy_AllFiles" || true
  exit 1
fi

# 2. 发现微信 4.x 账号目录
DISCOVER_JSON="$(python3 "$CLI" discover)"
DB_DIR="$(python3 - "$DISCOVER_JSON" << 'PYEOF'
import json, sys
data = json.loads(sys.argv[1])
sources = data.get("sources", [])
if not sources:
    sys.exit(2)
if len(sources) == 1:
    print(sources[0]["db_dir"])
    sys.exit(0)
sys.stderr.write("发现多个微信 4.x 账号目录，请选择要读取的编号：\n")
for idx, item in enumerate(sources, 1):
    sys.stderr.write(f"  [{idx}] {item['account']} ({item['database_count']} 个库) -> {item['db_dir']}\n")
while True:
    sys.stderr.write("请输入编号: ")
    sys.stderr.flush()
    choice = sys.stdin.readline().strip()
    if choice.isdigit() and 1 <= int(choice) <= len(sources):
        print(sources[int(choice) - 1]["db_dir"])
        sys.exit(0)
    sys.stderr.write("无效编号，请重试。\n")
PYEOF
)" || {
  echo "未发现个人微信 4.x 的 db_storage 目录。"
  echo "请确认微信 4.x 已登录过至少一次，或手动传入 --db-dir 运行 chatcracker_mac.py decrypt。"
  exit 1
}

echo "[步骤 1/3] 已定位微信数据库目录："
echo "  $DB_DIR"
echo ""

# 3. 检查 Hardened Runtime 签名（绝不原地覆盖 /Applications/WeChat.app 的官方签名）
if [ "$HARDENED" = "true" ] && [ "$SIP_ENABLED" != "false" ]; then
  echo "[步骤 2/3] 检测到官方 /Applications/WeChat.app (${WECHAT_VER}) 启用了 Hardened Runtime 且 SIP 已开启。"
  echo ""
  echo "注意：新版微信 4.2.x 对应用自身签名与沙箱有校验，直接对 /Applications/WeChat.app"
  echo "执行 Ad-hoc 重签名会导致微信启动时自检退出（exit 255），因此本脚本不再原地修改官方微信。"
  echo ""
  echo "请二选一后继续："
  echo "  方案 A：在恢复模式临时关闭 SIP（csrutil disable）后直接运行本脚本，不修改任何微信文件；"
  echo "          导出完成后可随时 csrutil enable 恢复。"
  echo "  方案 B：如果你已有外部方式提取的密钥，可通过管道传入（不落盘）："
  echo "          <密钥输出> | python3 \"$CLI\" decrypt --db-dir \"$DB_DIR\" --out-dir \"\$HOME/WeChatSnapshots/snap-\$(date +%Y%m%d-%H%M%S)\" --keys-stdin"
  exit 1
else
  echo "[步骤 2/3] 系统环境已允许内存读取。"
  if ! pgrep -x WeChat >/dev/null 2>&1; then
    echo "正在打开微信，请先登录账号..."
    open -a WeChat
    printf "微信登录完成且聊天列表加载完毕后，请按回车键继续..."
    read -r _
  fi
fi

# 4. 创建明文校验快照
SNAP_DIR="$HOME/WeChatSnapshots/snap-$(date +%Y%m%d-%H%M%S)"
mkdir -p "$HOME/WeChatSnapshots"

echo ""
echo "[步骤 3/3] 正在只读解密、校验 WAL 并创建明文快照（需要输入本机开机密码）..."
echo "  输出目录：$SNAP_DIR"
echo ""

if sudo python3 "$CLI" decrypt \
  --db-dir "$DB_DIR" \
  --out-dir "$SNAP_DIR" \
  --timeout 120 \
  --verbose; then
  echo ""
else
  echo ""
  echo "纯内存扫描未命中全部密钥，自动切换到 macOS 原生 DTrace PBKDF2 探针（不启动 LLDB、不修改官方微信、密钥不落盘）："
  echo "  即将重启微信到登录界面，请等终端提示【DTrace 已无损挂接】后，再在微信窗口点击【进入微信】登录！"
  echo ""
  osascript -e 'tell application "WeChat" to quit' 2>/dev/null || true
  for _ in 1 2 3 4 5; do
    if ! pgrep -x WeChat >/dev/null 2>&1; then
      break
    fi
    sleep 1
  done
  open -a WeChat
  WX_PID=""
  for _ in 1 2 3 4 5 6 7 8 9 10; do
    WX_PID="$(pgrep -x WeChat | head -n 1 || true)"
    if [ -n "$WX_PID" ]; then
      break
    fi
    sleep 0.5
  done
  if [ -z "$WX_PID" ]; then
    echo "未能自动启动微信，请手动打开微信到登录界面后重试。"
    exit 1
  fi
  sudo python3 "$SCRIPT_DIR/dtrace_capture_and_decrypt.py" \
    --pid "$WX_PID" \
    --db-dir "$DB_DIR" \
    --out-dir "$SNAP_DIR" \
    --timeout 120
fi

echo ""
echo "正在以普通用户权限执行不可变快照完整性校验..."
python3 "$CLI" inspect --decrypted-dir "$SNAP_DIR" >/dev/null
COMPLETE="$(python3 -c 'import json,sys; print(str(json.load(open(sys.argv[1], encoding="utf-8")).get("complete")).lower())' "$SNAP_DIR/snapshot_manifest.json")"
if [ "$COMPLETE" != "true" ]; then
  echo "快照不完整（complete=false），未覆盖全部数据库，不能作为全量快照使用。" >&2
  exit 1
fi

echo ""
echo "============================================================"
echo "  完成！明文快照已通过全部 HMAC / WAL / quick_check 校验"
echo "  快照路径：$SNAP_DIR"
echo "============================================================"
echo "现在你可以回到 Antigravity 对话中发送以下路径，让我直接为你检索与整理："
echo "  $SNAP_DIR"
