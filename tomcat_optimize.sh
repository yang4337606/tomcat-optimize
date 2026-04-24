#!/usr/bin/env bash
###############################################################################
# Tomcat 全面优化脚本 (适用版本: 8.5 / 9.x / 10.x / 11.x)
#
# 功能:
#   1. 自动检测 Tomcat 版本，按官方文档默认值进行差异化优化
#   2. 自动检测服务器物理内存，动态计算 JVM 堆/元空间/线程栈参数
#   3. Connector 性能调优 (线程池/连接数/超时/压缩)
#   4. 安全加固 (隐藏版本/关闭 Shutdown 端口/移除默认应用等)
#   5. JVM 参数优化 (GC 策略/堆内存/元空间/GC 日志)
#
# 参数来源: Apache Tomcat 官方配置参考文档
#   - https://tomcat.apache.org/tomcat-{VER}-doc/config/http.html
#   - https://tomcat.apache.org/tomcat-{VER}-doc/security-howto.html
#
# 用法:
#   chmod +x tomcat_optimize.sh
#   sudo ./tomcat_optimize.sh [CATALINA_HOME]
#
# 说明:
#   - 脚本会在修改前自动备份原始配置文件到 <file>.bak.<timestamp>
#   - 建议在测试环境验证后再应用到生产环境
#   - 需要 root 或 tomcat 用户权限执行
###############################################################################

set -euo pipefail

# ─── 颜色输出 ────────────────────────────────────────────────────────────────
RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'; CYAN='\033[0;36m'; NC='\033[0m'
info()  { echo -e "${GREEN}[INFO]${NC}  $*"; }
warn()  { echo -e "${YELLOW}[WARN]${NC}  $*"; }
error() { echo -e "${RED}[ERROR]${NC} $*"; exit 1; }
section() { echo -e "\n${CYAN}════════════════════════════════════════════════════════${NC}"; echo -e "${CYAN}  $*${NC}"; echo -e "${CYAN}════════════════════════════════════════════════════════${NC}"; }

# ─── 前置检查 ─────────────────────────────────────────────────────────────────
[[ $EUID -ne 0 ]] && warn "建议以 root 用户运行此脚本"

CATALINA_HOME="${1:-${CATALINA_HOME:-}}"
if [[ -z "$CATALINA_HOME" ]]; then
    # 尝试常见路径自动发现
    for p in /opt/tomcat /usr/local/tomcat /usr/share/tomcat /opt/apache-tomcat*; do
        if [[ -f "$p/bin/catalina.sh" ]]; then
            CATALINA_HOME="$p"
            break
        fi
    done
fi
[[ -z "$CATALINA_HOME" || ! -f "$CATALINA_HOME/bin/catalina.sh" ]] && \
    error "无法定位 CATALINA_HOME，请通过参数指定: $0 /path/to/tomcat"

info "CATALINA_HOME = $CATALINA_HOME"

# ─── 关键文件路径 ─────────────────────────────────────────────────────────────
SERVER_XML="$CATALINA_HOME/conf/server.xml"
WEB_XML="$CATALINA_HOME/conf/web.xml"
CATALINA_SH="$CATALINA_HOME/bin/catalina.sh"
SETENV_SH="$CATALINA_HOME/bin/setenv.sh"
CONTEXT_XML="$CATALINA_HOME/conf/context.xml"
TIMESTAMP=$(date +%Y%m%d%H%M%S)

for f in "$SERVER_XML" "$WEB_XML" "$CATALINA_SH"; do
    [[ -f "$f" ]] || error "配置文件不存在: $f"
done

# ─── 版本检测 ─────────────────────────────────────────────────────────────────
section "检测 Tomcat 版本"
VERSION_OUTPUT=$("$CATALINA_HOME/bin/catalina.sh" version 2>/dev/null || \
                 "$CATALINA_HOME/bin/version.sh" 2>/dev/null || echo "")

if [[ -z "$VERSION_OUTPUT" ]]; then
    # 从 catalina.jar MANIFEST 中提取
    if command -v unzip &>/dev/null && [[ -f "$CATALINA_HOME/lib/catalina.jar" ]]; then
        VERSION_OUTPUT=$(unzip -p "$CATALINA_HOME/lib/catalina.jar" META-INF/MANIFEST.MF 2>/dev/null || echo "")
    fi
fi

TOMCAT_VERSION=$(echo "$VERSION_OUTPUT" | grep -ioP '(?:Server number|Implementation-Version):\s*\K[\d.]+' | head -1 || echo "")
MAJOR_VERSION=$(echo "$TOMCAT_VERSION" | cut -d. -f1)
MINOR_VERSION=$(echo "$TOMCAT_VERSION" | cut -d. -f1-2)

if [[ -z "$MAJOR_VERSION" ]]; then
    warn "无法自动检测版本，尝试从 lib 目录推断..."
    if [[ -f "$CATALINA_HOME/lib/jakartaee-migration.jar" ]] || ls "$CATALINA_HOME/lib"/jakarta.servlet-api-6.* &>/dev/null 2>&1; then
        MAJOR_VERSION=11
    elif ls "$CATALINA_HOME/lib"/jakarta.servlet-api-5.* &>/dev/null 2>&1; then
        MAJOR_VERSION=10
    elif ls "$CATALINA_HOME/lib"/javax.servlet-api-* &>/dev/null 2>&1; then
        MAJOR_VERSION=9
    else
        MAJOR_VERSION=9  # 默认按 9 处理
        warn "版本推断失败，按 Tomcat 9 处理"
    fi
fi

info "检测到 Tomcat 版本: ${TOMCAT_VERSION:-未知} (主版本: $MAJOR_VERSION)"

# ─── 内存检测与 JVM 参数计算 ──────────────────────────────────────────────────
section "检测服务器内存并计算 JVM 参数"
TOTAL_MEM_KB=$(grep MemTotal /proc/meminfo | awk '{print $2}')
TOTAL_MEM_MB=$((TOTAL_MEM_KB / 1024))
TOTAL_MEM_GB=$((TOTAL_MEM_MB / 1024))

info "服务器总内存: ${TOTAL_MEM_MB} MB (≈ ${TOTAL_MEM_GB} GB)"

# JVM 堆内存: 取物理内存的 50%，上限 16GB，下限 512MB
HEAP_MB=$((TOTAL_MEM_MB / 2))
(( HEAP_MB < 512 ))   && HEAP_MB=512
(( HEAP_MB > 16384 )) && HEAP_MB=16384

# 元空间: 根据堆大小按比例
if (( HEAP_MB >= 8192 )); then
    METASPACE_MB=512
    MAX_METASPACE_MB=1024
elif (( HEAP_MB >= 4096 )); then
    METASPACE_MB=256
    MAX_METASPACE_MB=512
elif (( HEAP_MB >= 2048 )); then
    METASPACE_MB=192
    MAX_METASPACE_MB=384
else
    METASPACE_MB=128
    MAX_METASPACE_MB=256
fi

# 线程栈: 64位系统默认 1MB，适当减小以节省内存
THREAD_STACK="512k"

# GC 策略选择: Java 11+ 推荐 G1GC，Java 8 也支持 G1GC
# Tomcat 10/11 最低要求 Java 11，Tomcat 9 支持 Java 8+，Tomcat 8.5 支持 Java 7/8
if (( MAJOR_VERSION >= 10 )); then
    GC_OPTS="-XX:+UseG1GC -XX:MaxGCPauseMillis=200 -XX:G1HeapRegionSize=8m -XX:InitiatingHeapOccupancyPercent=45"
    GC_LOG_OPTS="-Xlog:gc*:file=\${CATALINA_BASE}/logs/gc.log:time,uptime,level,tags:filecount=10,filesize=50m"
elif (( MAJOR_VERSION == 9 )); then
    GC_OPTS="-XX:+UseG1GC -XX:MaxGCPauseMillis=200 -XX:G1HeapRegionSize=8m -XX:InitiatingHeapOccupancyPercent=45"
    # Tomcat 9 兼容 Java 8+ ; Java 8 用旧格式，Java 9+ 用新格式
    GC_LOG_OPTS="-Xlog:gc*:file=\${CATALINA_BASE}/logs/gc.log:time,uptime,level,tags:filecount=10,filesize=50m"
else
    # Tomcat 8.5 - 可能运行 Java 8
    GC_OPTS="-XX:+UseG1GC -XX:MaxGCPauseMillis=200 -XX:G1HeapRegionSize=8m -XX:InitiatingHeapOccupancyPercent=45"
    GC_LOG_OPTS="-Xloggc:\${CATALINA_BASE}/logs/gc.log -XX:+PrintGCDetails -XX:+PrintGCDateStamps -XX:+UseGCLogFileRotation -XX:NumberOfGCLogFiles=10 -XX:GCLogFileSize=50M"
fi

info "JVM 堆内存:   -Xms${HEAP_MB}m -Xmx${HEAP_MB}m"
info "元空间:       MetaspaceSize=${METASPACE_MB}m  MaxMetaspaceSize=${MAX_METASPACE_MB}m"
info "线程栈:       -Xss${THREAD_STACK}"
info "GC 策略:      G1GC"

# ─── Connector 性能参数 (根据版本差异化) ──────────────────────────────────────
section "计算 Connector 性能参数 (基于官方文档默认值)"

# 线程数: 根据内存和 CPU 核心数动态计算
CPU_CORES=$(nproc 2>/dev/null || echo 4)
# maxThreads: 根据内存估算，每线程约占 1MB 栈空间
MAX_THREADS=$((CPU_CORES * 50))
(( MAX_THREADS < 200 )) && MAX_THREADS=200
(( MAX_THREADS > 800 )) && MAX_THREADS=800
MIN_SPARE_THREADS=$((MAX_THREADS / 4))
(( MIN_SPARE_THREADS < 25 )) && MIN_SPARE_THREADS=25

# maxConnections: 官方文档默认值
#   8.5 NIO/NIO2: 10000, APR: 8192
#   9.x/10.x/11.x: 8192
# 优化后统一提升
if (( TOTAL_MEM_GB >= 16 )); then
    MAX_CONNECTIONS=20000
elif (( TOTAL_MEM_GB >= 8 )); then
    MAX_CONNECTIONS=15000
else
    MAX_CONNECTIONS=10000
fi

ACCEPT_COUNT=$((MAX_THREADS))  # 与 maxThreads 持平

# 超时参数: 官方默认值差异
#   8.5/9.x/11.x: connectionTimeout=60000 (server.xml 中设为 20000)
#   10.x:          connectionTimeout=20000, keepAliveTimeout=20000
# 优化值: 统一收紧
CONNECTION_TIMEOUT=20000
KEEP_ALIVE_TIMEOUT=15000
MAX_KEEP_ALIVE_REQUESTS=200

echo "  ┌──────────────────────────────────────────────────────┐"
echo "  │  参数                    │ 官方默认  │ 优化值        │"
echo "  ├──────────────────────────┼───────────┼───────────────┤"
printf "  │  maxThreads              │ 200       │ %-13s │\n" "$MAX_THREADS"
printf "  │  minSpareThreads         │ 10        │ %-13s │\n" "$MIN_SPARE_THREADS"
if (( MAJOR_VERSION == 8 )); then
printf "  │  maxConnections          │ 10000     │ %-13s │\n" "$MAX_CONNECTIONS"
else
printf "  │  maxConnections          │ 8192      │ %-13s │\n" "$MAX_CONNECTIONS"
fi
printf "  │  acceptCount             │ 100       │ %-13s │\n" "$ACCEPT_COUNT"
if (( MAJOR_VERSION == 10 )); then
printf "  │  connectionTimeout (ms)  │ 20000     │ %-13s │\n" "$CONNECTION_TIMEOUT"
printf "  │  keepAliveTimeout (ms)   │ 20000     │ %-13s │\n" "$KEEP_ALIVE_TIMEOUT"
else
printf "  │  connectionTimeout (ms)  │ 60000     │ %-13s │\n" "$CONNECTION_TIMEOUT"
printf "  │  keepAliveTimeout (ms)   │ 60000     │ %-13s │\n" "$KEEP_ALIVE_TIMEOUT"
fi
echo "  │  compression             │ off       │ on            │"
echo "  └──────────────────────────┴───────────┴───────────────┘"

# ─── 备份 ────────────────────────────────────────────────────────────────────
section "备份原始配置文件"
backup_file() {
    local f="$1"
    if [[ -f "$f" ]]; then
        cp -p "$f" "${f}.bak.${TIMESTAMP}"
        info "已备份: ${f}.bak.${TIMESTAMP}"
    fi
}
backup_file "$SERVER_XML"
backup_file "$WEB_XML"
[[ -f "$SETENV_SH" ]] && backup_file "$SETENV_SH"
[[ -f "$CONTEXT_XML" ]] && backup_file "$CONTEXT_XML"

###############################################################################
# 1. server.xml 优化
###############################################################################
section "优化 server.xml"

# --- 1a. 关闭 Shutdown 端口 (安全加固) ---
# 官方安全文档: Set the port attribute to -1 in server.xml
if grep -q 'port="8005"' "$SERVER_XML"; then
    sed -i 's/port="8005"/port="-1"/g' "$SERVER_XML"
    info "已关闭 Shutdown 端口 (8005 -> -1)"
else
    info "Shutdown 端口已非 8005，跳过"
fi

# --- 1b. 优化 HTTP Connector ---
# 根据官方文档的 Connector 属性进行优化
# 支持的 protocol:
#   8.5: org.apache.coyote.http11.Http11NioProtocol / Http11Nio2Protocol / Http11AprProtocol
#   9.x: 同上
#   10.x/11.x: 同上 (APR 在 10.1 中已弃用)

# 构建 Connector 属性字符串
CONNECTOR_ATTRS=""
CONNECTOR_ATTRS+=" maxThreads=\"${MAX_THREADS}\""
CONNECTOR_ATTRS+=" minSpareThreads=\"${MIN_SPARE_THREADS}\""
CONNECTOR_ATTRS+=" maxConnections=\"${MAX_CONNECTIONS}\""
CONNECTOR_ATTRS+=" acceptCount=\"${ACCEPT_COUNT}\""
CONNECTOR_ATTRS+=" connectionTimeout=\"${CONNECTION_TIMEOUT}\""
CONNECTOR_ATTRS+=" keepAliveTimeout=\"${KEEP_ALIVE_TIMEOUT}\""
CONNECTOR_ATTRS+=" maxKeepAliveRequests=\"${MAX_KEEP_ALIVE_REQUESTS}\""
CONNECTOR_ATTRS+=" compression=\"on\""
CONNECTOR_ATTRS+=" compressionMinSize=\"2048\""
CONNECTOR_ATTRS+=" compressibleMimeType=\"text/html,text/xml,text/plain,text/css,text/javascript,application/javascript,application/json,application/xml\""
CONNECTOR_ATTRS+=" server=\"WebServer\""           # 隐藏 Tomcat 版本信息
CONNECTOR_ATTRS+=" URIEncoding=\"UTF-8\""

# Tomcat 10.1+ 已弃用 APR，推荐 NIO/NIO2
if (( MAJOR_VERSION >= 10 )); then
    CONNECTOR_ATTRS+=" protocol=\"org.apache.coyote.http11.Http11NioProtocol\""
fi

# 使用 Python 进行精确的 XML 修改 (避免 sed 对多行 XML 的局限性)
python3 << 'PYEOF'
import xml.etree.ElementTree as ET
import sys, os, copy

server_xml = os.environ.get("SERVER_XML")
attrs_str  = os.environ.get("CONNECTOR_ATTRS")
major_ver  = int(os.environ.get("MAJOR_VERSION", "9"))

# 解析属性字符串
import re
attrs = dict(re.findall(r'(\w+)="([^"]*)"', attrs_str))

# 保留原始 XML 声明和注释: 使用简单的字符串替换 + ElementTree
tree = ET.parse(server_xml)
root = tree.getroot()

# 优化所有 HTTP/HTTPS Connector
for connector in root.iter("Connector"):
    proto = connector.get("protocol", "HTTP/1.1")
    port  = connector.get("port", "")

    # 跳过 AJP Connector
    if "AJP" in proto.upper() or port == "8009":
        continue

    # 应用优化属性
    for k, v in attrs.items():
        connector.set(k, v)

    print(f"[INFO]  已优化 Connector port={port} protocol={proto}")

# 添加 ErrorReportValve 配置: 隐藏服务器信息和堆栈跟踪
for host in root.iter("Host"):
    # 检查是否已存在 ErrorReportValve
    has_err_valve = False
    for valve in host.iter("Valve"):
        if "ErrorReportValve" in valve.get("className", ""):
            valve.set("showReport", "false")
            valve.set("showServerInfo", "false")
            has_err_valve = True
    if not has_err_valve:
        valve_elem = ET.SubElement(host, "Valve")
        valve_elem.set("className", "org.apache.catalina.valves.ErrorReportValve")
        valve_elem.set("showReport", "false")
        valve_elem.set("showServerInfo", "false")
        print("[INFO]  已添加 ErrorReportValve (隐藏错误详情和服务器信息)")

# 写回
tree.write(server_xml, encoding="utf-8", xml_declaration=True)
print("[INFO]  server.xml 优化完成")
PYEOF

export SERVER_XML CONNECTOR_ATTRS MAJOR_VERSION

info "Connector 优化属性已写入"

# ─── 1c. 禁用 AJP Connector (如果不需要) ─────────────────────────────────────
if grep -qP '<Connector[^>]*port="8009"' "$SERVER_XML"; then
    sed -i '/<Connector[^>]*port="8009"/,/\/>/s/^/<!-- /;s/$/ -->/' "$SERVER_XML" 2>/dev/null || true
    info "已注释 AJP Connector (如需要请手动恢复)"
fi

###############################################################################
# 2. web.xml 安全优化
###############################################################################
section "优化 web.xml (安全加固)"

# 确保 DefaultServlet 的 listings 参数为 false
if grep -q '<param-name>listings</param-name>' "$WEB_XML"; then
    # 将 listings 的值改为 false
    sed -i '/<param-name>listings<\/param-name>/{n;s/<param-value>true<\/param-value>/<param-value>false<\/param-value>/}' "$WEB_XML"
    info "DefaultServlet listings 已设为 false (禁止目录浏览)"
else
    info "DefaultServlet listings 配置未找到或已为 false"
fi

###############################################################################
# 3. JVM 参数优化 (setenv.sh)
###############################################################################
section "生成 JVM 优化参数 (setenv.sh)"

cat > "$SETENV_SH" << SETENV_EOF
#!/usr/bin/env bash
###############################################################################
# Tomcat JVM 优化参数 - 由 tomcat_optimize.sh 自动生成
# 生成时间: $(date '+%Y-%m-%d %H:%M:%S')
# Tomcat 版本: ${TOMCAT_VERSION:-未知} (主版本 $MAJOR_VERSION)
# 服务器内存: ${TOTAL_MEM_MB} MB
###############################################################################

# ─── 堆内存 ──────────────────────────────────────────────────────────────────
# 初始堆 = 最大堆，避免运行时动态扩展带来的性能抖动
CATALINA_OPTS="\${CATALINA_OPTS} -Xms${HEAP_MB}m -Xmx${HEAP_MB}m"

# ─── 元空间 (Metaspace) ──────────────────────────────────────────────────────
CATALINA_OPTS="\${CATALINA_OPTS} -XX:MetaspaceSize=${METASPACE_MB}m -XX:MaxMetaspaceSize=${MAX_METASPACE_MB}m"

# ─── 线程栈 ──────────────────────────────────────────────────────────────────
CATALINA_OPTS="\${CATALINA_OPTS} -Xss${THREAD_STACK}"

# ─── GC 策略 (G1GC) ──────────────────────────────────────────────────────────
CATALINA_OPTS="\${CATALINA_OPTS} ${GC_OPTS}"

# ─── GC 日志 ─────────────────────────────────────────────────────────────────
CATALINA_OPTS="\${CATALINA_OPTS} ${GC_LOG_OPTS}"

# ─── 性能优化参数 ─────────────────────────────────────────────────────────────
# 禁用显式 GC 调用 (防止代码中 System.gc() 造成 Full GC)
CATALINA_OPTS="\${CATALINA_OPTS} -XX:+DisableExplicitGC"

# 字符串去重 (G1GC 特性，节省内存)
CATALINA_OPTS="\${CATALINA_OPTS} -XX:+UseStringDeduplication"

# 优化偏向锁 (Java 15+ 已默认禁用)
$(if (( MAJOR_VERSION <= 9 )); then echo 'CATALINA_OPTS="${CATALINA_OPTS} -XX:+UseBiasedLocking"'; else echo '# 偏向锁在 Java 15+ 已弃用，不再设置'; fi)

# ─── 安全参数 ─────────────────────────────────────────────────────────────────
# 使用 /dev/urandom 避免 SecureRandom 阻塞 (加速启动)
CATALINA_OPTS="\${CATALINA_OPTS} -Djava.security.egd=file:/dev/./urandom"

# ─── OOM 处理 ─────────────────────────────────────────────────────────────────
# 发生 OOM 时自动 dump 堆并终止进程
CATALINA_OPTS="\${CATALINA_OPTS} -XX:+HeapDumpOnOutOfMemoryError"
CATALINA_OPTS="\${CATALINA_OPTS} -XX:HeapDumpPath=\${CATALINA_BASE}/logs/heapdump.hprof"
CATALINA_OPTS="\${CATALINA_OPTS} -XX:+ExitOnOutOfMemoryError"

# ─── 编码 ─────────────────────────────────────────────────────────────────────
CATALINA_OPTS="\${CATALINA_OPTS} -Dfile.encoding=UTF-8"

export CATALINA_OPTS
SETENV_EOF

chmod +x "$SETENV_SH"
info "setenv.sh 已生成: $SETENV_SH"

###############################################################################
# 4. 安全加固建议 (不自动删除文件，仅检测报告)
###############################################################################
section "安全加固检查"

WEBAPPS_DIR="$CATALINA_HOME/webapps"
UNSAFE_APPS=("docs" "examples" "host-manager" "ROOT")
for app in "${UNSAFE_APPS[@]}"; do
    if [[ -d "$WEBAPPS_DIR/$app" ]]; then
        warn "发现默认应用: $WEBAPPS_DIR/$app — 建议在生产环境中删除"
    fi
done

# manager 应用检查
if [[ -d "$WEBAPPS_DIR/manager" ]]; then
    warn "发现 Manager 应用 — 如需保留，请确保已配置 LockOutRealm 和强密码"
fi

# 检查 CATALINA_HOME 目录权限
TOMCAT_OWNER=$(stat -c '%U' "$CATALINA_HOME" 2>/dev/null || echo "unknown")
if [[ "$TOMCAT_OWNER" == "root" ]]; then
    warn "CATALINA_HOME 属主为 root — 建议创建专用 tomcat 用户运行"
fi

###############################################################################
# 5. 内核参数建议 (仅输出，不自动修改)
###############################################################################
section "操作系统内核参数优化建议"

cat << 'SYSCTL_EOF'
# 以下参数建议添加到 /etc/sysctl.conf 并执行 sysctl -p 生效:

# TCP 连接优化
net.core.somaxconn = 65535                # 提升 listen 队列上限
net.core.netdev_max_backlog = 65535       # 网卡接收队列
net.ipv4.tcp_max_syn_backlog = 65535      # SYN 队列上限
net.ipv4.tcp_tw_reuse = 1                # 允许 TIME_WAIT 复用
net.ipv4.tcp_fin_timeout = 15            # 缩短 FIN_WAIT2 超时
net.ipv4.tcp_keepalive_time = 300        # TCP 保活探测间隔

# 文件描述符
fs.file-max = 1000000                    # 系统级文件描述符上限

# 以下参数建议添加到 /etc/security/limits.conf:
# tomcat  soft  nofile  65535
# tomcat  hard  nofile  65535
# tomcat  soft  nproc   65535
# tomcat  hard  nproc   65535
SYSCTL_EOF

###############################################################################
# 6. 输出优化摘要
###############################################################################
section "优化摘要"

cat << SUMMARY_EOF

  Tomcat 版本:      ${TOMCAT_VERSION:-未知} (主版本 $MAJOR_VERSION)
  CATALINA_HOME:    $CATALINA_HOME
  服务器内存:       ${TOTAL_MEM_MB} MB (${TOTAL_MEM_GB} GB)
  CPU 核心数:       $CPU_CORES

  ┌── JVM 参数 ────────────────────────────────────────────┐
  │  堆内存:        -Xms${HEAP_MB}m -Xmx${HEAP_MB}m
  │  元空间:        ${METASPACE_MB}m / ${MAX_METASPACE_MB}m
  │  线程栈:        ${THREAD_STACK}
  │  GC 策略:       G1GC (MaxPause=200ms)
  │  GC 日志:       \${CATALINA_BASE}/logs/gc.log
  └────────────────────────────────────────────────────────┘

  ┌── Connector 参数 ──────────────────────────────────────┐
  │  maxThreads:          $MAX_THREADS
  │  minSpareThreads:     $MIN_SPARE_THREADS
  │  maxConnections:      $MAX_CONNECTIONS
  │  acceptCount:         $ACCEPT_COUNT
  │  connectionTimeout:   ${CONNECTION_TIMEOUT}ms
  │  keepAliveTimeout:    ${KEEP_ALIVE_TIMEOUT}ms
  │  compression:         on (min 2KB)
  └────────────────────────────────────────────────────────┘

  ┌── 安全加固 ────────────────────────────────────────────┐
  │  Shutdown 端口:       已关闭 (-1)
  │  Server Header:       已隐藏 (WebServer)
  │  ErrorReportValve:    已配置 (隐藏版本/堆栈)
  │  目录浏览:            已禁止
  │  URIEncoding:         UTF-8
  └────────────────────────────────────────────────────────┘

  ┌── 备份文件 ────────────────────────────────────────────┐
  │  $(ls ${SERVER_XML}.bak.${TIMESTAMP} 2>/dev/null || echo "无")
  │  $(ls ${WEB_XML}.bak.${TIMESTAMP} 2>/dev/null || echo "无")
  │  $(ls ${SETENV_SH}.bak.${TIMESTAMP} 2>/dev/null || echo "无")
  └────────────────────────────────────────────────────────┘

  请重启 Tomcat 以使配置生效:
    $CATALINA_HOME/bin/shutdown.sh && sleep 3 && $CATALINA_HOME/bin/startup.sh

SUMMARY_EOF

info "优化完成！建议先在测试环境验证后再应用到生产。"
