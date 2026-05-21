#!/usr/bin/env bash
###############################################################################
# Tomcat 信息采集脚本 (只读，不修改任何文件)
#
# 功能: 采集 Tomcat 及服务器环境信息，输出到日志文件供后端分析
# 用法: chmod +x tomcat_collect.sh && sh tomcat_collect.sh [CATALINA_HOME]
# 输出: /tmp/tomcat_collect_<时间戳>.log
###############################################################################

set -uo pipefail

# ─── 输出文件 ────────────────────────────────────────────────────────────────
TIMESTAMP=$(date +%Y%m%d%H%M%S)
LOG_FILE="/tmp/tomcat_collect_${TIMESTAMP}.log"

log() { echo "$*" >> "$LOG_FILE"; }
log_section() {
    log ""
    log "================================================================"
    log "  $*"
    log "================================================================"
}

# ─── 定位 CATALINA_HOME ─────────────────────────────────────────────────────
CATALINA_HOME="${1:-${CATALINA_HOME:-}}"
if [ -z "$CATALINA_HOME" ]; then
    for p in /opt/tomcat /usr/local/tomcat /usr/share/tomcat /soft/tomcat; do
        if [ -f "$p/bin/catalina.sh" ]; then
            CATALINA_HOME="$p"
            break
        fi
    done
    # 通配符匹配
    if [ -z "$CATALINA_HOME" ]; then
        for p in /opt/apache-tomcat* /usr/local/apache-tomcat*; do
            if [ -f "$p/bin/catalina.sh" ] 2>/dev/null; then
                CATALINA_HOME="$p"
                break
            fi
        done
    fi
fi

if [ -z "$CATALINA_HOME" ] || [ ! -f "$CATALINA_HOME/bin/catalina.sh" ]; then
    echo "[ERROR] 无法定位 CATALINA_HOME，请指定: $0 /path/to/tomcat"
    exit 1
fi

echo "[INFO] 采集日志将写入: $LOG_FILE"

# ─── 开始采集 ────────────────────────────────────────────────────────────────
log "采集时间: $(date '+%Y-%m-%d %H:%M:%S')"
log "CATALINA_HOME: $CATALINA_HOME"

###############################################################################
# 1. 操作系统信息
###############################################################################
log_section "操作系统信息"

log "[os.hostname] $(hostname 2>/dev/null)"
log "[os.kernel] $(uname -r 2>/dev/null)"
log "[os.arch] $(uname -m 2>/dev/null)"

if [ -f /etc/os-release ]; then
    log "[os.release]"
    cat /etc/os-release >> "$LOG_FILE"
elif [ -f /etc/redhat-release ]; then
    log "[os.release] $(cat /etc/redhat-release)"
fi

###############################################################################
# 2. 硬件资源
###############################################################################
log_section "硬件资源"

# 内存
log "[hardware.memory]"
grep -E "^(MemTotal|MemFree|MemAvailable|SwapTotal|SwapFree|Buffers|Cached)" /proc/meminfo >> "$LOG_FILE" 2>/dev/null

# CPU
log "[hardware.cpu.model] $(grep 'model name' /proc/cpuinfo 2>/dev/null | head -1 | awk -F: '{print $2}' | sed 's/^ //')"
log "[hardware.cpu.cores] $(nproc 2>/dev/null || grep -c '^processor' /proc/cpuinfo 2>/dev/null)"
log "[hardware.cpu.physical] $(grep 'physical id' /proc/cpuinfo 2>/dev/null | sort -u | wc -l)"

# 磁盘
log "[hardware.disk]"
df -h "$CATALINA_HOME" >> "$LOG_FILE" 2>/dev/null

###############################################################################
# 3. Tomcat 版本信息
###############################################################################
log_section "Tomcat 版本"

VERSION_OUTPUT=$("$CATALINA_HOME/bin/catalina.sh" version 2>/dev/null || \
                 "$CATALINA_HOME/bin/version.sh" 2>/dev/null || echo "")

if [ -n "$VERSION_OUTPUT" ]; then
    log "[tomcat.version_output]"
    echo "$VERSION_OUTPUT" >> "$LOG_FILE"
else
    # 从 catalina.jar MANIFEST 提取
    if command -v unzip >/dev/null 2>&1 && [ -f "$CATALINA_HOME/lib/catalina.jar" ]; then
        log "[tomcat.manifest]"
        unzip -p "$CATALINA_HOME/lib/catalina.jar" META-INF/MANIFEST.MF >> "$LOG_FILE" 2>/dev/null
    else
        log "[tomcat.version] 无法检测"
    fi
fi

###############################################################################
# 4. Java 环境
###############################################################################
log_section "Java 环境"

# 查找 Java 路径: 优先用 Tomcat 自带配置
JAVA_CMD=""
if [ -f "$CATALINA_HOME/bin/setenv.sh" ]; then
    JAVA_FROM_SETENV=$(grep -oP 'JAVA_HOME=\K[^\s;"]+' "$CATALINA_HOME/bin/setenv.sh" 2>/dev/null | head -1)
    if [ -n "$JAVA_FROM_SETENV" ] && [ -x "$JAVA_FROM_SETENV/bin/java" ]; then
        JAVA_CMD="$JAVA_FROM_SETENV/bin/java"
    fi
fi
if [ -z "$JAVA_CMD" ] && [ -n "${JAVA_HOME:-}" ] && [ -x "$JAVA_HOME/bin/java" ]; then
    JAVA_CMD="$JAVA_HOME/bin/java"
fi
if [ -z "$JAVA_CMD" ]; then
    JAVA_CMD=$(command -v java 2>/dev/null || echo "")
fi

if [ -n "$JAVA_CMD" ]; then
    log "[java.path] $JAVA_CMD"
    log "[java.version]"
    "$JAVA_CMD" -version >> "$LOG_FILE" 2>&1
else
    log "[java] 未找到 java 命令"
fi

log "[env.JAVA_HOME] ${JAVA_HOME:-未设置}"
log "[env.JRE_HOME] ${JRE_HOME:-未设置}"

###############################################################################
# 5. Tomcat 进程信息
###############################################################################
log_section "Tomcat 进程"

TOMCAT_PIDS=$(ps -ef | grep '[c]atalina' | grep -v grep || true)
if [ -n "$TOMCAT_PIDS" ]; then
    log "[process.catalina]"
    echo "$TOMCAT_PIDS" >> "$LOG_FILE"

    # 提取 JVM 启动参数
    PID=$(echo "$TOMCAT_PIDS" | head -1 | awk '{print $2}')
    if [ -f "/proc/$PID/cmdline" ]; then
        log "[process.cmdline]"
        tr '\0' ' ' < "/proc/$PID/cmdline" >> "$LOG_FILE" 2>/dev/null
        log ""
    fi

    # 进程资源占用
    log "[process.status]"
    ps -p "$PID" -o pid,ppid,user,%cpu,%mem,vsz,rss,etime,args --no-headers >> "$LOG_FILE" 2>/dev/null

    # 文件描述符
    FD_COUNT=$(ls /proc/"$PID"/fd 2>/dev/null | wc -l)
    FD_LIMIT=$(grep 'Max open files' /proc/"$PID"/limits 2>/dev/null | awk '{print $4}')
    log "[process.fd_count] $FD_COUNT"
    log "[process.fd_limit] ${FD_LIMIT:-未知}"

    # 线程数
    THREAD_COUNT=$(ls /proc/"$PID"/task 2>/dev/null | wc -l)
    log "[process.threads] $THREAD_COUNT"
else
    log "[process] Tomcat 未运行"
fi

###############################################################################
# 6. 配置文件内容
###############################################################################
log_section "配置文件: server.xml"

SERVER_XML="$CATALINA_HOME/conf/server.xml"
if [ -f "$SERVER_XML" ]; then
    log "[config.server_xml.path] $SERVER_XML"
    log "[config.server_xml.size] $(wc -c < "$SERVER_XML") bytes"
    log "[config.server_xml.content]"
    cat "$SERVER_XML" >> "$LOG_FILE"
else
    log "[config.server_xml] 文件不存在"
fi

log_section "配置文件: web.xml"

WEB_XML="$CATALINA_HOME/conf/web.xml"
if [ -f "$WEB_XML" ]; then
    log "[config.web_xml.path] $WEB_XML"
    log "[config.web_xml.size] $(wc -c < "$WEB_XML") bytes"
    log "[config.web_xml.content]"
    cat "$WEB_XML" >> "$LOG_FILE"
else
    log "[config.web_xml] 文件不存在"
fi

log_section "配置文件: context.xml"

CONTEXT_XML="$CATALINA_HOME/conf/context.xml"
if [ -f "$CONTEXT_XML" ]; then
    log "[config.context_xml.path] $CONTEXT_XML"
    log "[config.context_xml.content]"
    cat "$CONTEXT_XML" >> "$LOG_FILE"
else
    log "[config.context_xml] 文件不存在"
fi

log_section "配置文件: setenv.sh"

SETENV_SH="$CATALINA_HOME/bin/setenv.sh"
if [ -f "$SETENV_SH" ]; then
    log "[config.setenv_sh.path] $SETENV_SH"
    log "[config.setenv_sh.content]"
    cat "$SETENV_SH" >> "$LOG_FILE"
else
    log "[config.setenv_sh] 文件不存在"
fi

log_section "配置文件: catalina.properties"

CATALINA_PROPS="$CATALINA_HOME/conf/catalina.properties"
if [ -f "$CATALINA_PROPS" ]; then
    log "[config.catalina_properties.content]"
    cat "$CATALINA_PROPS" >> "$LOG_FILE"
else
    log "[config.catalina_properties] 文件不存在"
fi

log_section "配置文件: logging.properties"

LOGGING_PROPS="$CATALINA_HOME/conf/logging.properties"
if [ -f "$LOGGING_PROPS" ]; then
    log "[config.logging_properties.content]"
    cat "$LOGGING_PROPS" >> "$LOG_FILE"
else
    log "[config.logging_properties] 文件不存在"
fi

###############################################################################
# 7. webapps 目录
###############################################################################
log_section "webapps 部署情况"

WEBAPPS_DIR="$CATALINA_HOME/webapps"
if [ -d "$WEBAPPS_DIR" ]; then
    log "[webapps.list]"
    ls -la "$WEBAPPS_DIR" >> "$LOG_FILE" 2>/dev/null

    # 各应用大小
    log "[webapps.sizes]"
    du -sh "$WEBAPPS_DIR"/* >> "$LOG_FILE" 2>/dev/null
else
    log "[webapps] 目录不存在"
fi

###############################################################################
# 8. 日志采集 (最近的错误和警告)
###############################################################################
log_section "最近日志 (catalina.out 最后200行)"

CATALINA_OUT="$CATALINA_HOME/logs/catalina.out"
if [ -f "$CATALINA_OUT" ]; then
    log "[logs.catalina_out.size] $(wc -c < "$CATALINA_OUT") bytes"
    log "[logs.catalina_out.tail_200]"
    tail -200 "$CATALINA_OUT" >> "$LOG_FILE" 2>/dev/null
else
    log "[logs.catalina_out] 文件不存在"
fi

# 今天的 catalina 日志
TODAY=$(date +%Y-%m-%d)
CATALINA_TODAY="$CATALINA_HOME/logs/catalina.${TODAY}.log"
if [ -f "$CATALINA_TODAY" ]; then
    log "[logs.catalina_today.path] $CATALINA_TODAY"
    log "[logs.catalina_today.errors]"
    grep -i -E "(error|exception|fatal|oom|OutOfMemory)" "$CATALINA_TODAY" >> "$LOG_FILE" 2>/dev/null || log "无错误记录"
fi

###############################################################################
# 9. 网络状态
###############################################################################
log_section "网络连接状态"

# Tomcat 端口连接统计
log "[network.connections]"
if command -v ss >/dev/null 2>&1; then
    ss -s >> "$LOG_FILE" 2>/dev/null
    log "[network.listen_ports]"
    ss -tlnp 2>/dev/null | grep -E "(8080|8443|8005|8009)" >> "$LOG_FILE" 2>/dev/null || log "未发现 Tomcat 常用端口监听"
    log "[network.tcp_state]"
    ss -ant 2>/dev/null | awk 'NR>1{s[$1]++}END{for(k in s) print k, s[k]}' >> "$LOG_FILE" 2>/dev/null
elif command -v netstat >/dev/null 2>&1; then
    netstat -s >> "$LOG_FILE" 2>/dev/null
    log "[network.listen_ports]"
    netstat -tlnp 2>/dev/null | grep -E "(8080|8443|8005|8009)" >> "$LOG_FILE" 2>/dev/null || log "未发现 Tomcat 常用端口监听"
    log "[network.tcp_state]"
    netstat -ant 2>/dev/null | awk 'NR>2{s[$6]++}END{for(k in s) print k, s[k]}' >> "$LOG_FILE" 2>/dev/null
fi

###############################################################################
# 10. 内核参数
###############################################################################
log_section "内核参数 (sysctl)"

for param in \
    net.core.somaxconn \
    net.core.netdev_max_backlog \
    net.ipv4.tcp_max_syn_backlog \
    net.ipv4.tcp_tw_reuse \
    net.ipv4.tcp_fin_timeout \
    net.ipv4.tcp_keepalive_time \
    net.ipv4.ip_local_port_range \
    fs.file-max \
    vm.swappiness; do
    val=$(sysctl -n "$param" 2>/dev/null || echo "不可读")
    log "[sysctl.$param] $val"
done

###############################################################################
# 11. 用户限制
###############################################################################
log_section "用户资源限制 (ulimit)"

log "[ulimit.open_files] $(ulimit -n 2>/dev/null)"
log "[ulimit.max_procs] $(ulimit -u 2>/dev/null)"
log "[ulimit.stack_size] $(ulimit -s 2>/dev/null)"

# limits.conf 中 tomcat 相关配置
if [ -f /etc/security/limits.conf ]; then
    TOMCAT_LIMITS=$(grep -v '^#' /etc/security/limits.conf | grep -i tomcat 2>/dev/null || true)
    if [ -n "$TOMCAT_LIMITS" ]; then
        log "[limits.conf.tomcat]"
        echo "$TOMCAT_LIMITS" >> "$LOG_FILE"
    else
        log "[limits.conf.tomcat] 无 tomcat 用户专属配置"
    fi
fi

###############################################################################
# 12. 目录权限
###############################################################################
log_section "目录权限"

log "[permissions.CATALINA_HOME]"
ls -ld "$CATALINA_HOME" >> "$LOG_FILE" 2>/dev/null
log "[permissions.conf]"
ls -la "$CATALINA_HOME/conf/" >> "$LOG_FILE" 2>/dev/null
log "[permissions.bin]"
ls -la "$CATALINA_HOME/bin/"*.sh >> "$LOG_FILE" 2>/dev/null
log "[permissions.logs]"
ls -ld "$CATALINA_HOME/logs" >> "$LOG_FILE" 2>/dev/null

###############################################################################
# 13. lib 目录 (用于推断依赖和版本)
###############################################################################
log_section "lib 目录"

log "[lib.list]"
ls -la "$CATALINA_HOME/lib/" >> "$LOG_FILE" 2>/dev/null

###############################################################################
# 完成
###############################################################################
log ""
log "================================================================"
log "  采集完成: $(date '+%Y-%m-%d %H:%M:%S')"
log "================================================================"

echo "[INFO] 采集完成，日志文件: $LOG_FILE"
echo "[INFO] 文件大小: $(wc -c < "$LOG_FILE") bytes"
