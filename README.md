# Tomcat 性能诊断工具

这是一个面向 Linux 的只读诊断工具：采集 OS、内核/cgroup、JVM 和 Tomcat 的事实，离线生成有证据的优化建议。它不会修改参数、配置文件或服务状态，也不会自动压测。

推荐使用“服务器采集 + 离线分析”两阶段流程。服务器端只有 Bash 负责原始信息采集，所有解析、联动判断、阈值计算和报告生成都由 Python 完成。

> 原始采集包可能包含 `server.xml`、内部路径、JVM 属性、URL、令牌或凭据。它不是已脱敏报告，必须按敏感数据传输和保管。

## 推荐用法

### 1. 在 Tomcat 服务器采集

```bash
chmod +x tomcat_collect.sh
./tomcat_collect.sh \
  --catalina-home /opt/tomcat \
  --catalina-base /srv/tomcat/app1 \
  --pid 12345 \
  --sample 60 \
  --output ./tomcat-facts-app1.tar.gz
```

`--sample` 可省略，此时只采集静态信息；设置为 10～300 秒时，每 5 秒保留一次原始运行数据。动态采样用于判断线程、连接、FD、GC、CPU 节流、OOM、监听队列和资源压力是否在业务窗口内真正出现，不会产生压测流量。

如果不指定 `--output`，会在当前目录创建带时间戳的 `.tar.gz` 包。已有目标永不覆盖。

### 2. 安全传输后离线分析

```bash
python3 tomcat_analyze.py \
  --input ./tomcat-facts-app1.tar.gz \
  --format text \
  --output ./tomcat-diagnosis-app1.txt
```

JSON 报告：

```bash
python3 tomcat_analyze.py \
  --input ./tomcat-facts-app1.tar.gz \
  --format json \
  --output ./tomcat-diagnosis-app1.json
```

分析阶段不需要连接原服务器。报告按 `0600` 创建且不覆盖已有文件；归档会经过路径穿越、链接、特殊文件、重复成员、成员数和展开大小检查。

### 目录模式

调试时可以直接输出原始目录：

```bash
./tomcat_collect.sh \
  --catalina-home /opt/tomcat \
  --catalina-base /srv/tomcat/app1 \
  --pid 12345 \
  --output-dir ./tomcat-facts-app1

python3 tomcat_analyze.py \
  --input ./tomcat-facts-app1 \
  --format text \
  --output ./tomcat-diagnosis-app1.txt
```

原始目录及归档根目录的 schema 均为 `tomcat-facts-v1`。目录模式同样不会覆盖已有路径。

## 三个组件的区别

| 组件 | 职责 | 服务器是否需要 Python | 推荐程度 |
|---|---|---:|---|
| `tomcat_collect.sh` | 只采集目标实例的原始事实，不解析、不计算建议 | 否 | 新流程的服务器入口 |
| `tomcat_analyze.py` + `tomcat_diag/` | 校验采集包，解析并联动 OS/JVM/Tomcat，输出脱敏建议 | 是，离线机器运行 | 新流程的分析入口 |
| `tomcat_diagnose.sh` | 保留的旧式单机一体化诊断入口，采集和分析都在服务器完成 | 是 | 仅兼容既有使用方式，文件保持不变 |

旧的优化名称包装脚本已经删除。项目只诊断和建议，不执行“自动优化”。

## 依赖和兼容性

采集端必需：

- Linux、Bash 4+、`/proc`、常用 coreutils；归档模式需要 `tar`。
- 不需要 Python。
- 支持 cgroup v1 和 v2，并按同一层级配对读取 `pids.current/pids.max`。

分析端必需：

- Python 3.8+，仅使用标准库。

可选采集能力：

- `timeout`：为外部探针设置超时。
- 目标 JDK 的 `jcmd`、`jstat`：补充 JVM 属性和 GC 运行数据。
- `ss`：补充属于目标 PID 的连接原始行。
- `curl`：仅在显式提供现有 Tomcat Manager Status URL 时使用。

可选命令缺失不会阻止基础包生成；`capabilities_missing.txt` 会记录缺口，分析器把证据不足的项目标为 `UNKNOWN`，不会把“没采到”当成零。

CentOS 7 自带 Bash 4 和 cgroup v1，采集路径已由 cgroup v1 fixture 覆盖；当前没有可用的真实 CentOS 7 主机，因此不声称完成了该系统的实机验证。RHEL/Rocky 8、9 与 cgroup v2 路径也受支持。

解析测试矩阵覆盖 Tomcat 8.0、8.5、9.0、10.1 和 11.0，包括 NIO/NIO2、共享或自定义 Executor、占位符和不规则多行 XML。Tomcat 8.0/8.5 已停止维护；可解析不等于建议继续在生产使用。

## 目标实例识别

如果服务器有多个 Tomcat，建议同时提供 `--catalina-home`、`--catalina-base` 和 `--pid`。采集器会核对进程命令行中的 Bootstrap、实例路径和进程启动时间；无法唯一匹配、PID 消失或 PID 被复用时不会改采其他 Java 进程。

采样期间 PID 消失或复用时，工具仍发布带 `incomplete=1` 的部分包并返回退出码 3。离线分析会保留已采到的证据，其余项目为 `UNKNOWN`。

## 可选 Manager Status

工具不会启用 Manager。仅当环境已经安全提供 Status XML 时使用：

```bash
chmod 600 /secure/path/manager-password
./tomcat_collect.sh \
  --catalina-home /opt/tomcat \
  --catalina-base /srv/tomcat/app1 \
  --pid 12345 \
  --sample 60 \
  --status-url 'http://127.0.0.1:8080/manager/status?XML=true' \
  --status-user monitor \
  --status-password-file /secure/path/manager-password \
  --output ./tomcat-facts-app1.tar.gz
```

密码不能写入 URL 或命令行。密码文件必须是当前用户可安全读取的普通文件；凭据通过临时 `0600` curl 配置传入，不进入 argv、stdout、manifest 或采集包。非回环地址必须使用 HTTPS，重定向被禁止，响应有超时和 2 MiB 大小限制。

## 安全边界

- 收集器只读 Tomcat、`/proc`、`/sys`、`/etc` 和选定的诊断命令输出，不写入这些源位置。
- 原始目录权限为 `0700`，其中普通文件为 `0600`；报告和归档为 `0600`。
- 原始包可能仍含秘密。使用受控的 SSH/SCP、SFTP 或同等安全通道传输，不要上传到工单、聊天群或公共仓库。
- 分析完成并确认不再需要后，按组织的数据销毁策略删除原始包及临时副本。
- 报告会隐藏 `CATALINA_HOME`/`CATALINA_BASE`，脱敏已知秘密模式，并避免回显无效性能属性的原值；仍应在对外分享前复核。
- 正常成功返回 0；参数/目标/输出错误返回 2；采样中断但部分包已发布返回 3；信号中断返回 130。

## 诊断逻辑

报告把结论分成 `CONFIRMED`、`SUSPECTED`、`OK` 和 `UNKNOWN`，并给出证据、影响、建议及复测指标。它不会只看到某个默认值就建议扩大。

联动范围包括：

- Tomcat Connector/Executor 的有效 `maxThreads`、`maxConnections`、`acceptCount`、超时与 keep-alive。
- Connector 容量、进程 FD、`LimitNOFILE`、线程数、`RLIMIT_NPROC` 与 cgroup pids 限额。
- `acceptCount`、`somaxconn`、SYN backlog、监听溢出、TCP 重传和 conntrack。
- cgroup 有效 CPU/内存、CPU throttling、memory events、OOM、Swap、major fault 与 CPU/内存/I/O PSI。
- JVM 堆、RSS、直接内存、线程栈、GC 时间和 Full GC 增量。
- 可选 Status XML 中线程池占用、请求/error/processingTime 增量。

NIO 是现代 Tomcat 的常见默认实现；NIO2 并不天然更快。工具不会仅凭协议名称建议切换，应在相同 JDK、Tomcat、配置和代表性业务负载下做 A/B，对比吞吐、P95/P99、CPU、GC 与错误率。

## 测试

```bash
bash -n tomcat_collect.sh tomcat_diagnose.sh tests/integration/*.sh
shellcheck -S warning tomcat_collect.sh tomcat_diagnose.sh tests/integration/*.sh
python3 -m unittest discover -s tests -v
bash tests/integration/collect.sh
bash tests/integration/end_to_end.sh
bash tests/integration/run.sh
```

`tests/integration/real_tomcat_matrix.sh JDK_HOME DOWNLOAD_DIR` 可使用本地已有且已校验的 Tomcat 归档串行启动真实实例，并验证采集包可由 Python 离线分析；脚本本身不会下载外部文件。

## License

MIT
