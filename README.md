# Tomcat 性能诊断工具

这是一个面向 Linux 的 **只读** Tomcat 性能诊断工具。它检查 OS、cgroup、JVM 和 Tomcat Connector 的容量链，并可选在一段业务负载窗口内采样运行指标，然后输出有证据的优化建议。

> READ-ONLY：工具不会修改任何 OS、JVM 或 Tomcat 参数，不会编辑配置、开启 JMX/Manager、重启服务或制造压测流量。

## 为什么不是“自动优化”

`maxThreads=200`、`somaxconn=4096` 或 `Xmx=4g` 本身不能说明性能有问题。是否需要调整取决于实际线程池占用、连接积压、GC、cgroup 配额、文件描述符和资源压力。工具因此把结论分成四类：

- `CONFIRMED`：运行数据直接确认当前窗口发生了限制，例如监听溢出、OOM、持续线程池饱和。
- `SUSPECTED`：配置存在容量冲突或短时压力，需要扩大采样或关联业务指标。
- `OK`：本次采样窗口内没有发现该项限制；不代表任何时间都不会发生。
- `UNKNOWN`：缺少必要数据，工具拒绝猜测。

每条结论包含证据、影响、建议和调整后的验证指标。建议不会包含直接修改配置的命令。

## 文件

| 文件 | 作用 |
|---|---|
| `tomcat_diagnose.sh` | 主入口：定位实例、执行安全采集和可选动态采样 |
| `tomcat_analyze.py` | 标准库分析器：解析 XML、执行规则、生成报告 |
| `tomcat_diag/` | 解析、规则、脱敏和报告模块 |
| `tomcat_optimize.sh` | 旧名称兼容入口，仅转发到只读诊断工具 |
| `tomcat_optimize_report.html` | 离线方法说明，不包含自动调参命令 |

## 依赖和权限

- Bash 4+
- Python 3.8+（仅标准库）
- Linux `/proc`；cgroup v1/v2 均可识别
- 可选：`timeout`、`ss`、目标 JDK 的 `jcmd` 和 `jstat`

建议使用运行 Tomcat 的同一用户执行，以便读取 `/proc/<pid>` 并使用 JVM 诊断命令。工具不会自动调用 `sudo`。Python 不可用时仍会生成私有的 `INCOMPLETE` 基础报告，但不会声称完成 XML 或综合分析。

已验证的解析范围为 Tomcat 8.0、8.5、9.0、10.1 和 11.0。Tomcat 8.0/8.5 已停止维护；这里的“已验证”只表示诊断工具能识别其 Connector 配置，不表示建议继续在生产使用这些版本。

## 使用方法

先定位目标实例：

```bash
chmod +x tomcat_diagnose.sh
./tomcat_diagnose.sh \
  --catalina-home /opt/tomcat \
  --catalina-base /srv/tomcat/app1 \
  --pid 12345 \
  --output ./tomcat-diagnosis.txt
```

默认只执行静态检查，不等待。如果服务器有多个 Tomcat 进程，建议始终指定 `--catalina-base` 或 `--pid`；工具无法唯一匹配时会停止，不会分析“第一个 catalina 进程”。

### 可选动态采样

在有代表性的业务负载期间执行：

```bash
./tomcat_diagnose.sh \
  --catalina-home /opt/tomcat \
  --catalina-base /srv/tomcat/app1 \
  --pid 12345 \
  --sample 60 \
  --output ./tomcat-diagnosis-60s.txt
```

`--sample` 接受 10～300 秒，间隔为 5 秒。动态采样用于判断参数是否正在限制性能，例如：

- 进程 FD 峰值是否接近 `LimitNOFILE`
- `ListenOverflows` / `ListenDrops` 是否增长
- cgroup CPU 节流、OOM 与 CPU/内存/I/O PSI 是否增长
- TCP 重传与 conntrack 容量是否异常
- `jstat` 可用时，GC 时间和 Full GC 是否在窗口内增长
- 已提供 Status XML 时，线程池是否持续接近饱和

短时间没有观察到峰值时，报告只会写“本次窗口未观察到”，不会写成“系统永远没有该问题”。

### 已存在的 Tomcat Manager Status XML（可选）

工具不会启用 Manager。只有环境已经安全启用 Status XML 时，才可显式传入：

```bash
chmod 600 /secure/path/manager-password
./tomcat_diagnose.sh \
  --catalina-home /opt/tomcat \
  --catalina-base /srv/tomcat/app1 \
  --pid 12345 \
  --sample 60 \
  --status-url 'http://127.0.0.1:8080/manager/status?XML=true' \
  --status-user monitor \
  --status-password-file /secure/path/manager-password \
  --output ./tomcat-diagnosis-60s.txt
```

密码不能放进 URL 或命令行参数。密码文件在 POSIX 系统上必须只允许当前用户访问；HTTP 请求和 XML 响应均有超时及大小限制。无法访问 Status 时，基础报告继续生成，线程池结论会变为 `UNKNOWN`。

### JSON 输出

```bash
./tomcat_diagnose.sh \
  --catalina-home /opt/tomcat \
  --catalina-base /srv/tomcat/app1 \
  --format json \
  --output ./tomcat-diagnosis.json
```

文本和 JSON 使用同一组规则与字段。已有目标文件不会被覆盖，最终报告权限为 `0600`，临时目录权限为 `0700` 并在退出时清理。

## 第一版检查范围

### Tomcat

- `CATALINA_HOME` / `CATALINA_BASE` / PID 是否属于同一实例
- 多行 `server.xml`、多个 Connector 和共享 Executor
- `${name}`、`${name:-default}` 和组合占位符；仅从目标 JVM 系统属性中提取配置实际引用的性能键，未解析值保持 `UNKNOWN`
- NIO、NIO2、APR、BIO、自定义协议、Connector `useVirtualThreads`、`StandardVirtualThreadExecutor`，以及 Tomcat 8/8.5/9 `HTTP/1.1` 运行时自动选择的不确定性
- `maxConnections`、`acceptCount`、超时、keep-alive、有效 `maxThreads` / `minSpareThreads` 与值来源
- 有 Status 数据时的线程池 P95、连续饱和、请求/error/processingTime 增量

NIO 是 10.1/11 的默认实现；NIO2 并不天然更快。工具不会仅凭协议名称建议切换。若要比较，必须在相同 Tomcat、JDK、配置和代表性业务负载下做 A/B，并同时比较吞吐、P95/P99、CPU、GC 和错误率。

### JVM

- `Xms`、`Xmx`、线程栈、直接内存和 GC 类型的允许列表信息
- cgroup 有效内存而非单纯宿主机物理内存
- RSS、堆使用、OOM、GC 时间和 Full GC 增量
- JVM 诊断命令缺失或权限不足时明确降级

### OS 与内核

- 进程 `LimitNOFILE`、FD 实测峰值和 Connector 连接容量
- Tomcat 线程池、JVM `Threads`、`RLIMIT_NPROC` 与 cgroup `pids.current/pids.max/pids.events` 的容量链
- `acceptCount` 与 `net.core.somaxconn` 的静态冲突及监听溢出证据
- `net.ipv4.tcp_max_syn_backlog`、TCP 重传和 conntrack 使用率
- cgroup v1/v2 CPU、内存和 pids 祖先限额；`pids.current/max` 按同一层级成对采样，v2 本地与层级 `pids.events` 分开归因，另采 CPU throttling、memory events
- CPU、内存和 I/O PSI；进程 I/O、Swap 与 major fault

工具不会默认推荐 `somaxconn=65535`、`fs.file-max=2097152`、`vm.swappiness=0`、固定堆百分比或“CPU 核数 × 固定倍数”。阈值和公式会显示在报告证据中，并用于提示验证，而不是自动修改。

## 数据安全

- 不复制完整 `setenv.sh`、完整进程命令行、环境变量、Tomcat 日志或应用配置。
- JVM 参数只保留性能相关允许列表；仅收集被性能字段引用且符合该字段类型的 JVM 属性，解析错误不回显原值。
- `password`、`secret`、`token`、URL userinfo、Authorization 和常见 JDBC 凭据会被脱敏。
- 配置文件只在本机内存中解析；最终报告不包含 `server.xml` 原文。
- 任何正常路径都不写入 Tomcat、JVM、cgroup 或 `/proc/sys`。

## 测试

```bash
bash -n tomcat_diagnose.sh tomcat_optimize.sh
shellcheck -S warning tomcat_diagnose.sh tomcat_optimize.sh
python3 -m unittest discover -s tests -v
bash tests/integration/run.sh
```

`tests/integration/real_tomcat_matrix.sh JDK_HOME DOWNLOAD_DIR` 是可选的真实实例测试入口。它需要本地已有且已校验的 Apache Tomcat 归档，串行启动 8.0.53、8.5.100、9.0.120、10.1.57 和 11.0.24，不会由 CI 下载外部文件。

测试 fixture 覆盖多行/不规则 XML、属性占位符、标准/虚拟/自定义 Executor、Connector 虚拟线程、五个 Tomcat 版本、NIO/NIO2、cgroup v1/v2 祖先 pids、Manager Status 空字段、多实例拒绝、路径空格、动态采样、进程中途退出、JDK 17 `jstat` 列布局、无 Python 降级、报告权限、目标不覆盖和模拟秘密脱敏。

## 官方依据

- [Tomcat 9 CATALINA_HOME / CATALINA_BASE](https://tomcat.apache.org/tomcat-9.0-doc/introduction.html)
- [Tomcat 10.1 HTTP Connector](https://tomcat.apache.org/tomcat-10.1-doc/config/http.html)
- [Tomcat 8.5 HTTP Connector](https://tomcat.apache.org/tomcat-8.5-doc/config/http.html)
- [Tomcat 9 HTTP Connector](https://tomcat.apache.org/tomcat-9.0-doc/config/http.html)
- [Tomcat Monitoring and JMX](https://tomcat.apache.org/tomcat-10.1-doc/monitoring.html)
- [Tomcat 10.1 Migration Guide](https://tomcat.apache.org/migration-10.1.html)
- [Linux IP sysctl](https://docs.kernel.org/networking/ip-sysctl.html)
- [Linux fs sysctl](https://docs.kernel.org/admin-guide/sysctl/fs.html)
- [Linux PSI](https://docs.kernel.org/accounting/psi.html)
- [Linux cgroup v2](https://docs.kernel.org/admin-guide/cgroup-v2.html)
- [Oracle `jcmd`](https://docs.oracle.com/en/java/javase/25/docs/specs/man/jcmd.html)

Tomcat 8.5 已停止维护。工具可尽力解析其配置，但这不表示该版本仍受官方支持。

## License

MIT
