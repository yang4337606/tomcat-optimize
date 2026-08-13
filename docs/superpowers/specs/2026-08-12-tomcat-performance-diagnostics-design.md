# Tomcat 性能诊断工具设计

## 1. 目标

将现有项目从名称与行为不一致的“自动优化脚本”改造成 Linux 上的 Tomcat 只读性能诊断工具。工具读取当前 OS、容器、JVM 和 Tomcat 的静态配置，并可选执行一段短时动态采样，用证据判断参数是否可能限制性能。

每条输出必须包含结论、证据、可能影响、建议动作和置信度。工具不修改配置、不执行调参命令、不重启 Tomcat，也不把缺少运行数据时的经验值包装成“最佳参数”。

## 2. 非目标

- 不编辑 `server.xml`、`setenv.sh`、systemd unit 或任何系统文件。
- 不执行 `sysctl -w`、`ulimit` 修改、服务重启或应用重新部署。
- 不自动开启 JMX、Tomcat Manager、Java Management Agent 或额外监听端口。
- 不承诺通过一次短采样定位所有业务慢请求、数据库瓶颈或代码级问题。
- 不根据 CPU 核数、物理内存等单一指标批量套用固定“最佳值”。
- 不采集完整应用日志、完整 JVM 命令行、完整配置文件或明文凭据。

## 3. 用户界面与兼容性

新增主入口：

```bash
./tomcat_diagnose.sh \
  --catalina-home /opt/tomcat \
  --catalina-base /srv/tomcat/app1 \
  --pid 12345 \
  --sample 60 \
  --output ./tomcat-diagnosis.txt
```

参数约定：

- `--catalina-home PATH`：Tomcat 程序安装目录。
- `--catalina-base PATH`：实例配置和运行目录；未指定时可从目标进程的 `-Dcatalina.base` 推导，仍无法确定时才回退到 `CATALINA_HOME`。
- `--pid PID`：目标 Tomcat JVM。发现多个实例且不能唯一匹配 `CATALINA_BASE` 时必须报错，不得默认选择第一个进程。
- `--sample SECONDS`：启用动态采样，允许 10～300 秒，采样间隔 5 秒。未传该参数时只做静态诊断。
- `--output PATH`：报告路径。默认在当前目录生成带时间戳的文件；若目标已存在则拒绝覆盖。
- `--format text|json`：默认 `text`；JSON 用于后续系统集成。
- `--status-url URL`、`--status-user USER`、`--status-password-file PATH`：可选读取已经启用的 Tomcat Manager Status XML。URL 中禁止内嵌密码，密码不允许通过命令行参数传入。
- `--help`、`--version`：无需访问 Tomcat 即可执行。

现有 `tomcat_optimize.sh` 保留为兼容入口，只显示“该工具仅诊断、不修改参数”的迁移提示并转交给新入口。README 和页面标题统一改为“Tomcat 性能诊断工具”。

## 4. 架构

### 4.1 Shell 采集层

`tomcat_diagnose.sh` 负责参数解析、实例定位、权限检查、安全临时目录、Linux `/proc` 与系统命令采样，以及调用 Python 分析器。

采集层只写入由 `mktemp -d` 创建的私有临时目录，启动时设置 `umask 077`，退出时通过 `trap` 清理。它不使用可预测的 `/tmp/tomcat_collect_<timestamp>.log`，也不自动调用 `sudo`。

Shell 采集结构化、窄范围数据：

- OS：发行版、内核、CPU 数量、主机及 cgroup v1/v2 CPU/内存限制、内存与 Swap、PSI、相关只读 sysctl。
- 进程：PID、运行用户、CPU/RSS、线程数、文件描述符数量、`/proc/PID/limits`、`/proc/PID/io` 和必要的 `/proc/PID/stat` 字段。
- 网络：目标 PID 对应监听端口及连接状态；无法可靠关联 PID 时明确降级，不把整机连接统计冒充为该 Tomcat 的数据。
- JVM：只有目标用户有权限且命令存在时，调用只读的 `jcmd VM.version`、`jcmd VM.flags`、`jcmd GC.heap_info`；动态采样时优先使用 `jstat -gcutil`。命令失败只降低相应结论置信度。
- Tomcat：定位 `CATALINA_BASE/conf/server.xml` 等必要文件，但原始内容只交给本机分析器解析，不写入最终报告。

若 Python 3 不存在，Shell 仍生成权限为 `0600` 的基础事实报告，但所有依赖 XML 或综合规则的项目标记为 `UNKNOWN`，并明确提示“未执行完整分析”。

### 4.2 Python 分析层

`tomcat_analyze.py` 仅使用 Python 标准库，负责：

- 使用 XML 解析器读取多行 `server.xml`，识别多个 `Connector`、共享 `Executor` 和继承关系，不使用正则或 `sed` 解析 XML。
- 读取 Shell 生成的结构化快照与采样序列。
- 从允许列表提取 JVM/Tomcat 参数；敏感属性一律不输出值。
- 执行独立、可单元测试的诊断规则。
- 输出文本或 JSON 报告，并以原子替换方式完成新报告文件；不得覆盖已有文件。

代码边界保持清晰：采集事实不产生建议，规则只消费标准化事实，渲染器不重新判断规则。

### 4.3 可选 Tomcat 运行指标

如果用户显式提供现有 Tomcat Manager Status XML 地址，分析器只读采样其中的 Connector/ThreadPool 指标，例如 `maxThreads`、`currentThreadCount`、`currentThreadsBusy`、`requestCount`、`errorCount` 和 `processingTime`。

未提供该端点时，不尝试开启 Manager 或 JMX。此时仍可分析 OS、进程和 JVM，但“线程池是否饱和”等结论必须标记为 `UNKNOWN` 或低置信度，不能仅凭 `maxThreads` 配置值下结论。

## 5. 数据安全

- 最终报告和临时文件权限固定为仅当前用户可读写（`0600` 文件、`0700` 目录）。
- 不输出完整 `setenv.sh`、进程命令行、环境变量、应用日志、JDBC URL 或 Manager 密码。
- 仅提取诊断必需的允许列表参数，例如 `-Xms`、`-Xmx`、`-Xss`、GC 类型和 `-XX:MaxDirectMemorySize`。
- 名称匹配 `password`、`passwd`、`secret`、`token`、`credential`、`keypass`、`keystorePass` 的字段统一输出为 `[REDACTED]`，同时对 URL userinfo、Bearer/Basic 凭据和常见 JDBC 凭据形式做二次脱敏。
- 密码文件若对组或其他用户可读则拒绝使用。凭据只在内存中用于请求，异常信息不得回显请求头或密码。
- 最终报告首尾都写明 `READ-ONLY: no system, JVM, or Tomcat settings were changed`。

## 6. 诊断结论模型

每条规则输出以下字段：

- `id`：稳定规则编号。
- `component`：OS、container、JVM、Tomcat connector 或 observation gap。
- `status`：`CONFIRMED`、`SUSPECTED`、`OK`、`UNKNOWN`。
- `severity`：`HIGH`、`MEDIUM`、`LOW`、`INFO`。
- `confidence`：`HIGH`、`MEDIUM`、`LOW`。
- `evidence`：实际数值、样本时间范围、数据来源和缺失项。
- `impact`：该限制可能怎样影响吞吐、延迟或稳定性。
- `recommendation`：建议检查或候选调整公式，但不提供可直接执行的修改命令。
- `validation`：调整前后应观察的指标。

报告摘要按 `CONFIRMED`、`SUSPECTED`、`UNKNOWN` 排序，不能用“通过/不通过”掩盖数据缺失。

## 7. 第一版高价值规则

### 7.1 实例与配置有效性

- `TC-INSTANCE-001`：确认 PID、`CATALINA_HOME`、`CATALINA_BASE` 三者属于同一实例。多实例歧义为错误，不生成可能误导的报告。
- `TC-CONFIG-001`：解析 Connector 实际使用的 Executor；设置了 `executor` 时，Connector 自身的 `maxThreads` 不作为有效值。
- `TC-CONFIG-002`：列出无法识别的自定义协议或关键配置来源，并降低相关规则置信度。

### 7.2 文件描述符与连接容量

- `OS-FD-001`：目标进程 FD 峰值达到软限制的 80% 为 `SUSPECTED`，达到 90% 为 `CONFIRMED`。建议容量以“实测峰值 × 1.3”的余量起算，并同时校验硬限制，而不是固定推荐 65535。
- `TC-CONN-001`：Connector 的理论连接上限、目标进程 FD 限制和必要系统余量不相容时提示静态容量冲突；只有动态连接峰值接近上限时才确认当前瓶颈。

### 7.3 线程池与请求积压

- `TC-THREAD-001`：有 Manager 指标时，`currentThreadsBusy / maxThreads` 连续三个样本不低于 90%，或采样期 P95 不低于 85%，判定线程池疑似饱和。建议先检查下游调用延迟与 CPU，再以实测并发峰值和资源预算计算候选值，禁止使用“CPU 核数 × 50”。
- `TC-THREAD-002`：没有运行态 busy 指标时，仅展示线程池配置并标记 `UNKNOWN`，不判断 `maxThreads` 大小是否合理。
- `OS-BACKLOG-001`：`acceptCount` 大于 `net.core.somaxconn` 时指出内核可能截断监听队列；只有采样期间监听溢出计数增加，才能认定当前发生积压。

### 7.4 JVM 内存与 GC

- `JVM-MEM-001`：使用 cgroup 有效内存而非单纯物理内存。候选堆上限按“有效内存限制 − 实测非堆峰值 − 安全余量”计算；安全余量作为透明启发式显示，不使用固定 50% 内存表。
- `JVM-MEM-002`：综合 `Xmx`、线程上限、`Xss`、直接内存、Metaspace、RSS 和容器 OOM 事件检查本地内存风险。数据不完整时只提示风险，不给出精确堆建议。
- `JVM-GC-001`：动态采样比较 GC 次数和累计耗时增量。Full GC 增长或 GC 时间占采样窗口比例异常时报告 GC 压力；仅看到某个 GC 算法或一次 Young GC 不判定为问题。

### 7.5 OS 和资源竞争

- `OS-CPU-001`：用 cgroup CPU 配额计算有效 CPU。目标进程 CPU 长时间接近有效配额，并伴随 CPU PSI 或运行队列压力时确认 CPU 受限；建议定位热点或调整资源配额，不把问题归咎于线程数本身。
- `OS-MEM-001`：结合 MemAvailable、进程 Swap、major fault、memory PSI 和 cgroup OOM 事件判断内存压力，单独存在 Swap 不直接判定故障。
- `OS-IO-001`：结合进程 I/O 增量、块 I/O 延迟字段和 I/O PSI 标识日志或磁盘瓶颈；这类发现明确归类为 OS/存储建议。
- `OS-SAMPLE-001`：短样本没有出现峰值时注明“本次窗口未观察到”，不得写成“系统不存在该问题”。

所有百分比阈值都是诊断触发线，会在报告中展示。它们用于提示进一步验证，不会被转换为自动修改。

## 8. 动态采样流程

`--sample 60` 时每 5 秒采集一次，共约 12 个样本：

1. 记录起始时间、有效 CPU/内存限制及计数器基线。
2. 采集目标进程 CPU、RSS、线程、FD、I/O、fault 和连接状态。
3. 可用时采集 `jstat` GC 计数；用户提供 Status URL 时采集 Tomcat 线程池与请求累计计数。
4. 记录 PSI、监听溢出等系统计数器，但明确其是否为整机维度。
5. 计算增量、峰值、P95 和持续性，不使用单点瞬时值做容量结论。

采样不生成压测流量。用户应在有代表性的业务负载期间运行；报告必须显示实际采样起止时间、成功样本数和失败样本数。

## 9. 错误和降级行为

- 参数错误、路径不存在、PID 不匹配或多实例歧义：退出码 2，不生成诊断结论。
- 权限不足或某个命令缺失：继续执行其他采集，对受影响规则输出 `UNKNOWN`，报告列出缺失能力。
- Tomcat 在采样中退出或 PID 被复用：停止采样，退出码 3，保留明确标注为不完整的报告。
- 发现性能风险不会改变退出码；完整报告生成成功时退出码为 0。
- Status URL 请求失败不得影响基础报告，也不得在重试时泄露凭据。
- 所有外部命令设置超时或采用有界读取，避免诊断脚本长期挂住。

## 10. 报告示例结构

```text
Tomcat Performance Diagnosis
READ-ONLY: no system, JVM, or Tomcat settings were changed

Target: PID 12345, CATALINA_BASE=/srv/tomcat/app1
Window: 2026-08-12 14:00:00 +08:00 to 14:01:00 +08:00 (12/12 samples)
Summary: 1 CONFIRMED, 2 SUSPECTED, 1 UNKNOWN

[CONFIRMED][HIGH confidence] OS-FD-001 File descriptor headroom is low
Evidence: peak 8,960 / soft limit 10,000 (89.6%); final sample 9,140 (91.4%)
Impact: new sockets or files may fail under a higher peak.
Recommendation: verify the source of open descriptors, then size the limit from
the representative peak plus at least 30% headroom and connector capacity.
Validation: FD peak remains below 70% and no open-file failures occur.
```

## 11. 文档与旧报告

- 重写 README，使名称、功能、示例和只读保证与代码一致。
- 用简洁的诊断方法说明替换现有 2.7 MB 静态 HTML 中的通用调参表和危险执行命令；不再提供删除 ROOT 应用、覆盖 `setenv.sh` 或正则修改 XML 的命令。
- 文档引用 Tomcat 官方 Connector、监控、版本迁移和安全文档，并区分“配置属性默认值”与“发行版示例配置值”。
- 明确 Tomcat 8.5 已停止维护；仍可尽力解析，但不把兼容解析描述为官方支持状态。

## 12. 测试策略

### 12.1 Python 单元测试

- 多行 XML、多个 Connector、共享 Executor、缺失属性和自定义协议解析。
- cgroup v1/v2 CPU 与内存限制归一化。
- cgroup v1/v2 祖先 `pids.current/max/events` 同层配对和最紧张层级选择。
- Manager Status 首列、中间列和末列为空时保持字段位置。
- FD、线程池、backlog、内存和 GC 规则在阈值边界的状态与置信度。
- 缠绕在 JDBC URL、JVM 参数、XML 属性和异常文本中的模拟秘密均被脱敏。
- 文本与 JSON 报告字段一致，`UNKNOWN` 不被渲染成正常。

### 12.2 Shell 集成测试

- `CATALINA_HOME` 与 `CATALINA_BASE` 分离。
- 路径包含空格。
- 多 Tomcat 进程时拒绝猜测 PID。
- 缺少 Python、`jcmd`、`jstat`、`ss` 或权限不足时正确降级。
- 报告和临时文件权限安全，目标文件存在时不覆盖。
- 对测试实例目录运行前后计算哈希，证明脚本没有修改任何 Tomcat 或 OS 测试文件。
- 包含模拟密码、Token 和 JDBC 凭据的 fixture，验证最终报告中不存在明文。
- 被性能键引用但类型非法的模拟秘密也不得进入文本或 JSON 报告。

### 12.3 自动检查

```bash
bash -n tomcat_diagnose.sh tomcat_optimize.sh
shellcheck -S warning tomcat_diagnose.sh tomcat_optimize.sh
python3 -m unittest discover -s tests -v
./tests/integration/run.sh
```

CI 在 Linux 上运行上述检查。测试不依赖真实 Tomcat、root 权限或外部网络。

## 13. 验收标准

- 默认运行只做静态检查，`--sample 60` 才等待并采集动态数据。
- 任意一次正常运行都不会修改 Tomcat、JVM 或 OS 配置，也不会重启服务。
- 多实例环境能准确选择目标，无法唯一选择时明确失败。
- `CATALINA_BASE` 下的配置优先于 `CATALINA_HOME`。
- 最终报告为 `0600`，不含 fixture 中的任何模拟秘密。
- 没有运行态数据时，线程池、连接池和 GC 的动态瓶颈不会被武断判定。
- 建议以实测数据、资源约束和计算公式为依据，不出现固定的 CPU×50、内存 50%、统一 65535 等万能值。
- 所有单元测试、集成测试、Shell 语法检查和 warning 级 ShellCheck 均通过。

## 14. 后续确认的覆盖扩展

- 解析和真实启动验证覆盖 Tomcat 8.0、8.5、9.0、10.1、11.0；根据版本区分 Connector 默认值。
- 识别 `${name}`、`${name:-default}`、组合属性表达式及共享 Executor 的有效值来源；无法解析时输出 `UNKNOWN`，不套用默认值。
- 识别 NIO/NIO2/APR/BIO。Tomcat 8/8.5/9 的 `HTTP/1.1` 自动选择只有在 Manager/JMX 运行态名称提供证据时才解析为具体实现。
- NIO2 不被视为通用性能升级；协议切换建议必须依赖同环境 A/B 的吞吐、P95/P99、CPU、GC 和错误率证据。
- 新增 Tomcat 线程池、JVM 线程峰值、线程栈预算、`RLIMIT_NPROC` 与 cgroup pids 上限的联动判断。
- Connector `useVirtualThreads=true` 与 `StandardVirtualThreadExecutor` 都不套用平台线程池的 `maxThreads=200` / `minSpareThreads=25` 默认值；自定义 Executor 不猜测标准默认值，避免错误的线程栈和 pids 容量结论。
- 真实测试只验证兼容性、识别准确性、采样链路和只读性；无生产业务负载时不对性能优劣或最佳参数作结论。
