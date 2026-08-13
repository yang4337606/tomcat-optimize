# Tomcat 原始采集与离线分析拆分设计

**日期：** 2026-08-13  
**状态：** 已由用户确认总体方向，等待规格复核  
**范围：** 将推荐工作流拆成纯 Shell 采集器与独立 Python 分析器；删除旧兼容入口；冻结现有一体化诊断脚本

## 1. 背景

当前 `tomcat_diagnose.sh` 同时承担实例定位、事实采集、部分文本解析、Python 辅助调用和报告生成。它可以直接在目标主机生成报告，但存在三个限制：

1. 目标服务器若没有 Python 3.8+，完整 Tomcat/XML/联动分析无法执行。
2. Shell 和 Python 共同解释采集结果，数据边界不清晰，后续维护容易让同一事实出现两套解析逻辑。
3. 无法方便地把一份不可变的现场采集包带到另一台机器反复分析、回归和审计。

用户确认的新方向是：Shell 只采集，解析和诊断全部交给单独的 Python 程序；默认支持压缩包，也支持输出原始目录。`tomcat_optimize.sh` 删除，`tomcat_diagnose.sh` 暂时原样保留。

## 2. 目标与非目标

### 2.1 目标

- 新增 `tomcat_collect.sh`，在 Linux 上只读采集 Tomcat、JVM、OS、内核和 cgroup 原始事实。
- 采集器使用 Bash 4+ 和常见基础命令，不依赖 Python，兼容 CentOS 7 的用户态能力与 cgroup v1。
- 扩展 `tomcat_analyze.py`，可离线读取一个采集目录或 `.tar.gz`/`.tgz` 包。
- 所有 XML、JVM 参数、系统属性、内核计数器、cgroup、Manager Status、版本默认值及诊断规则均由 Python 解释。
- 保持现有报告的只读性质：仅给出证据、影响、建议和验证方法，不修改任何参数。
- 采集包可包含完整 `server.xml` 和必要的原始 JVM 探针输出；包本身按敏感数据处理，最终报告继续脱敏。
- 静态配置与动态采样都能关联 OS 资源、内核限制、JVM 容量和 Tomcat Connector/Executor 配置。

### 2.2 非目标

- 不修改 sysctl、systemd、limits、JVM 参数、`server.xml` 或任何 Tomcat 文件。
- 不启停服务、不自动启用 Manager/JMX、不生成压测流量。
- 不在采集器中计算“推荐值”、推断 Tomcat 默认值或生成诊断结论。
- 不保证只凭一次短采样即可证明生产性能问题；证据不足时仍输出 `UNKNOWN` 或 `SUSPECTED`。
- 本次不重写或转发 `tomcat_diagnose.sh`。
- 本次不把采集包自动上传到网络或发送到任何第三方。

## 3. 方案选择

评估了三种方案：

1. **严格原始快照包 + Python 全解析（采用）**：Shell 保存原文件和命令原始输出，Python 统一归一化并执行规则。改动最大，但边界最清晰，完全满足离线分析和无 Python 采集。
2. **Shell 继续生成 `metadata.tsv`/`samples.tsv`，Python 只做规则**：改动较小，但 Shell 仍在解析 `/proc`、`jstat`、cgroup 和 Status，不满足“解析全部交给 Python”。
3. **把 Python 一并复制到目标机临时运行**：保留单入口体验，但目标机仍需可用 Python，无法满足 CentOS 7 极简环境与真正离线分析。

采用方案 1。

## 4. 组件职责边界

### 4.1 `tomcat_collect.sh`

Shell 允许执行的控制面工作仅包括：

- 解析自身命令行参数并校验路径、PID、采样时长和输出目标。
- 定位并严格匹配目标 Tomcat 进程；读取 `catalina.home`/`catalina.base` 只用于目标路由与身份校验。
- 创建私有临时目录、调度采样、执行有超时的只读命令、复制原始文件和命令输出。
- 根据 `/proc/<pid>/cgroup` 与 mount 信息找到需要复制的 cgroup 文件；它只做路径路由，不比较或聚合任何数值。
- 按目标 PID 筛选探针输出，避免无关进程数据进入包；筛选只用于缩小采集范围，不生成指标或结论。
- 记录探针成功、失败、超时和权限不足，最后发布目录或压缩包。

Shell 禁止执行的语义工作包括：

- 解析 `server.xml`、Manager Status XML 或 Tomcat 版本默认值。
- 把 JVM 属性占位符展开到 Connector/Executor。
- 解释 `jcmd`、`jstat`、`/proc`、PSI、TCP、sysctl 或 cgroup 数值。
- 计算 delta、百分位、利用率、有效 CPU/内存、容量冲突或建议值。
- 输出 `CONFIRMED`、`SUSPECTED`、`OK`、`UNKNOWN` 等诊断状态。

进程身份校验和源路径路由是采集操作的必要条件，不属于诊断解析；除此之外，采集内容保持原始形态。

### 4.2 `tomcat_analyze.py` 与 `tomcat_diag/`

Python 负责：

- 安全打开采集目录或压缩包，校验格式版本、成员类型、路径和资源上限。
- 解析所有原始文件，归一化为现有 `Snapshot` 数据模型。
- 解析多行/不规则 `server.xml`、属性占位符、多个 Connector、共享/自定义/虚拟线程 Executor。
- 从包内 `catalina.jar` 识别 Tomcat 版本并应用相应默认值；不依赖分析机上的 Tomcat 安装目录。
- 解析 JVM flags、系统属性、heap 信息、`jstat`，以及 Manager Status XML。
- 解析 cgroup v1/v2 祖先限制、同层 current/max、v2 本地与层级 pids events、CPU/内存/I/O PSI 和网络计数器。
- 计算采样窗口 delta、峰值、P95、容量链和置信度，再调用现有规则与报告渲染器。
- 对报告中的路径、URL、凭据、token、JDBC 信息和异常值继续进行脱敏。

新包分析不得读取分析机的 `/proc`、`/sys`、Tomcat 目录或网络；结果只由输入包内容决定。

## 5. 命令行设计

### 5.1 采集器

```text
tomcat_collect.sh [options]

  --catalina-home PATH
  --catalina-base PATH
  --pid PID
  --sample SECONDS
  --output PATH.tar.gz
  --output-dir PATH
  --status-url URL
  --status-user USER
  --status-password-file PATH
  --help
  --version
```

规则：

- `--output` 与 `--output-dir` 互斥。
- 二者均未提供时，在当前目录生成带时间戳的 `.tar.gz`。
- `--sample 0` 或省略表示只采一份静态/瞬时快照；动态采样范围继续为 10～300 秒，默认间隔 5 秒。
- 已存在的文件或目录绝不覆盖。
- URL 不允许内嵌凭据；认证必须同时提供用户和权限受限的密码文件。
- 目标选择无法唯一匹配时失败，不采用“第一个 Java 进程”。

示例：

```bash
./tomcat_collect.sh \
  --catalina-home /opt/tomcat \
  --catalina-base /srv/tomcat/app1 \
  --pid 12345 \
  --sample 60 \
  --output ./tomcat-facts-app1.tar.gz
```

### 5.2 分析器

```text
python3 tomcat_analyze.py \
  --input ./tomcat-facts-app1.tar.gz \
  --format text \
  --output ./tomcat-diagnosis-app1.txt
```

`--input` 同时接受新格式目录和 `.tar.gz`/`.tgz`。报告仍支持 `text`、`json` 和输出到 `-`。

为了让冻结的 `tomcat_diagnose.sh` 继续工作，以下旧接口保留：

- `--input-dir DIR`
- `--catalina-base PATH`
- `--filter-system-properties --server-xml PATH`
- `--fetch-status-url`、`--status-lines` 及其认证参数

`--input` 与旧 `--input-dir` 互斥。新推荐流程不调用这些辅助模式。

## 6. 采集包格式

格式标识为 `tomcat-facts-v1`。目录输出的目标目录本身是包根；归档中只允许一个名为 `tomcat-facts-v1/` 的顶层目录。

建议布局：

```text
manifest.tsv
capabilities_missing.txt
probe-status.tsv
static/
  host/
    os-release
    uname.txt
    getconf-nprocessors-onln.txt
    proc-meminfo
    proc-stat
  target/
    cmdline.bin
    status
    limits
    cgroup
    mountinfo
  tomcat/
    server.xml
    catalina.jar
  jvm/
    jcmd-vm-version.txt
    jcmd-vm-flags.txt
    jcmd-gc-heap-info.txt
    jcmd-system-properties.txt
  sysctl/
    net.core.somaxconn
    net.ipv4.tcp_max_syn_backlog
    net.netfilter.nf_conntrack_max
  cgroup/
    layout.tsv
    v2/000-leaf/...
    v2/001-parent/...
    v1/<controller>/000-leaf/...
samples/
  000000/
    epoch.txt
    target/status
    target/stat
    target/io
    target/fd-names.txt
    host/proc-meminfo
    host/proc-stat
    pressure/cpu
    pressure/memory
    pressure/io
    net/snmp
    net/netstat
    net/ss-target.txt
    net/conntrack-count
    cgroup/...
    jvm/jstat-gcutil.txt
    tomcat/manager-status.xml
```

具体文件可以在实现中按内核能力缺省，但以下契约固定：

- `manifest.tsv` 包含 schema、collector 版本、创建时间、目标 PID、采样参数和源路径；键名稳定，值由 Python 解释。
- 每个探针只保存原文件或命令原始输出，不在 Shell 中转换为诊断 TSV。
- `layout.tsv` 只描述 controller、层级顺序和包内路径，不包含计算后的有效限制。
- 样本目录使用固定宽度递增编号；时间戳单独保存，Python 决定窗口和 delta。
- 缺失数据必须同时留在 `capabilities_missing.txt`/`probe-status.tsv`，不能写成数值 0。
- 包内不得包含 Manager 密码文件、临时 curl 配置或其他认证材料。

`server.xml`、`cmdline.bin` 和完整 JVM 系统属性可能包含秘密，因此采集包不能视为已脱敏产物。

## 7. 采集行为

### 7.1 静态采集

- 保存 OS release、kernel/architecture、CPU 数量来源、主机内存和相关内核文件原文。
- 保存目标 `/proc` 身份、limits、cgroup/mount 信息和必要的 JVM 命令行原文。
- 复制目标 `server.xml` 与 `CATALINA_HOME/lib/catalina.jar`；Python 从 jar 内部识别版本。
- 可用且有权限时执行只读 `jcmd VM.version`、`VM.flags`、`GC.heap_info`、`VM.system_properties`。
- 保存相关 sysctl 虚拟文件原文，不调用 `sysctl -w`。
- 复制目标 cgroup 从 leaf 到根的相关原文件，不在 Shell 中取 min、max 或利用率。

### 7.2 动态采样

- 第 0 秒立即采样，随后按间隔采样，包含窗口终点。
- 每次保存进程 status/stat/io、FD 名称枚举、主机 CPU/内存、PSI、TCP、conntrack、cgroup 动态文件等原文。
- `jstat` 保存完整表头和数据行，由 Python 适配不同 JDK 列布局。
- 若用户显式提供 Manager Status URL，Shell 使用 `curl` 获取原始 XML；没有 `curl` 或请求失败只记录能力缺口。
- Manager 凭据通过权限为 `0600` 的临时 curl 配置传递，不出现在进程参数、日志或采集包中；退出时销毁。
- 目标 PID 消失或 start-time 改变时停止采样并把包标记为 incomplete，防止 PID 复用污染结果。

## 8. 安全与完整性

### 8.1 采集侧

- `umask 077`；所有目录 `0700`，普通文件和归档 `0600`。
- 临时目录使用 `mktemp -d`，信号和正常退出都清理。
- 只读取明确允许的 `/proc`、`/sys`、Tomcat 文件和只读探针。
- 所有外部探针有时间和输出大小边界；输出超限视为能力缺口。
- 输出先在同一父目录私有暂存，再无覆盖发布；发布失败不能破坏既有文件。
- 采集完成后明确提示：包可能含密码、token、内部路径和 JDBC 信息，只能安全传输与保存。

### 8.2 分析侧

分析归档前执行以下检查：

- 输入必须是普通文件，压缩文件大小不超过 128 MiB。
- 成员总数不超过 10,000；单文件声明大小不超过 64 MiB；总展开大小不超过 512 MiB。
- 拒绝绝对路径、`..`、重复路径、超长路径、NUL 名称和顶层结构不符。
- 拒绝符号链接、硬链接、设备、FIFO、socket、稀疏或其他非普通文件/目录成员。
- 不使用不受控的 `extractall()`；逐成员验证后写入私有临时目录，并再次确认目标路径仍在根目录内。
- 目录输入同样拒绝预期事实文件上的符号链接，避免越界读取。
- schema 不支持时明确失败，不猜测字段含义。

报告发布继续使用新建文件语义和 `0600` 权限，不覆盖已有报告。

## 9. Python 归一化与规则复用

新增一个 v1 bundle loader，把原始目录转换为现有 `Snapshot`。现有 `evaluate()`、文本/JSON renderer 和大部分领域 parser 继续复用，避免同时维护两套诊断规则。

关键原则：

- 旧格式 `metadata.tsv`/`samples.tsv` 仍由 legacy loader 读取，仅供冻结入口兼容。
- 新格式只由 raw bundle loader 读取；不要求 Shell 同时生成旧格式。
- 缺失、不可读、格式异常和未解析占位符均保持 `None`/`UNKNOWN`，不自动当作 0 或 Tomcat 默认值。
- cgroup pids 的 current/max 必须同层配对；v2 `pids.events.local` 才能作为本地确认依据，层级 events 仅作为较低置信度证据。
- 自定义或占位符未解析的 Executor/Protocol 不套用标准实现默认值。
- JVM 系统属性先根据 `server.xml` 引用键筛选，再进行类型解析；异常值不能进入 warning 或报告。
- 目录与归档包含同一事实时，生成的规范化 Snapshot 和报告必须一致。

## 10. 兼容和清理策略

### 10.1 冻结 `tomcat_diagnose.sh`

该文件继续作为旧版一体化入口保留，不转发到新采集器，也不改帮助、参数或内部流程。Git 中规范化 LF 内容的 SHA-256 为：

```text
0e8a31f2369e5af5cb5bed120a4d440b7cbdbac86dfdcfbf32c70732590e4b03
```

Windows `core.autocrlf` 工作副本的等价 CRLF 字节哈希为 `3506b4c77ded354ad0716c4cff471603ff9e83365c9a1fb6e26ed21849a7f7cf`。实施结束必须先规范行尾再校验 LF 哈希，确保脚本内容没有变化且门禁跨平台一致。为保持它可运行，`tomcat_analyze.py` 的旧辅助接口不能删除。

### 10.2 删除 `tomcat_optimize.sh`

删除该兼容转发脚本，并清理 README、测试和命令示例中把它作为入口的内容。不再创建同名转发器或替代脚本。

### 10.3 文档推荐顺序

README 首先介绍新的两阶段流程：

1. 目标服务器执行 `tomcat_collect.sh`。
2. 安全复制采集包到分析机。
3. 分析机执行 `tomcat_analyze.py --input ...`。
4. 仅使用报告中的证据和建议人工决定是否调参。

`tomcat_diagnose.sh` 放在“旧版兼容入口”章节，明确它仍要求目标机有 Python 才能完整分析。

## 11. 错误处理和退出码

### 11.1 采集器

- `0`：必要事实已采集并成功发布；可选探针缺失记录在包内，不必导致非零。
- `2`：参数、目标匹配、必要文件、权限、安全校验或发布失败；不发布一个看似完整的新包。
- `3`：动态采样期间目标退出、PID 被复用或窗口被中断；发布明确标记为 incomplete 的部分包。
- `130`：用户信号中断且尚无可安全发布的包。

必要事实至少包括可验证的实例身份、目标 `server.xml`、manifest 和一份基础快照。`jcmd`、`jstat`、`ss`、Manager、PSI 等均为可选能力。

### 11.2 分析器

- `0`：报告成功生成。
- `2`：输入、格式、安全校验或输出发布失败。
- 合法但不完整的包仍生成报告，缺失维度显示 `UNKNOWN`，并在报告元数据中标记 incomplete。

## 12. 测试策略

实施使用测试驱动开发，先建立失败用例，再移动行为。

### 12.1 Python 单元测试

- manifest/schema 解析与不支持版本拒绝。
- raw `/proc`、sysctl、cgroup v1/v2、PSI、TCP、`jcmd`、`jstat` 和 Status XML 解析。
- Tomcat 8.0、8.5、9、10.1、11，NIO/NIO2、自定义/共享/虚拟 Executor 和不规范占位符。
- 目录与归档 round-trip 报告完全一致。
- path traversal、绝对路径、symlink/hardlink/device、重复成员、成员数/大小超限和 gzip bomb 元数据拒绝。
- 原始系统属性包含秘密或类型错误时，最终 text/JSON 报告均不泄漏。
- 旧 `--input-dir` 和辅助模式继续通过现有测试。

### 12.2 Shell 集成测试

- `bash -n` 和 ShellCheck warning 门禁。
- 在 PATH 中放置会立即失败的伪 `python`/`python3`，证明采集器不调用 Python。
- fake `/proc`/`/sys` 覆盖路径空格、多实例拒绝、PID 校验、PID 消失/复用、cgroup v1/v2 和可选命令缺失。
- 验证采集器只读取 fixture，Tomcat/OS fixture 树哈希不变。
- 验证目录/归档权限、无覆盖发布、临时目录清理以及密码未进入参数输出和包。
- 验证 Shell 保存的是原始探针文本，诊断字段只由随后运行的 Python 产生。

### 12.3 兼容与真实环境

- 完整 Python `unittest`、现有 `tomcat_diagnose.sh` integration 和真实 Tomcat 版本矩阵继续通过。
- 在 Bash 4、cgroup v1 fixture 上验证 CentOS 7 兼容路径；若有可用 CentOS 7 容器/VM，再执行真实只读冒烟测试后才能声称已实机验证。
- 在现有 RHEL 8/9、Rocky 8/9 测试服务器中选择代表实例做只读采集/离线分析，不需要连接全部 16 台；不停止数据库，除非资源确实不足且用户另行授权。
- 最终比较重构前后的关键 findings，确认数据表示迁移没有改变规则语义。

## 13. 实施顺序

1. 固定 `tomcat_diagnose.sh` 哈希和现有测试基线。
2. 为 v1 manifest、归档安全和 raw loader 写失败测试。
3. 实现安全输入层与 raw bundle parser。
4. 为纯 Shell collector 写失败的 fake-root 集成测试。
5. 实现静态采集、动态采样、Manager 获取和安全发布。
6. 串联 collector → analyzer，验证目录/归档等价。
7. 删除 `tomcat_optimize.sh`，更新 README/HTML/CI。
8. 执行全量本地、Linux、OS/Tomcat 矩阵验证和最终代码审查。
9. 再次校验冻结脚本哈希，提交并推送 `main`。

## 14. 验收标准

- `tomcat_collect.sh` 在没有 Python 的 Linux/CentOS 7 兼容环境中成功生成自包含采集包。
- 采集器中没有配置、指标、阈值或建议的语义解析逻辑。
- 同一采集内容以目录或归档输入时，Python 生成相同报告。
- 分析机无需访问原服务器、Tomcat 安装路径或网络。
- OS/cgroup/JVM/Tomcat 的容量与运行证据仍能联动，缺失证据不被猜测。
- 采集包权限和归档解包安全测试通过，最终报告不泄漏模拟秘密。
- `tomcat_optimize.sh` 已删除。
- `tomcat_diagnose.sh` SHA-256 保持不变且原有集成测试继续通过。
- README 清楚说明新的采集、传输、分析和敏感数据处理方式。
