# Tomcat 全版本优化工具集

Apache Tomcat 全版本 (8.5 / 9.x / 10.x / 11.x) 性能优化与安全加固工具，基于官方文档参数。

## 文件说明

| 文件 | 说明 |
|------|------|
| `tomcat_optimize.sh` | 自动化优化脚本，检测版本和内存后自动应用最佳参数 |
| `tomcat_optimize_report.html` | 交互式优化建议报告，按优先级列出所有优化项和执行命令 |

## 优化覆盖维度

- **P0 安全加固** — Shutdown 端口、Server Header、ErrorReportValve、目录浏览、默认应用、LockOutRealm
- **P1 性能瓶颈** — maxThreads、maxConnections、acceptCount、文件描述符、JVM 堆内存
- **P2 推荐优化** — 超时参数、minSpareThreads、G1GC、MetaspaceSize、TCP 内核参数
- **P3 增强项** — GZIP 压缩、URIEncoding、SecureRandom、OOM Dump、NIO/NIO2

## 版本差异要点

| 参数 | 8.5 | 9.0 | 10.1 | 11.0 |
|------|-----|-----|------|------|
| maxConnections | 10000 (NIO) | 8192 | 8192 | 8192 |
| connectionTimeout | 60000ms | 60000ms | **20000ms** | 60000ms |
| APR 支持 | 支持 | 支持 | **已弃用** | **已移除** |
| 最低 Java | 7/8 | 8 | 11 | 17 |

## 使用方法

### 优化脚本

```bash
chmod +x tomcat_optimize.sh
sudo ./tomcat_optimize.sh /opt/tomcat
```

脚本会自动：
1. 检测 Tomcat 版本 (8.5/9/10/11)
2. 检测服务器物理内存
3. 备份原始配置文件
4. 应用版本差异化的最佳参数

### 优化报告

直接用浏览器打开 `tomcat_optimize_report.html`，包含：
- 版本差异对照表与雷达图
- OS 内核 ↔ Tomcat 参数联动关系图
- 按 P0~P3 等级划分的优化建议与可复制的执行命令
- JVM 内存分档推荐表 (4G/8G/16G/32G+)

## 数据来源

- [Tomcat 8.5 HTTP Connector](https://tomcat.apache.org/tomcat-8.5-doc/config/http.html)
- [Tomcat 9.0 HTTP Connector](https://tomcat.apache.org/tomcat-9.0-doc/config/http.html)
- [Tomcat 10.1 HTTP Connector](https://tomcat.apache.org/tomcat-10.1-doc/config/http.html)
- [Tomcat 11.0 HTTP Connector](https://tomcat.apache.org/tomcat-11.0-doc/config/http.html)
- [Tomcat Security How-To](https://tomcat.apache.org/tomcat-9.0-doc/security-howto.html)

## License

MIT
