# 项目根目录说明

根目录保留项目入口、构建文件与按职责划分的一级目录：`README.md`、`QA.md`、`LICENSE`、`pom.xml`、Maven Wrapper、`src/`、`docs/`、`data/`、`analysis/`、`research/`、`reverse-engineering/`、`reports/`、`scripts/`、`frida_scripts/`、`tools/` 与 `artifacts/`。

## 已版本化的内容

- `src/`：Spring Boot 服务与测试代码。
- `docs/`：项目使用、分析与维护文档。
- `scripts/doubao_device_manager.py`、`scripts/doubao_chat_complete.py`、`scripts/doubao_sms_login.py`、`scripts/test_doubao_sms_login.py`：豆包 16.0.0 通用签名客户端、短信登录、登录态对话脚本与离线单测。
- 项目根目录的 Maven Wrapper、`pom.xml` 与基本项目文档。

## 本地研究工作区

以下目录按用途保留在工作区（默认在 `.gitignore` 中忽略）：

- `data/` 与 `artifacts/`：抓包、设备资料、日志、运行结果与备份。
- `analysis/`：静态分析产物与工具输出。
- `research/`、`reverse-engineering/`、`frida_scripts/`、`scripts/` 与 `tools/`：实验脚本、Hook、历史报告与辅助工具。
- `reports/`：历史报告；稳定结论可整理进 `docs/`。

脚本仍应从项目根目录执行，以保持它们对相对路径的既有假设。
