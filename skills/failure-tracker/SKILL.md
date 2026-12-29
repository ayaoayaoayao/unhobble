---
name: failure-tracker
description: 在用户要求记录可复现的失败或反复纠正时，向单独的本地工作区写入脱敏案例。
---

在仓库根目录先读 README 的工作区说明，确认目标是使用者选定的独立工作区。
只记录目标、最小复现提示、尝试和未通过的检查。省略身份、凭证、原始会话和业务路径。
将临时网络错误与可复现的失败分开。不能确认原因就标未知。

使用 `python3 -B skills/unhobble-audit/scripts/evolve_harness.py --home WORKSPACE record --stdin-json`，
传入包含 `agent`、`title`、`real_goal`、`prompt`、`attempt_and_result` 和 `failed_check_and_evidence` 的 JSON 对象。
写入会更新 `.state/failures.json`（环境问题分流至 `.state/environment_issues.json`），并自动渲染可读清单 `.state/IMPOSSIBLE.md`。

可选字段：`trigger_type`（如 `capability_wall`）、`root_cause`（`model_capability` / `environment_limit` / `unknown`）、`safe_to_replay`（默认 `false`）、`custom_checks`、`next_test_plan`、`refined_prompts`、`agents_affected`。
所有文本字段会先脱敏。核对返回的处理结果，不自动改规则。
