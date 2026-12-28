# Unhobble

用同一道题对照「有规则 / 去一条规则」的回答，验证 Claude Code、Codex、Antigravity 规则是否仍有用。Python 3.9+，零第三方依赖，**绝不自动改写规则文件**。

## 快速开始

```sh
python3 -B unhobble.py demo                         # 离线对照演示（虚构数据）
python3 -B unhobble.py hillclimb-demo               # 离线盲判爬山与帕累托演示
python3 -B unhobble.py scan                         # 只读盘点本机（--details/--json 含路径勿公开）
python3 -B unhobble.py init ../unhobble-lab         # 创建独立示例工作区
```

## 常用命令（`--home ../unhobble-lab`，私有仓改用 `host/run.py`）

```sh
# 基线与台账
python3 -B unhobble.py baseline ../unhobble-lab [--check]
python3 -B skills/unhobble-audit/scripts/evolve_harness.py --home ../unhobble-lab bootstrap
python3 -B skills/unhobble-audit/scripts/evolve_harness.py --home ../unhobble-lab cycle --dry-run

# 降本爬山 / 影响定位 / 打包剥离 / 全自动验证
python3 -B skills/unhobble-audit/scripts/evolve_harness.py --home ../unhobble-lab hillclimb --agent codex --try-effort low --dry-run
python3 -B skills/unhobble-audit/scripts/evolve_harness.py --home ../unhobble-lab impact
python3 -B skills/unhobble-audit/scripts/evolve_harness.py --home ../unhobble-lab group-ablate --agent codex --dry-run
python3 -B skills/unhobble-audit/scripts/evolve_harness.py --home ../unhobble-lab auto-check --dry-run

# 健康面板与系统日志
python3 -B unhobble.py health ../unhobble-lab
python3 -B unhobble.py logs ../unhobble-lab --limit 20
```

## 状态与护栏（都在工作区 `.state/`）

- **`IMPOSSIBLE.md` / `failures.json`**：通过 `evolve_harness.py --home <ws> record --stdin-json`（配合 [failure-tracker 技能](skills/failure-tracker/SKILL.md)）脱敏记录能力边界案例；模型更新后 `cycle` 按 `agents_affected` 复测（支持 `custom_checks`）。环境问题单独记在 `environment_issues.json`。
- **`system.log.jsonl`**：全量脱敏事件日志（满 1 MiB 自动轮转 `system.log.1.jsonl`）。
- **`automation_health.json` / `ATTENTION.md`**：仅真实 `ok_green` 更新 `last_verified_green_at`；缺 `UNHOBBLE_ADAPTER`（`skipped_no_adapter`）、报错或退步均保留在 `ATTENTION.md`（不伪装绿灯），下次有效绿灯后自动清除。
- **自动验证护栏**：默认仅跑 `main`/`master`、60/40 留出集隔离（`holdout_deferred`）、附带 1 条跨规则金丝雀、Git diff 与 `verified_rule_snapshots` 取并集并追踪 `evals/<slug>/prompt.md` 与判据变更、SHA-256 去重与调用上限。

## 真实模型适配与配置（可选）

- 将 `UNHOBBLE_ADAPTER` 指向可信可执行程序绝对路径：stdin 收 `agent`/`model`/`effort`/`prompt`/`rules`/`fixtures` JSON，stdout 返 `{"model":"...","response":"..."}`（可选 `cost_usd`、`input_tokens`、`output_tokens`、`cache_read_tokens`）。
- `models.json` 支持 `"codex-v2"` 或 `{"model":"codex-v2","effort":"low"}`；可选 `rule_lifecycle.json` 配置 `clause_budget`（默认 `12`）与 `review_after_days`（默认 `90`）。

## 复用双仓结构与测试

推荐公开 `unhobble` + 私有 `agent-rules`（`agent-rules → vendor/unhobble`，默认配置见 [example_profile.py](skills/unhobble-audit/scripts/example_profile.py)）：

```sh
python3 -B unhobble.py init-host ../agent-rules             # 新建
python3 -B unhobble.py init-host ../agent-rules --existing  # 非破坏接入已有仓
```

启用 `ln -sf ../../host/pre-push .git/hooks/pre-push` 后，推送时先同步跑 `baseline --check`，再非阻塞拉起后台 `auto-check`（设 `UNHOBBLE_AUTO_BG=0` 关闭）。

```sh
python3 -B -m unittest discover -s tests -v
```

参考：[规则样例](examples/agent-rules/) · [题库](examples/agent-rules/evals/) · [对照逻辑](skills/unhobble-audit/scripts/auto_ablation.py) · [Why is AI moving so fast?](https://youtu.be/a3H2yuIFMCg) · [Automating eval design and hillclimbing](https://claude.dev/blog/automating-eval-design-and-hillclimbing/)
