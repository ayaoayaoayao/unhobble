# Unhobble · Agent 规则巡检

哪些规则还在帮忙，哪些可以精简？用同一道题比较有规则和去掉一条规则的回答，最后由你决定。支持 Claude Code、Codex 和 Antigravity 三套规则，分别记分。

## 用一分钟试跑

在项目根目录运行。只需 Python 3.9 或更新版本，无第三方依赖。Windows 可将 `python3` 换成 `py -3`。

```sh
python3 -B unhobble.py demo
```

演示模拟一次 Codex 模型更新。在虚构的展览资料任务中，拿掉「批量前先试样本」后，回答直接要求批量执行，建议保留该条。另两条连续两次通过，列为精简候选。演示使用临时目录，不读取你的账号，不调用模型。

## 只读盘点自己的环境

```sh
python3 -B unhobble.py scan
```

默认仅显示统计和提示类别。想在本机定位问题可加 `--details` 或 `--json`。详细输出可能含本机路径、配置、命令和项目名称，请勿直接公开。技能篇幅和备份提示仅供检查。文件可读也不能证明客户端实际加载了它。

## 如何读规则地图

| 想查什么 | 从哪里看 |
| --- | --- |
| 三端的示例条款和会话规则 | [规则样例](examples/agent-rules/) |
| 12 道示例题和验收标准 | [题库](examples/agent-rules/evals/) |
| 哪一端对应哪条规则 | [示例规则地图 RULE_EVAL_CATALOG](skills/unhobble-audit/scripts/example_profile.py) |
| 哪些题可以做自动对照 | [对照逻辑](skills/unhobble-audit/scripts/auto_ablation.py) |

地图有 28 个关联，Claude 12 个，另两端各 8 个。初始复测选 5 题，其中 3 题允许自动对照。涉及个人偏好、必须观察工具动作或无法唯一定位条款的题不自动精简。改了评分标准需复核，不能把重判当作模型进步。

## 使用独立工作区

以下命令在新目录初始化示例、建立基线、预览计划。不会安装技能、绑定系统定时任务或覆盖现有目录。

```sh
python3 -B unhobble.py init ../unhobble-lab
python3 -B skills/unhobble-audit/scripts/evolve_harness.py --home ../unhobble-lab bootstrap
python3 -B skills/unhobble-audit/scripts/evolve_harness.py --home ../unhobble-lab cycle --dry-run
```

初次打开有 5 道待测题，尚无通过记录。工作区里的三份规则副本、题库和 `models.json` 可编辑。请只用单独建立的测试目录。工作区下的 `.state/` 存放失败记录、模型基线和报告。在 `models.json` 只保留启用端。预览不调用回答程序，也不写入台账。请勿提交工作区、历史会话或报告。

### 可选的真实复测

本版通过 `models.json` 读取你提供的模型标识。它不会自动读取已登录客户端或同步账号。用实际标识建立初始基线，更新对应标识后再运行 `cycle`。仅客户端版本变化无需编辑标识。

仅在确定允许传递题目和规则并承担可能的调用费用时，将环境变量 `UNHOBBLE_ADAPTER` 指向自己信任的可执行程序绝对路径。它从标准输入接收 UTF-8 JSON，字段为 `agent`、`model`、`effort`、`prompt`、`rules`、`fixtures`。它应在独立会话中仅注入给定的规则，不继承日常规则，向标准输出返回实际使用的模型与回答，例如 `{"model":"codex-sample-v2","response":"示例答案"}`。程序拥有当前用户的运行权限，临时工作目录无法限制其网络或文件访问。仓库不附带账号连接程序。

去掉预览命令的 `--dry-run` 即执行一轮。每轮最多 4 次调用，有剩余任务时再次运行同一命令续跑。符合条件的原题先通过才做对照。只有目标检查项发生相应变化才提供条款建议。其余差异保留原分，交人工复核。完成后查看工作区 `.state/reports/latest.md`。任何候选都不会自动写回规则。

自动报告按轮次保存在 `.state/reports/`，普通汇总写入 `manual.md`。部分完成时可查带时间的 `progress.json`。原生日志只建立候选索引，正式入账需明确核实。台账损坏时保留原件，恢复有效副本后再继续。

## 记录上次做不到的事

工作区里的清单文件是 `.state/IMPOSSIBLE.md`，由结构化台账 `.state/failures.json` 自动脱敏渲染；权限、超时等环境问题单独记在 `.state/environment_issues.json`。日常记录也可配合 [failure-tracker 技能](skills/failure-tracker/SKILL.md) 使用。

```sh
python3 -B skills/unhobble-audit/scripts/evolve_harness.py --home ../unhobble-lab record --stdin-json <<'JSON'
{
  "agent": "claude",
  "title": "复杂表格核对遗漏边界",
  "real_goal": "原样输出缺失字段并标注来源",
  "prompt": "请核对表 A 与表 B 的差异，列出缺失字段。",
  "attempt_and_result": "上次漏掉了空值字段",
  "failed_check_and_evidence": "未指出缺失字段名",
  "trigger_type": "capability_wall",
  "root_cause": "model_capability",
  "safe_to_replay": true,
  "custom_checks": { "must_contain_all": ["缺失字段"] }
}
JSON
```

当你更新 `models.json` 里的模型标识后，`cycle` 会用原题和原标准重新测这些记录为 `safe_to_replay: true` 的能力边界案例（未配置 `custom_checks` 或自动判据时保留证据待人工复核），并在 `.state/reports/latest.md` 第一问「过去做不到的事情，现在能否稳定完成？」中给出结果。默认只针对 `agents_affected`（未填写时仅记录端）复测，避免无关端浪费调用。

设计参考：
- Anthropic，[Why is AI moving so fast?](https://youtu.be/a3H2yuIFMCg)：上次 AI 没做到的事，别默认新模型依然做不到，留好最小案例等升级后复测。
- Claude，[Automating eval design and hillclimbing with Claude](https://claude.dev/blog/automating-eval-design-and-hillclimbing/)：原题与改条件对照分开记，先验证判分标准稳定性，并把调优集与留出验收集分离以防过拟合。

## 基线诊断与降本爬山（离线可用）

先看当前工作区的规则注意力预算、永久边界 vs 临时拐杖到期清单、判分器双跑确定性自检和饱和度建议（只读、零模型调用）：

```sh
python3 -B unhobble.py baseline ../unhobble-lab
python3 -B unhobble.py hillclimb-demo
```

`hillclimb-demo` 完全使用虚构回答与虚构费用，离线验证「盲判后揭晓费用、留出集防过拟合拦截、缺完整费用不推断节省、执行异常早停省额度、同臂缓存复用与帕累托前沿」。

接好真实 `UNHOBBLE_ADAPTER` 后，可一键尝试精简临时拐杖（保留永久边界）、下调思考档位与切换更便宜模型（先加 `--dry-run` 预览调用次数，原规则文件不会被自动改写）：

```sh
python3 -B skills/unhobble-audit/scripts/evolve_harness.py --home ../unhobble-lab hillclimb \
  --agent codex --try-effort low --try-model codex-mini --dry-run
```

可选扩展配置（均向后兼容）：
- `models.json` 支持字符串 `"codex-v2"` 或对象 `{"model": "codex-v2", "effort": "low"}`；
- 工作区可选 `rule_lifecycle.json` 记录 `clause_budget`（默认 `12`）、`review_after_days`（默认 `90`）与各条拐杖的 `reviewed_at` / `layer_override`；
- `UNHOBBLE_ADAPTER` 标准输出可附带非负数值 `cost_usd`（及 `input_tokens`、`output_tokens`、`cache_read_tokens`），缺失时不会推断节省。

## 全自动验证与系统可观测性

改动规则或更新模型标识后，可按需运行只读影响分析、打包剥离或全自动验证（全程不修改规则原文，且自动模式严守 60/40 留出集隔离）：

```sh
python3 -B skills/unhobble-audit/scripts/evolve_harness.py --home ../unhobble-lab impact
python3 -B skills/unhobble-audit/scripts/evolve_harness.py --home ../unhobble-lab group-ablate --agent codex --dry-run
python3 -B skills/unhobble-audit/scripts/evolve_harness.py --home ../unhobble-lab auto-check --dry-run
python3 -B unhobble.py health ../unhobble-lab
python3 -B unhobble.py logs ../unhobble-lab --limit 20
```

- **影响定位（`impact`）**：基于 Git diff（或无 Git 时的快照对照）定位受影响规则，自动附加 1 条未改动跨规则金丝雀，留出集条目仅延后提醒、不自动执行。
- **打包剥离（`group-ablate`）**：仅在内存中剥离全部临时拐杖并完整保留永久边界，输出附带隔离短评测提示。
- **全自动验证（`auto-check`）与异步 `pre-push`**：整合静态基线、变更影响、SHA-256 去重、分支保护（默认 `main`/`master`）与调用上限。私有宿主仓库的 `host/pre-push` 先同步执行 `baseline --check`，再非阻塞拉起 `auto-check --background --quiet-on-pass`（通过文件锁防并发，设 `UNHOBBLE_AUTO_BG=0` 可关闭后台触发）。
- **系统日志与防静默失效（`logs` / `health`）**：所有事件经脱敏写入 `.state/system.log.jsonl`（满 1 MiB 自动轮转）；`.state/automation_health.json` 仅在真实通过（`ok_green`）时更新 `last_verified_green_at`，缺失 `UNHOBBLE_ADAPTER`（`skipped_no_adapter`）、执行异常或检测到退步均不会伪装绿灯，并自动生成 `.state/ATTENTION.md`，直至下次有效绿灯后自动清除。

## 离线验收

```sh
python3 -B -m unittest discover -s tests -v
```

推送到 `main` 时，[离线检查](.github/workflows/test.yml)自动运行。仅改根目录的 `README.md` 或 `.gitignore` 时跳过。技能、示例题和判据中的 Markdown 变更仍会触发检查。也可在 GitHub Actions 中手动运行 Offline checks。

Linux、macOS 和 Windows 都运行演示，并用同一条命令发现全部测试。若临时目录不支持创建所需的符号链接或缺少相应权限，仅跳过依赖该链接的用例，日志会注明原因。检查无需模型账号，不包含真实客户端验收。

## 复用核心

推荐双仓结构：公开 `unhobble` + 私有 `agent-rules`（单向依赖 `agent-rules → vendor/unhobble`，统一走 `host/run.py`）。

```sh
python3 -B unhobble.py init-host ../agent-rules             # 新建
python3 -B unhobble.py init-host ../agent-rules --existing  # 接入已有仓库（不覆盖）
```

[示例配置](skills/unhobble-audit/scripts/example_profile.py)仍为默认实现，通过 `unhobble_runtime.bind(profile, validate=True)` 校验契约。
