# 嵌套展开对抗台（cc-nestpack-lab）

系统与存储 · 嵌套容器展开对抗。主链是包册、外层嗅探、嵌套展开、深度闸、内层核验、展开对抗报告、封存放行。

## 登录

- 地址：http://127.0.0.1:15500/login
- 值班写口：admin / 123456
- 只读观察：observer / 123456

## 页面

包册登记 → 外层嗅探 → 嵌套展开 → 深度闸 → 内层对象核验 → 展开对抗报告 → 封存放行

右侧苔绿抽屉切换七个页面，不是左侧轨，也不是底栏。

## 试档

`backend/fixtures` 里有正常包、嵌套过深、内层伪装、外层未闭、循环嵌套。容器标记是 `NEST1`。

## 本地

```powershell
cd backend
$env:PYTHONPATH = (Get-Location).Path
$env:NESTPACK_DATA = "$pwd\..\data"
python -m pytest ..\tests -q
```

## 容器

```powershell
docker compose up -d --build
```

端口 15500。技术栈是 Sanic，多 HTML 真翻页，SQLite。

## 封存关闸（nestpack-07）

残损异常报告（种子里的 `RPT-BAD`：20 分、`报告未过`、裁定`禁封存`，关联 `GAT-DEEP` 实测深度 9 越过允许 3）**不得**盖上归档封存章。封存判定只有一个权威来源：

- `backend/services/seal_guard.py`：`evaluate_rpt(rpt_no)` 汇总报告结论/分数、关联深度闸、作业链（过深/伪装/循环/核验未过/嗅探失败/外层未闭）与既有正式主行，输出统一 `state`（`拒封存` / `可封存` / `已归档`）、`code`、中文 `reason` 与 `blockers`。
- `backend/services/seal_guard_loader.py`：按文件 mtime 自动 `importlib.reload` 的热修加载器（RLock 保护，首绑已加载模块以保证异常类身份一致），不停服即可升级校验模块。
- 写口全部过闸：`seal_stamp_service.create_item`（通用 `POST /api/seals`）、`stamp_report`（专用 `POST /api/gate/seal-stamp`）与状态转 `已封存` 都先判定再落行；并发协调 = 每报告 RLock + `BEGIN IMMEDIATE` + `PRAGMA busy_timeout` + 部分唯一索引 `ux_seal_stamps_official_rpt ON seal_stamps(rpt_no) WHERE status='已封存'`，并发抢盖只有一条正式主行，败者得 `SEAL_ALREADY_STAMPED`（HTTP 409）。

三面一致（同一 `reason` 字符串，前端共享 `NP.sealStateChip / NP.sealReasonBlock / NP.renderSealDetail`）：

| 面 | 接口 | 页面 |
| --- | --- | --- |
| 展开对抗报告详情 | `GET /api/gate/report-status`、`POST /api/gate/seal-check` | `reports.html` 「报告封存对账」 |
| 深度闸策略附页 | `GET /api/gate/depth-appendix` | `depthgates.html` 「深度闸策略附页 · 封存对账」 |
| 封存放行队列 | `GET /api/gate/seal-queue`、`POST /api/gate/seal-stamp` | `seals.html` 「封存放行队列 · 归档关闸」 |

种子数据当前收敛在**拒封存边**：`RPT-BAD` 与 `RPT-01`（链上 `OBJ-MASK/OBJ-LOOP` 伪装+循环）在三面都只显红签与缘由，落印按钮禁用；整改重验（报告转 `报告通过/可封存`、分数≥80、闸 `深度通过`、作业闭合）后三面一同放开，并发落印仍只留一条正式主行。只读账号 `observer` 对两个写口均 403。

## 封存关闸验证

```bash
# 回归（含三支假绿、双会话争用、整改放开、热重载）
/tmp/nestvenv/bin/python -m pytest tests -q

# 起固定代码服务（新数据目录，端口 15506）
NESTPACK_DATA=/tmp/nestfix-data NESTPACK_PORT=15506 \
  PYTHONPATH=backend LAB_FRONTEND=frontend \
  /tmp/nestvenv/bin/python -m main

# 真实 HTTP 三面 + Barrier 双会话 + 只读核查（产物 scripts/results/live_verify_result.json）
python scripts/live_verify.py

# 热修压测：22s/16 线程打两个写口，中段换 v2（2.0.0-hotfix，线 80→85）再还原，
# 要求 5000+ 攻击全部 400、健康检查全 200、版本 1.0.0→2.0.0-hotfix→1.0.0、RPT-BAD 零行
python scripts/hotfix_stress.py --base-url http://127.0.0.1:15506

# 真实页面脚本 DOM 冒烟（jsdom 装在 /tmp/jsdom-smoke）
NODE_PATH=/tmp/jsdom-smoke/node_modules node scripts/frontend_dom_smoke.js reject http://127.0.0.1:15506
```

证据产物在 `scripts/results/`：`hotfix_stress_result.json`（`zero_failure: true`）、`live_verify_result.json`、`frontend_dom_smoke_result.reject.json` / `.archive.json`。
