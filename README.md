# `brianhu/dmn_core` 1.0.0 — 企业级纯 DMN 策略引擎

零外部数据库、100% 直跑 Dify / AgentHub 原生 1 GiB 持久化存储的新一代纯策略决策插件（与旧版 `hu8627/dmn_json` 物理隔离，支持双装零停机迁移）。

## 核心设计边界

- **100% 保留原生 DMN 结构**：
  - 五段方案表 `dmn-json.decision-table/v2`（`search.info` → `info.fact` → `fact.feature` → `feature.reality` → `reality.strategy`），完整保留 `context` + `{"expr"}` FEEL 确定性算式（支持 `info → fact` 时间差/金额/四舍五入/取极值计算）；
  - `dmn-json.decision-table/v1`、`dmn-json.decision-set/v1`；
  - `dispatch-route/v3` / `v2` 路由表（支持 4096 路由，修复 128 规则硬帽）；
  - `json-table-v1` 轻量决策表。
- **纯数据关系表彻底物理拆解**：`scene-topic/v1`、`capability-catalog/v1`、`supplement-requirements/v1|v2`、`resource-targets/v1` 由独立主数据插件 `brianhu/data_catalog` 1.0.0 承接；`dmn_core` 在 `VALIDATE` / `PUBLISH` 时可通过可选只读 `reference_snapshot` 做弱引用核对，绝不耦合主数据存储。
- **6 个精简 S 级工具**（全部参数原生 `select` 下拉 + 管理参数 `form` 锁死）：
  1. `dmn_evaluate`：单表求值（AUTO 格式识别、扁平入参自动包装、48 MiB 进程级不可变 LRU 缓存、逐谓词 EXPLAIN）。
  2. `dmn_pipeline`：同快照多表串联，支持在 `search.info` 阶段将「后端自动查询 (`queries[]`)」与「用户交互确认 (`interactions[]`)」自动拆单暂停，携带 `checkpoint_state` 多轮续跑，并自动传播 `context` 计算值与上游回执。
  3. `dmn_evaluate_batch`：单次批量求值（1..512 条，表仅加载一次）。
  4. `dmn_validate_explain`：原生校验 + SAT 静态分析（拦截 `UNIQUE` 重叠与 `FIRST` 死规则）+ 沙箱仿真 + `STABLE` 结论翻转 Diff。
  5. `dmn_xml_bridge`：OMG DMN 1.3/1.5 XML 双向桥接（支持按 `table_name` 直接导出）。
  6. `dmn_store_admin`：Git 式内容寻址 `KVBundleStore` 原子治理（个人隔离草稿、四步原子发版、乐观并发、CANARY 灰度、1 秒回滚、离线导出/导入备份、两阶段 GC）。

## 打包命令

```bash
python scripts/stage-dmn-core.py /tmp/brianhu-dmn_core-1.0.0
dify plugin package /tmp/brianhu-dmn_core-1.0.0 -o brianhu-dmn_core-1.0.0.difypkg
```
