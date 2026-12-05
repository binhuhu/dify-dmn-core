# `brianhu/dmn_core` 1.1.2 — 企业级纯 DMN 策略引擎与 REST 服务端点

零外部数据库、100% 直跑 Dify 原生 1 GiB 持久化存储的新一代纯策略决策插件（与旧版 `hu8627/dmn_json` 物理隔离，支持双装零停机迁移）。

## 核心设计边界

- **100% 保留原生 DMN 结构**：
  - 五段方案表 `dmn-json.decision-table/v2`（`search.info` → `info.fact` → `fact.feature` → `feature.reality` → `reality.strategy`），完整保留 `context` + `{"expr"}` FEEL 确定性算式（支持 `info → fact` 时间差/金额/四舍五入/取极值计算）；
  - `dmn-json.decision-table/v1`、`dmn-json.decision-set/v1`；
  - `dmn-json.route-table/v3` 路由表（支持 4096 路由，修复 128 规则硬帽）；
  - `json-table-v1` 轻量决策表。
- **纯数据关系表彻底物理拆解**：`scene-topic/v1`、`capability-catalog/v1`、`supplement-requirements/v1|v2`、`resource-targets/v1` 由独立主数据插件 `brianhu/data_catalog` 1.1.1 承接；`dmn_core` 在 `VALIDATE` / `PUBLISH` 时可通过可选只读 `reference_snapshot` 做弱引用核对，绝不耦合主数据存储。
- **6 个精简 S 级工具**（全部参数原生 `select` 下拉 + 管理参数 `form` 锁死）：
  1. `dmn_evaluate`：单表求值（AUTO 格式识别、扁平入参自动包装、48 MiB 进程级不可变 LRU 缓存、逐谓词 EXPLAIN）。
  2. `dmn_pipeline`：同快照多表串联，支持在 `search.info` 阶段将「后端自动查询 (`queries[]`)」与「用户交互确认 (`interactions[]`)」自动拆单暂停，携带 `checkpoint_state` 多轮续跑，并自动传播 `context` 计算值与上游回执。
  3. `dmn_evaluate_batch`：单次批量求值（1..512 条，表仅加载一次）。
  4. `dmn_validate_explain`：原生校验 + SAT 静态分析（拦截 `UNIQUE` 重叠与 `FIRST` 死规则）+ 沙箱仿真 + `STABLE` 结论翻转 Diff。
  5. `dmn_xml_bridge`：OMG DMN 1.3/1.5 XML 双向桥接（支持按 `table_name` 直接导出）。
  6. `dmn_store_admin`：Git 式内容寻址 `KVBundleStore` 原子治理（支持单表/批量草稿、表清单枚举、四步原子发版、乐观并发、CANARY 灰度、1 秒回滚、离线导出/导入备份、两阶段 GC）。
- **17 路由读写分离 HTTP 服务端点（`endpoints/dmn_core_api.yaml`）**：
  - 双令牌安全模型：`api_token`（可选读/求值鉴权）+ `write_api_token`（写删发布治理必填，未配置时写接口默认 `403` 拒绝，错填/漏填返回 `401`）。
  - 读与求值路由：`GET /v1/status`、`GET /v1/tables`、`GET /v1/tables/get`（支持 `?compat=dmn_json` 兼容读信封）、`GET /v1/bundle`、`GET /v1/history`、`POST /v1/evaluate`、`POST /v1/pipeline`、`POST /v1/evaluate-batch`、`POST /v1/validate-explain`、`POST /v1/xml-bridge`。
  - 写删发布与治理路由：`POST /v1/drafts/put`（支持 `tables[]` 批量入草稿）、`POST /v1/drafts/delete`、`POST /v1/drafts/discard`、`POST /v1/publish`、`POST /v1/canary`、`POST /v1/rollback`、`POST /v1/admin`。

## 打包命令

```bash
python scripts/stage-dmn-core.py /tmp/brianhu-dmn_core-1.1.2
dify plugin package /tmp/brianhu-dmn_core-1.1.2 -o brianhu-dmn_core-1.1.2.difypkg
```

## 1.1.2 修订

- 修复每次请求新建 `session.storage` 包装器时的进程级缓存作用域推导与 `_pointers` 容量回收，消除重复快照清单缓存与对象缓存饥饿。
- HTTP 端点全面锁死 `channel=DRAFT` 及 `author_id` / `draft_author` 草稿访问参数，强制要求 `write_api_token`。
- `ROLLBACK` 支持可选 `expected_seq` 乐观锁，`CANARY` 回滚/导入自动保留既有灰度比例 `share_pct`，并防止大体积 `EXPORT_BUNDLE` 在 Tool 模式下三倍重复序列化。

## 1.1.1 修订

- `CANARY` 发布基于当前 `STABLE` 全量清单叠加草稿（1.1.0 灰度包只含草稿表）。
- 发布历史每条最多记 50 个变更表名并附 `changed_count`，避免批量迁移后历史键膨胀。
- HTTP 端点 `/v1/admin` 的 `EXPORT_BUNDLE`、`DRAFT_GET`、`DIFF`、`GC_PLAN` 改为必须携带写口令。
