# 乡镇金融服务点 IPv6 首跳防护核验

分散服务点用这个命令行工具核对已经收录的 IPv6 路由器通告、邻居和采集端运行摘要。它根据交换口、登记设备与网段政策检查观察归属，计算默认路由、在链前缀及登记邻居的当前依据。需要处置的明确异常、待补资料和无采集覆盖分别显示。

工具不会发起网络访问，也不会配置路由器或生成报文。输入由受信采集人或上游受控系统写入，采集人和操作员标签由本地文件及账号访问权限保障。示例只用文档专用 IPv6 地址、合成证据与独立临时库。状态是对证据的判断，不能证明终端实际完成业务连接。

## 使用

运行环境为 Node.js 22.23.4，无第三方应用依赖。使用 `node --disable-warning=ExperimentalWarning bin/townlink.mjs --help` 查询命令。每次办理从标准输入接受一个 UTF-8 JSON 对象。命令前可用 `--db` 指定 SQLite 路径，`--at` 提供受控办理时间，默认使用系统时间。所有时间使用带毫秒的 UTC。

入口 `npm test` 运行业务测试，`npm run build` 检查源文件语法，`npm run acceptance` 用独立 CLI 进程从建库跑到登记证据、异常处置、恢复、历史复查和日志重放；`npm run acceptance:routes` 实际登记一次柜面专用路由用途，跑通合成 RIO 摘要的确认、撤回待核、新证据恢复、历史复查与重叠范围核对。示例 JSON 的结构由 `examples/lab.mjs` 展示，用途路由办理脚本为 `examples/route-purpose.mjs`。

## 登记与来件

- `initial` 接收 `id`、`activeFrom`、`sites`。场站含 `id` 和 `segments`。每个网段有 `id`、`requireDefault`、`heartbeatSeconds` 及 `prefixes`、`routers`、`neighbors`、`collectors`。前缀声明 `cidr`、`autonomous`、`required`，路由器登记 `id`、`port`、链路本地 `address`、`mac`、`default` 与允许通告的 `prefixes`。登记邻居含 `id`、`port`、`address`、`mac` 和 `required`；采集端含 `id`、`ports`、`kinds`、`maxAgeSeconds`。
- 网段可按用途登记 `purposes`（兼容字段名 `routePurposes`）：每项含 `id`、可选 `label`、`destinations`（该用途获准发布的目的 IPv6 范围，精确 CIDR，可互相重叠）、`publishers`（必须是本网段已登记路由器 `id`）与可选 `required`（默认 true）。它表达“柜面等业务经获准发布者的更具体路由接入后台，其余查询仍走普通默认出口”。登记校验发布者存在、发布端口有 `route-summary`（或类别别名 `rio`）采集权限；重叠目的范围不在登记时拒绝，而在核对时按目的地分别出具依据。
- `capture` 接收 `id`、站点/网段二元组 `scope` 及 `entries`。每项除了 `id`、`collector`、`port`、`kind`、`capturedAt`，还提供 `body`。通告 `advertisement` 的属性为 `source`、`mac`、`hopLimit`、`routerSeconds`、`preference`、`prefixes`。每个前缀注明 `prefix`、`validSeconds`、`preferredSeconds`、`autonomous` 和 `onLink`。邻居 `neighbor` 含 `address`、`mac`、`state`（present 或 gone）。心跳 `heartbeat` 含 `healthy` 和采集端记录的 `sequence`。合成路由摘要 `route-summary`（来件 `kind` 也可写别名 `rio`，收录后归一）表示采集端整理的 IPv6 路由信息选项，`body` 含 `source`、`mac` 与 `routes`；每条路由注明 `prefix`、`routeSeconds`（0 表示撤回该更具体路由）与可选 `preference`（high/medium/low，默认 medium），有效期上限同其他期限。本机示例只构造这类合成摘要，不发送真实报文。
- 只在来件中逐条核对采集端的端口、站点与类别权限。批次中出现无法授权或重复编号的条目时，会整体拒收。格式与来源符合归档合同但违反现行首跳政策的观察，仍保留为异常证据。相同输入反复提交不会追加历史。同批中可收录在不同政策期采集的观察，各自按实际采集生效时刻归档。

## 核验与处置

- `status` 根据 `scope` 核验网段，`region` 汇总场站或全域。可提供 `reference` 和 `knownAt`，区分采集时刻与系统何时知道。默认只使用参考时间已经收到的证据。需有当前健康心跳、获准的默认路由、必需前缀和对应邻居才能报告 ready。明确异常为 blocked，采集条件无法确认时为 unobserved，仍缺必要运行证据时为 incomplete。路由器零有效期仅撤回该默认路由；有单独期限的前缀到期前仍可保留。前缀优选和可用期分开。对同一目标在同刻互相矛盾的采集，保留冲突并等待更新，不能按入库先后选一个。`status` 响应额外携带 `purposes`、`purposeSummary`、`routeClaims` 与 `purposeFindings`：网段 `state` 仍只代表普通默认出口与既有首跳义务，专用路由用途的结论单独给出，因此专用路径失去依据时普通查询仍可显示 ready。
- `purposes`（别名 `routes`、`route-status`、`purpose`）按 `scope` 核对每个登记用途的合成 RIO 摘要。用途状态区分四种：`confirmed` 表示每个登记目的地都有获准发布者发来的当前有效、完全符合登记范围的更具体路由依据；`default_only` 表示没有任何专用 RIO 依据，只能看见普通默认路由；`pending`（待核）表示专用路由曾有依据但已被零有效期撤回、到期、证据失新或出现不合政策的现行声明；`conflict` 表示同刻互相矛盾的摘要，等待更新。响应中的 `claims` 逐条列出最新 RIO 声明及其 `policy`（conformant/unauthorized）、生命周期状态、原因、精确匹配用途与 `overlaps` 重叠关系；不合政策的更具体声明同时产生 `purpose_route_unauthorized` 发现。候选范围重叠时只对“精确登记目的地 + 获准发布者 + 当前有效”的组合出具依据；未获准或超范围的声明只形成自己的发现，不会把相邻用途已确认的结论改成待核。专用路由撤回后用途进入待核而网段普通就绪不受影响；恢复必须有相应目的地在事件登记以后采集的新合格证据。
- `timeline` 使用 `scope`、`start`、`end` 查询历史。它按当时已经收录的材料与各期限变化划分状态。`horizon` 查询已知观察能支持网段到什么时间，`district-horizon` 对各网段按最早缺口排序。两者以当前无更多来件为假设，使用 `end` 和可选 `start`。已批准的政策生效后需要新证据，预估不会自动为新政策担保。
- `inventory` 查场站登记清单（含各网段 `purposes` 用途登记），`ports` 查某个交换口的设备许可、采集端和运行状态。`observation` 按 `id` 查一条证据。`evidence` 按 `scope`、`from`、`to` 查询采集时间区间，可按 `kind`（含 `route-summary`/`rio`）、`policy` 或 `collector` 筛选。分页沿用响应中的 `reference` 并把 `next` 传为 `after`。`reasoning` 给出当前或历史状态实际引用了哪些来件和所承担的用途（含 `purpose:*` 与 `rio:*` 角色）。
- `proposal` 使用 `id`、`operator`、`expectedPolicy` 与完整 `candidate` 预览政策影响。另一位操作员使用 `review`，提交 `id`、`operator`、`decision`（approve 或 reject）及预览 `digest`。政策不能追溯生效。影响被新来件改变时，旧批准不成立。预览仅用于比较，正式新政策需要重新取证。
- `incident` 使用 `id`、`scope`、异常的 `code`、`key`、`owner` 和 `operator` 登记实际发现（`code`/`key` 可取 `purpose_route_pending:<用途>`、`purpose_route_unauthorized:<前缀>` 等用途发现）。`incident-resolve` 使用 `id`、`operator`、`decision`（recovered 或 closed）与 `note`。确认恢复要求网段现行就绪并有登记以后采集的业务证据；用途类事件还要求对应用途重新 `confirmed`，且恢复证据中包含事件登记以后为相应目的地采集的新合格 RIO 摘要。closed 只记录办结理由。`proposal-status` 和 `incident-status` 按编号查询。
- `audit` 支持 `kind`、`after`、`limit` 与独立保存的 `anchor`。锚点包含 `sequence` 和 `digest`。`verify` 使用原始办理重放比对事件和物化数据，可带锚点检验日志是否被截短或改写。
