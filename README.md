# mihomo-mrs-converter

一个整理 Mihomo / Clash 规则配置，并为多个客户端生成规则文件和规则片段的工具。

支持的输出包括：

- Mihomo / Clash
- Egern
- Loon
- Sing-box
- DNS 分流规则

## 输入

主要输入文件是 [`config/rules.yaml`](config/rules.yaml)，处理以下字段：

```yaml
rule-providers:
  ...
rules:
  ...
sub-rules:
  ...
```

它处理的是配置中的规则部分，不是完整的代理客户端配置。`proxies`、`proxy-groups`、TUN、listener、完整 DNS 配置等内容不属于本项目的输入或输出范围。

## 规则合并

项目只会合并相邻、分流逻辑相同且语义兼容的 `RULE-SET`。

例如下面的规则位置连续、policy 相同，因此可以整理到同一个逻辑 segment：

```text
RULE-SET,A,🌍 国外流量
RULE-SET,B,🌍 国外流量
RULE-SET,C,🌍 国外流量
```

如果中间出现其他规则，则不会跨过去继续合并：

```text
RULE-SET,A,🌍 国外流量
NETWORK,UDP,REJECT
RULE-SET,B,🌍 国外流量
```

不同 policy、不同 wrapper 或其他不兼容的规则不会被强行合并。`domain` 和 `ipcidr` 规则会做安全去重，只删除明确冗余的内容，例如完全重复项、已被父 domain suffix 覆盖的子项，以及已被父 CIDR 覆盖的子网段。项目不是按 policy 对全局规则进行合并。

每个段在 `config/rules.yaml` 的 `rules` 列表里显式声明为一个 `segment` 块。段身份就是块本身，不再通过“连续规则 + anchor 命中”推断：

```yaml
rules:
- segment:
    role: direct
    rules:
    - RULE-SET,Lan,DIRECT
    - RULE-SET,private,DIRECT
- segment:
    role: china
    rules:
    - RULE-SET,ChinaMax-domain,DIRECT
    - RULE-SET,ChinaMax-classical,DIRECT,no-resolve
- segment:
    role: reject
    reject-mode: reject
    rules:
    - RULE-SET,BlockHttpDNS,REJECT
- MATCH,🌍 国外流量
```

- `role` 必填；`role: reject` 必须显式写 `reject-mode: reject` 或 `drop`。其他 role 上出现 `reject-mode` 会被忽略并给出 `warning`。
- `name` 可选。不写时按 **`<段内第一条 RULE-SET 的 provider key>-<Role>`** 派生，例如 `Lan-Direct`、`ChinaMax-domain-China`、`Steam-Global`、`me-pure-AI`、`GoogleEarth-Global`。这个名字只用于产物文件名、URL 和客户端 tag；改 `name` 或更换段首规则集只会改这些标签，不会改变段身份、role 或路由。段名重复、含非法字符会直接报错并指出位置。
- 块内规则必须全部是 `RULE-SET` / `SUB-RULE` 引用，且 policy/wrapper 必须一致；普通规则（`MATCH`、`DOMAIN`、`NETWORK` 等）放在块外。块外出现 `RULE-SET` 会直接报错，不会被静默并入相邻段。
- 两个块即使相邻且 policy 相同也保持独立边界，不会被合并；搬动整块、增删块内规则不会影响其他段。
- 错误信息定位到具体的 `rules` 序号和块，例如 `rules[3]: segment.rules[1] references undefined provider 'X'`。
- 生成的 Mihomo route 顺序、Egern/Loon/Sing-box 的 tag 顺序都由块在 `rules` 里的先后决定；生产审计用同一份输入、同一组二进制和 base URL 重建到临时目录，并逐字节比较四端生成的 route 文件，任何段顺序、条件分支、plain rule 或 MATCH 改动都会被发现。

多客户端导出策略位于 [`config/export.yaml`](config/export.yaml)：其中包含客户端 policy 映射、允许降级处理的 matcher 类型，以及 DNS role 分组。未列入 allowlist 的 matcher 和任何结构性跳过都会使 Egern/Loon 构建失败，避免生成静默缺规则的生产文件。

## 完整配置刷新

`--complete-config` 只同步转换器拥有的 provider 与 RULE-SET 块；完整配置里的普通规则、终结 `MATCH` 和子规则默认属于用户。刷新成功后会在完整配置写入 `managed-baseline`，记录上次同步的受管普通规则和子规则。

- 源里的受管普通规则或子规则发生变化时，刷新会报错并要求重建完整配置，避免“产物已更新、客户端仍是旧路由”。
- 校验按规范化后的规则顺序进行；换序、增删、只改空格但语义变化都会被发现。
- 用户自行添加或修改的普通规则不会被认领；自管 `MATCH` 保持原样。
- 没有 `managed-baseline` 且已有旧 state 时默认拒绝；首次迁移需显式 `--bootstrap-managed`，迁移前请确认完整配置与同代 state 对应。无法确认时直接重建完整配置。
- 路径碰撞按 Windows 语义判断：保留盘符/UNC/根路径类型，归一化 `..`、重复分隔符、尾点空格，拒绝 NTFS ADS（`::$DATA`），大小写按 Windows ordinal 规则近似处理。

## 输出

`main` 是本仓库唯一的长期分支，源码、配置、测试、生成物和正式构建状态都在其中：

```text
main/
├── source code
├── config
├── tests
├── scripts
├── dist        # generated production rules
└── .state      # managed build state
```

GitHub Actions 会在源码或配置变化后自动生成并提交 `dist/` 与 `.state/`。公开订阅 URL 使用 `/main/dist/...`；本仓库不再使用 `rules` 分支。

生成目录结构保持稳定：

```text
dist/
├── domain/       # domain MRS
├── ipcidr/        # IP-CIDR MRS
├── classical/     # 不能直接归入 domain/ipcidr 的规则
├── egern/         # Egern Rule Set 文件
├── loon/          # Loon 规则资源
├── singbox/       # Sing-box SRS
├── dns/           # Mihomo、Egern、Sing-box 的 DNS 规则
└── generated/
    ├── mihomo-rules.yaml
    ├── egern-rules.yaml
    ├── loon-rules.conf
    └── singbox-rules.json
```

`dist/generated/` 下的四个文件都是规则片段或路由片段，不是完整客户端配置：

- `mihomo-rules.yaml`：Mihomo / Clash 规则片段
- `egern-rules.yaml`：Egern 规则片段
- `loon-rules.conf`：Loon 规则片段
- `singbox-rules.json`：Sing-box 路由规则片段

使用时仍需把相应片段放入自己的完整配置中。

## SUB-RULE

项目能够识别当前项目使用的简单形式，例如：

```text
SUB-RULE,(RULE-SET,me-pure),AI-Routing
```

其中引用的 provider 会被正常统计和处理，即使它只出现在 `SUB-RULE` 中，也不会被误判为未使用。provider 合并或重命名后，`sub-rules` 中对应的 `RULE-SET` 引用会同步更新，Mihomo 输出会保留 `sub-rules` 结构。

Egern、Loon 和 Sing-box 也支持当前项目使用的部分简单 `SUB-RULE` 转换形式，但不声称支持所有 Mihomo `SUB-RULE` 语法。

## no-resolve

项目采用 no-active-resolve 思路：尽量保留原始 domain，让代理出口或后续链路负责目标解析，避免客户端因为 IP 规则提前触发 DNS。

对于 `IP-CIDR`、`IP-CIDR6`、`IP-ASN`、`GEOIP` 等目标 IP 类 matcher：

- Mihomo：对应的 Rule Set 或目标 IP 规则使用 `no-resolve`
- Egern：包含目标 IP 规则的 Rule Set 使用 `no_resolve: true`
- Loon：目标 IP 类规则使用 `,no-resolve`
- Sing-box：不生成主动 `resolve` 的路由动作

这些输出仍然是规则片段；项目不会生成完整的 Mihomo、Egern、Loon 或 Sing-box 客户端配置。

## 内部实现

构建按“解析一次、到处投影”组织，避免每个客户端重复解析同一批规则：

- `converter/segments.py`：唯一的 segment 解析/规划器。读取 `rules.yaml` 中显式的 `segment` 块，校验 role、成员 wrapper/policy、名称唯一性和 Loon 条件资源名冲突；构建、静态 preflight 和生产审计共用同一份解析，不再按连续规则或 anchor 推断身份。
- `converter/providers.py` + `converter/payload.py`：provider 下载与规范化，把每条规则解析成类型化 payload（domain 条目、CIDR 条目、classical 规则），后续阶段不再重新 split 字符串。
- `converter/optimize.py`：只在声明的块内合并 provider、按语义安全去重、生成 `<segment>-<behavior>` 身份，并改写规则引用；相邻同 policy 的块不会被合并。
- `converter/views.py`：按 segment 与 DNS group 生成共享视图（已去重），Mihomo / Egern / Loon / Sing-box / DNS 导出器只负责投影到各自格式。
- `converter/spec.py`、`validate.py`、`preflight.py`、`audit.py`、`production_audit.py`：`spec`/`preflight` 负责静态输入契约，`audit` 检查通用产物完整性与引用，`production_audit` 以同源重建对比发布 route；preflight 不导入构建管线。

其他确定性约定：

- YAML 读写优先使用 libyaml（`CSafeLoader`/`CSafeDumper`），含 emoji 等非 BMP 字符时回退到纯 Python dumper，保持既有字节表示。
- 所有生成的文本文件固定使用 LF，Windows 与 Linux 构建产生相同字节。
- 独立的 MRS / SRS 编译并行执行；每个产物有独立文件，顺序与内容不受线程数影响。

在本机（Windows，同一缓存与同一 mihomo/sing-box 二进制，交替运行取中位数）实测：热缓存下核心构建约 13–17s，冷缓存（首次下载）约 58s。显式块重构前后，各段 domain/ip MRS、classical YAML 与全部 DNS 产物逐字节一致；只有段名、产物路径、URL 与客户端 tag 按新命名规则改变。
