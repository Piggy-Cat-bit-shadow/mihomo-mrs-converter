# mihomo-mrs-converter

把一份规则源文件 `config/rules.yaml` 编译成多个客户端可用的规则片段：

- Mihomo（含使用 Mihomo 内核的客户端）：`rule-providers` + `rules` + `sub-rules`，部分规则集使用 MRS
- Egern：`rules` 片段和远程 `rule_set`
- Loon：`[Remote Rule]` 和 `[Rule]` 片段
- Sing-box：route rules 和 `rule_set`
- DNS：Mihomo / Egern / Sing-box 的域名规则

它只处理“规则层”，**不生成完整客户端配置**。`proxies`、`proxy-groups`、TUN、listener、完整 DNS 配置仍需放在你自己的配置里。它支持的也只是 Mihomo 分流语法的一个子集，具体清单见[支持的语法范围](#支持的语法范围)。

## 这个项目解决什么

- 把大量 `RULE-SET` 按语义段组织起来，而不是手工维护一长串规则。
- 同一条规则只写一次，自动生成 Mihomo、Egern、Loon、Sing-box 和 DNS 需要的不同格式。
- 段顺序就是最终路由顺序；段名、产物文件名和客户端 tag 由规则内容确定。
- 构建前做静态检查，构建后做产物审计；生产审计会用同一份输入重建并逐字节比较。

它不负责：

- 维护代理节点或策略组。
- 生成完整配置模板。
- 把任意 Mihomo 规则无损转换成所有客户端。无法跨客户端表达的规则默认会被拒绝，而不是静默丢弃。

`allowed-unsupported` 只允许 Egern 或 Loon 通过各自名单跳过它确实无法转换的源 matcher；只有该客户端自己的 allowlist 列出对应类型时才允许跳过，输入 DSL 的结构性错误始终会使构建失败。`classical` 条目的字段或修饰符若被某客户端判为不可转换，也可能在该客户端的 allowlist 中按类型跳过。`PROCESS-NAME`、`DOMAIN-REGEX`、`DOMAIN-WILDCARD` 不能写成顶层普通规则；放进 `classical` 源后，支持它们的客户端照常导出（Egern 可转换 regex/wildcard，Loon 无法转换并会按 allowlist 跳过）。跳过意味着该客户端的规则会少于源。

## 快速开始

需要 Python 3.12、[mihomo](https://github.com/MetaCubeX/mihomo) 和 [sing-box](https://github.com/SagerNet/sing-box) 可执行文件。

```powershell
python -m pip install -r requirements.txt

python -m converter config/rules.yaml `
  --export-config config/export.yaml `
  --base-url https://raw.githubusercontent.com/<owner>/<repo>/main `
  --mihomo ./.tools/mihomo.exe `
  --sing-box ./.tools/sing-box.exe `
  --dist ./dist
```

`--base-url` 是客户端可访问的发布根地址；Mihomo 的 `rule-providers.url` 以及 Egern、Loon、Sing-box 的远程资源 URL 都会在它后面追加 `/dist/...`。自建用户需要把 `dist/` 发布到这个地址下。

本地静态检查（不联网、不调用二进制）：

```powershell
python -m converter.preflight config/rules.yaml --export-config config/export.yaml
```

构建产物审计：

```powershell
python -m converter.audit dist --mihomo ./.tools/mihomo.exe --sing-box ./.tools/sing-box.exe
```

生产审计（需要与构建配套的 `.state/`、provider 缓存；输入含 ASN 时还需要 GeoLite2 缓存）：

```powershell
python -m converter.production_audit dist `
  --export-config config/export.yaml `
  --mihomo ./.tools/mihomo.exe `
  --sing-box ./.tools/sing-box.exe
```

## 输入格式

从仓库根目录修改 [`config/rules.yaml`](config/rules.yaml)。项目自有的源规则可以放在 `sources/`，但它们仍要通过 HTTP(S) URL 声明为 provider；构建不会直接读取本地文件。

### `rule-providers`

和 Mihomo 的 `rule-providers` 基本一致，但本项目只接受远程 YAML/text 源：

```yaml
rule-providers:
  Lan:
    type: http
    behavior: classical
    format: yaml
    url: https://example.com/Lan.yaml
    path: ./ruleset/Lan.yaml
    interval: 172800
```

支持的字段：

| 字段 | 必填 | 说明 |
| --- | --- | --- |
| `type` | 是 | 固定为 `http` |
| `behavior` | 是 | `domain`、`ipcidr` 或 `classical` |
| `format` | 否 | `yaml`（默认）或 `text`；远程 MRS 输入不支持 |
| `url` | 是 | 规则源地址，必须是 HTTP(S) |
| `path` | 否 | 客户端本地缓存路径；生成的 Mihomo 片段会按产物名重建为 `./ruleset/<产物名>.<扩展名>` |
| `interval` | 否 | 客户端更新间隔 |
| `proxy` | 否 | 客户端更新时使用的代理 |
| `size-limit` | 否 | 下载大小限制 |
| `header` | 否 | 构建时下载源使用的额外请求头 |

`behavior` 决定内容如何解析：

- `domain`：纯域名列表
- `ipcidr`：主要是纯 CIDR 列表；也接受由唯一一条 `# IP-ASN: N` 注释标明数量的纯数字 ASN 条目，解析时按注释校验数量并转为 `IP-ASN`；Sing-box 导出时用 GeoLite2 展开为 CIDR
- `classical`：Mihomo 风格规则列表（`DOMAIN`、`IP-CIDR` 等）

YAML 源可以是列表，也可以是带 `payload` 或 `rules` 列表的映射；text 源每行一条。规则只能引用这里声明过的 provider；未声明会直接报错。

### `sub-rules`

只支持当前项目使用的简单形式：

```yaml
sub-rules:
  AI-Routing:
    - NETWORK,UDP,REJECT
    - MATCH,🤖 AI
```

约束：

- 引用形式是 `SUB-RULE,(RULE-SET,<provider>[,no-resolve]),<子规则名>`，只允许在 `segment` 内包一层 `RULE-SET`。
- 每个子规则由零条或多条 `NETWORK,TCP/UDP,<policy>` 和一条末尾 `MATCH,<policy>` 组成；被 `segment` 引用时至少要有一条 `NETWORK`。
- 被 `segment` 引用时，同一协议不能声明不同 policy；每个子规则都必须以 `MATCH` 结尾。
- 不支持 `AND`/`OR`/`NOT` 表达式、继续嵌套 `SUB-RULE`，或在子规则里引用 `RULE-SET`。

### `rules`

`rules` 是有序列表，包含两类内容：

1. 普通规则
2. `segment` 块

普通规则必须放在所有 `segment` 块之前，唯一例外是最后一条 `MATCH`。

#### 普通规则

支持的 kind：

- `DOMAIN`
- `DOMAIN-SUFFIX`
- `DOMAIN-KEYWORD`
- `IP-CIDR`
- `IP-CIDR6`
- `NETWORK`

示例：

```yaml
rules:
  - DOMAIN,probe.example,DIRECT
  - DOMAIN-SUFFIX,example.com,🌍 国外流量
  - IP-CIDR,192.0.2.0/24,DIRECT,no-resolve
  - NETWORK,UDP,DIRECT
```

注意：

- `DOMAIN` / `DOMAIN-SUFFIX` / `DOMAIN-KEYWORD` 必须恰好是 `<kind>,<value>,<policy>`。
- `IP-CIDR` 只能是 IPv4，`IP-CIDR6` 只能是 IPv6；CIDR 必须写成 `地址/前缀`，前缀不能有前导零。
- `IP-CIDR` / `IP-CIDR6` 可写 `no-resolve`，构建会为目标 IP 匹配规范化该修饰符。
- `NETWORK` 只支持 `TCP` / `UDP`。
- policy、value 中不能有逗号、双引号或控制字符；IP 规则的 policy 不能是 `src` / `no-resolve`。
- 顶层普通规则仅允许上列六种类型。`GEOIP`、`USER-AGENT` 等可写入 `classical` 源。只有 Egern 和 Loon 可以按各自的 allowlist 跳过无法转换的条目。引用含 `GEOIP` 或 `USER-AGENT` 的规则集会使 Sing-box 导出失败。

#### `segment` 块

一个段就是一组共享同一 policy/wrapper 的 `RULE-SET` / `SUB-RULE` 引用：

```yaml
rules:
  - segment:
      role: direct
      rules:
        - RULE-SET,Lan,DIRECT
        - RULE-SET,private,DIRECT
  - segment:
      role: global
      rules:
        - RULE-SET,Steam,🌍 国外流量
        - RULE-SET,me-foreign,🌍 国外流量
  - MATCH,🌍 国外流量
```

字段：

| 字段 | 必填 | 说明 |
| --- | --- | --- |
| `role` | 是 | `direct`、`china`、`global`、`ai`、`reject` |
| `rules` | 是 | 非空的 `RULE-SET` / `SUB-RULE` 引用列表 |
| `name` | 否 | 显式段名；不写时自动派生 |
| `label` | 否 | 备注字段，不参与路由和产物命名 |
| `reject-mode` | 仅 reject | `reject` 或 `drop` |

`role` 只决定默认段名后缀和 DNS 分组；实际路由动作由块内规则的 policy 决定。`role: reject` 是例外：它的 policy 必须与 `reject-mode` 对应，`SUB-RULE` 形式则校验子规则末尾 `MATCH` 的 policy。

约束：

- 块内所有成员的 policy 和 wrapper 必须一致。
- `RULE-SET` / `SUB-RULE` 只能出现在块内；块外出现会直接报错。
- 两个相邻块即使 policy 相同也保持独立，不会被合并。
- 块在 `rules` 中的先后就是最终路由顺序。
- `role: reject` 必须写 `reject-mode`。`RULE-SET` 形式约束块 policy 为 `REJECT`（`reject`）或 `REJECT-DROP`（`drop`）；`SUB-RULE` 形式约束子规则末尾 `MATCH` 的 policy。
- 其它 role 上写 `reject-mode` 会给出 warning 并忽略。

#### 段名

不写 `name` 时：

```text
<段内第一条引用的 provider key>-<Role 后缀>
```

首条引用即使是 `SUB-RULE`，也取其中 `RULE-SET` 的 provider key。

后缀映射：

| role | 后缀 |
| --- | --- |
| `direct` | `Direct` |
| `china` | `China` |
| `global` | `Global` |
| `ai` | `AI` |
| `reject` | `Reject` |

例如：

- `Lan-Direct`
- `ChinaMax-domain-China`
- `Steam-Global`
- `me-pure-AI`
- `GoogleEarth-Global`

段名用于产物文件名、URL 和客户端 tag。改显式 `name` 只改这些标签；替换段首 provider 会更换规则来源，可能改变该段实际匹配范围，未写 `name` 时默认段名也会随之改变。块本身仍是独立的段身份。

段名必须：

- 非空、大小写不敏感地唯一；
- 只包含 ASCII 字母、数字、`.`、`_`、`-`，且不能以 `.` 结尾；
- 不能是 Windows 保留设备名（`CON`、`NUL`、`COM1` 等）；
- 不超过 230 个字符；
- 不能与另一个段通过 `SUB-RULE` 派生出的 Loon 条件资源名（`<段名>-udp` / `<段名>-tcp`）冲突。

#### 终止 `MATCH`

`rules` 必须恰好有一条 `MATCH`，并且必须是最后一条：

```yaml
- MATCH,🌍 国外流量
```

`MATCH` 的 policy 可以包含空格、撇号、emoji 和括号，但不能包含逗号、双引号、控制字符，也不能用一对单引号包起来。

### 最小可构建示例

下面是一个满足默认 DNS 分组（`direct`+`china`、`ai`+`global`）的最小示例；实际生产配置见 [`config/rules.yaml`](config/rules.yaml)。

```yaml
sub-rules:
  AI-Routing:
    - NETWORK,UDP,REJECT
    - MATCH,🤖 AI

rule-providers:
  Lan:
    type: http
    behavior: classical
    format: yaml
    url: https://raw.githubusercontent.com/blackmatrix7/ios_rule_script/master/rule/Clash/Lan/Lan_No_Resolve.yaml
  Steam:
    type: http
    behavior: classical
    format: yaml
    url: https://raw.githubusercontent.com/blackmatrix7/ios_rule_script/master/rule/Clash/Steam/Steam.yaml
  me-pure:
    type: http
    behavior: classical
    format: yaml
    url: https://raw.githubusercontent.com/Piggy-Cat-bit-shadow/mihomo-mrs-converter/main/sources/me-pure.yaml
  ChinaMax-domain:
    type: http
    behavior: domain
    format: yaml
    url: https://raw.githubusercontent.com/blackmatrix7/ios_rule_script/master/rule/Clash/ChinaMax/ChinaMax_Domain.yaml
  ChinaMax-ip:
    type: http
    behavior: ipcidr
    format: yaml
    url: https://raw.githubusercontent.com/blackmatrix7/ios_rule_script/master/rule/Clash/ChinaMax/ChinaMax_IP.yaml

rules:
  - segment:
      role: direct
      rules:
        - RULE-SET,Lan,DIRECT
  - segment:
      role: global
      rules:
        - RULE-SET,Steam,🌍 国外流量
  - segment:
      role: ai
      rules:
        - SUB-RULE,(RULE-SET,me-pure),AI-Routing
  - segment:
      role: china
      rules:
        - RULE-SET,ChinaMax-domain,DIRECT
        - RULE-SET,ChinaMax-ip,DIRECT,no-resolve
  - MATCH,🌍 国外流量
```

> 这个示例沿用仓库的 `config/export.yaml`。`me-pure` 里的 `DOMAIN-WILDCARD` 在 Loon 中会被跳过，在 Egern 中会写入 `domain_wildcard_set`；`ChinaMax-ip` 中的 ASN 会由 Sing-box 用 GeoLite2 展开为 CIDR，首次构建会下载对应 CSV。

## 支持的语法范围

先说结论：**不是支持全部 Mihomo 分流语法**。输入 DSL 在解析时校验；`classical` provider 的内容由各导出器分别处理。只有 Egern、Loon 可以通过各自的 `allowed-unsupported` 跳过无法转换的 matcher；结构错误、未列入 allowlist 的不支持项仍会使构建失败。Mihomo 导出器会保留规则，最终由 Mihomo 客户端解析。

### 输入结构

支持：

- `rule-providers`：HTTP(S) 源，`behavior` 为 `domain`、`ipcidr`、`classical`，`format` 为 `yaml` 或 `text`。
- `sub-rules`：每个子规则由零条或多条 `NETWORK` 和一条末尾 `MATCH` 组成；被引用时至少一条 `NETWORK`。
- `rules`：普通规则、`segment` 块，且整个列表恰好一条末尾 `MATCH`。
- `segment.rules`：直接 `RULE-SET,<provider>,<policy>[,no-resolve]`，或 `SUB-RULE,(RULE-SET,<provider>[,no-resolve]),<sub-rule>`。

不支持：

- 顶层直接写 `RULE-SET` / `SUB-RULE`；它们必须放在 `segment` 块内。
- 顶层普通规则中的 `GEOIP`、`DOMAIN-REGEX`、`DOMAIN-WILDCARD`、`PROCESS-NAME`、`PROCESS-PATH`、`PROCESS-PATH-REGEX`、`SRC-IP-CIDR`、`SRC-IP-ASN`、`SRC-PORT`、`DST-PORT`、`USER-AGENT`、`IP-ASN`、`GEOSITE` 等；顶层只允许 `DOMAIN`、`DOMAIN-SUFFIX`、`DOMAIN-KEYWORD`、`IP-CIDR`、`IP-CIDR6`、`NETWORK`。classical 源不受这六种限制，按下方矩阵处理。
- `AND`、`OR`、`NOT`、嵌套 `RULE-SET`、任意多层括号表达式、`SUB-RULE` 套 `SUB-RULE`。
- `sub-rules` 中引用 `RULE-SET` 或其它 matcher；子规则只能是零条或多条 `NETWORK` 加末尾 `MATCH`。
- 顶层 `rules` 和每个子规则列表都必须各恰好有一条末尾 `MATCH`；多个 `MATCH`、非末尾 `MATCH`、`MATCH` 后还有规则都不允许。
- 直接下载 MRS 作为 provider 源；源必须是 YAML/text。
- 用 `--complete-config` 刷新非 Mihomo 的完整配置。

### classical provider 支持矩阵

Mihomo 会把无额外字段的 `DOMAIN`、`DOMAIN-SUFFIX`、`IP-CIDR` 和 `IP-CIDR6` 条目归入 `domain` 或 `ipcidr`；仍归类为 `classical` 的条目按原文输出，实际支持由 Mihomo 客户端版本和配置决定，不是“转换成功”的保证。图例：✅ 支持；⚠️ 仅在该客户端的 `allowed-unsupported` 允许时跳过，否则构建失败；❌ 不支持，遇到即失败。

| matcher | Mihomo | Egern | Loon | Sing-box |
| --- | --- | --- | --- | --- |
| `DOMAIN` / `DOMAIN-SUFFIX` / `DOMAIN-KEYWORD` | ✅ | ✅ | ✅ | ✅ |
| `DOMAIN-REGEX` | ✅ | ✅ | ⚠️ | ✅ |
| `DOMAIN-WILDCARD` | ✅ | ✅ | ⚠️ | ✅ |
| `IP-CIDR` / `IP-CIDR6` | ✅ | ✅ | ✅ | ✅ |
| `GEOIP` | ✅ | ✅ | ✅ | ❌ |
| `IP-ASN` | ✅ | ✅ | ✅ | ✅（用 GeoLite2 展开） |
| `SRC-IP-CIDR` / `SRC-IP-ASN` | ✅ | ⚠️ | ⚠️ | ✅（ASN 用 GeoLite2 展开） |
| `NETWORK,TCP/UDP` | ✅ | ✅ | ✅ | ✅ |
| `PROCESS-NAME` / `PROCESS-PATH` / `PROCESS-PATH-REGEX` | ✅ | ⚠️ | ⚠️ | ✅ |
| `DST-PORT` | ✅ | ✅ | ✅ | ✅ |
| `SRC-PORT` | ✅ | ⚠️ | ✅ | ✅ |
| `USER-AGENT` | ✅ | ⚠️ | ✅ | ❌ |

⚠️ 表示“可通过 allowlist 跳过”，不表示当前 `config/export.yaml` 已经允许。现有 Egern/Loon allowlist 列有 `PROCESS-NAME`、`DOMAIN-REGEX`、`DOMAIN-WILDCARD`；没有列 `PROCESS-PATH` / `PROCESS-PATH-REGEX`，这两类默认会失败。`SRC-IP-CIDR` / `SRC-IP-ASN` / `SRC-PORT` / `USER-AGENT` 也不在当前 allowlist 中；`USER-AGENT` 在 Sing-box 列仍是不支持，加入 allowlist 也不能绕过。

同一次构建会导出四端；即使把规则拆到单独段，仍会送往四个导出器。Sing-box 遇到 `GEOIP` / `USER-AGENT` 会直接失败；Egern 若整段被跳过后没有可转换规则，引用该段仍会失败。因此跨端共享的段应优先使用表里全 ✅ 的类型。

## 输出

构建后 `dist/` 大致是：

```text
dist/
├── domain/       # domain MRS
├── ipcidr/       # IP-CIDR MRS
├── classical/    # 无法直接归入 domain/ipcidr 的规则
├── egern/        # Egern 远程规则集
├── loon/         # Loon 规则资源
├── singbox/      # Sing-box SRS
├── dns/          # DNS 分组规则
└── generated/
    ├── mihomo-rules.yaml
    ├── egern-rules.yaml
    ├── loon-rules.conf
    └── singbox-rules.json
```

`dist/generated/` 下的文件是**片段**：

- `mihomo-rules.yaml`：`rule-providers`、`rules`、`sub-rules`
- `egern-rules.yaml`：`rules` 片段，引用 `dist/egern/*.yaml`
- `loon-rules.conf`：`[Remote Rule]` 和 `[Rule]` 片段
- `singbox-rules.json`：`route.rule_set` 和 `route.rules` 片段；走出站的终止 `MATCH` 写入 `route.final`，`REJECT` / `REJECT-DROP` 会生成 `route.rules` 末尾的拒绝动作

使用时把对应片段合并到自己的完整配置。例如 Mihomo 需要把 `rule-providers`、`rules`、`sub-rules` 合并进主配置；Loon 需要同时接入 `[Remote Rule]` 和 `[Rule]`，并确保 policy/出站名与主配置一致；DNS 产物需要在该客户端的 DNS 配置中引用。Egern 和 Sing-box 的 policy 名称差异可在 `config/export.yaml` 的 `policy-map` 中映射。

### 产物命名

Mihomo 只在同一段、同一规范化 behavior 内尝试合并。元数据兼容时，即使只有一个 provider，也使用 `<段名>-<类型>`；元数据冲突时，拆开的 provider 沿用各自规范化后的名称。合并与拆分的 provider 候选名称发生大小写不敏感的冲突时，均从 `-part-02` 起追加后缀。

只有该段实际包含对应类型时才生成：

```text
<段名>-domain
<段名>-classical
<段名>-ip
```

例如 `Lan-Direct-domain.mrs`、`Lan-Direct-classical.yaml`、`Lan-Direct-ip.mrs`。

同一段内的 provider 会尽量合并：

- `interval` 取最小值；
- `proxy`、`size-limit` 不兼容时会拆分；
- 拆分后的 provider 名称冲突时才追加 `-part-NN`。

段名同时是 Egern、Loon、Sing-box 的资源标识（tag / 文件名），不只是 Mihomo 的产物名。

仅当该 `SUB-RULE` 段在 Loon 有可转换条目时，才会按实际声明的协议生成条件资源：

```text
<段名>-udp.lsr
<段名>-tcp.lsr
```

### DNS 分组

`config/export.yaml` 的 `dns.groups` 决定 DNS 产物：

```yaml
dns:
  groups:
    China:
      roles: [direct, china]
    Global:
      roles: [ai, global]
```

每个组会生成：

- `dns/mihomo/<group>-domain.mrs`
- `dns/mihomo/<group>-classical.yaml`
- `dns/egern/<group>.yaml`
- `dns/singbox/<group>-domain.srs`

组名大小写不敏感地唯一；每个 role 只能分配给一个 DNS 组。每组列出的所有 role 都必须有对应段，且组内必须有可导出的域名规则；缺少任一配置 role 或组为空都会使构建失败。

## 完整配置刷新

如果有一份完整的 **Mihomo** 配置，可以让构建同时刷新其中的 `rule-providers`、`rules`、`sub-rules` 片段；其它客户端的完整配置不使用这个入口。

```powershell
python -m converter config/rules.yaml `
  --export-config config/export.yaml `
  --base-url ... `
  --complete-config ./my-config.yaml `
  --mihomo ... --sing-box ...
```

刷新替换受管 `rule-providers` 和连续的受管 `rules` 引用（含 `SUB-RULE` 包裹的引用），并校验完整配置中已有的受管普通规则和 `sub-rules` 定义，然后记录 `managed-baseline`。生成侧普通规则必须在完整配置中按规范化顺序出现；受管子规则定义必须逐项匹配。完整配置里的顶层 `MATCH` 由用户管理，不会被认领。

成功后写入：

```yaml
managed-baseline:
  version: 1
  rules:
    - DOMAIN,example.com,DIRECT
  sub_rules:
    AI-Routing:
      - NETWORK,UDP,REJECT
      - MATCH,🤖 AI
```

- 受管普通规则或子规则发生变化时，刷新会报错并要求重建完整配置，避免“产物已更新、客户端仍是旧路由”。
- 校验按规范化后的顺序进行；受管普通规则须按序出现在完整配置中，受管子规则定义须逐项匹配。普通规则基线非空时，允许在其间穿插用户自管规则。
- 用户自行添加的普通规则不会被认领；自管 `MATCH` 不进入基线。
- 基线为空但完整配置里存在非 `MATCH` 普通规则时，刷新也会拒绝。
- 已有有效 state 但缺少基线：必须显式传 `--bootstrap-managed` 补录；迁移前确认完整配置与同代 state 对应。
- 没有 state：无论是否已有 `managed-baseline`，都必须传 `--bootstrap-managed`；完整配置的整个 `rule-providers` 映射须与生成结果一致（键顺序不限），连续受管引用须按顺序语义一致。
- 无法确认归属时，直接重建完整配置。
- `--complete-output` 可以把刷新结果写到另一个文件；不写时原地更新。

## no-resolve

项目采用 no-active-resolve 思路：尽量保留 domain，避免客户端因为提前解析 IP 触发 DNS。

- Mihomo：为目标 IP 规则，以及包含目标 IP 匹配的 Rule Set 引用添加 `no-resolve`；纯域名 Rule Set 引用上的该修饰符会被清除
- Egern：含目标 IP 的 Rule Set 使用 `no_resolve: true`
- Loon：目标 IP 规则使用 `,no-resolve`
- Sing-box：不生成主动 `resolve` 的路由动作

## 设计约束

- 输入是**规则配置**，不是完整客户端配置。
- 不是所有 Mihomo 规则都能跨客户端表达；不支持的普通规则、嵌套 `SUB-RULE`、复杂逻辑表达式会被拒绝。
- 不承诺保留手写注释、字段顺序或客户端私有扩展。
- 不支持直接下载 MRS 作为源；源必须是 YAML/text。
- 产物由 CI 生成并提交；不要手工修改 `dist/` 或 `.state/`。

## 项目结构

```text
converter/
├── segments.py          # segment 语法、块边界、名字和跨端约束
├── providers.py         # provider 下载、类型化
├── payload.py           # domain / CIDR / classical 解析
├── optimize.py          # 整理段内规则集内容、去重、产物命名
├── views.py             # segment / DNS 共享视图
├── exporters/           # Mihomo、Egern、Loon、Sing-box、DNS
├── pipeline.py          # 构建编排和发布
├── state.py             # 构建状态与完整配置刷新
├── spec.py              # 输入 schema
├── preflight.py         # 静态预检
├── audit.py             # 产物审计
└── production_audit.py  # 生产重建审计
config/
├── rules.yaml           # 主输入
├── export.yaml          # 客户端策略映射、DNS、allowlist
sources/                 # 项目自有的源规则
dist/                    # 生成产物（CI 提交）
.state/                  # 构建状态（CI 提交）
```

构建流程：

```text
rules.yaml
  → 解析 provider / sub-rules / segment 块
  → 下载并类型化 provider
  → 整理段内规则集内容、去重、生成产物身份
  → 生成四端 route 与 DNS 视图
  → 写 dist/、.state/，可选刷新完整配置
```

## 开发

```powershell
python -m pip install -r requirements-test.txt
python -m pytest tests -q
python -m ruff check converter tests scripts --select F,E9
python -m mypy --ignore-missing-imports --disable-error-code import-untyped --follow-imports=silent converter
```

CI 在 `.github/workflows/build.yml` 中依次执行 preflight、构建、产物审计、生产审计；`main` 是唯一长期分支，构建产物直接提交在 `dist/` 和 `.state/`。
