# secvec

`secvec`（`github.com/yaklang/secvec`）是一个**纯 Go 标准库实现、零外部依赖、高可解释**的安全载荷与 HTTP 流量向量化、攻击判别与轻量级机器学习库。

它不依赖任何外部推理框架（无 CGO、无 ONNX/Python 运行时依赖），专为安全场景（WAF、IDS/Suricata 联动、MITM 流量审计、蜜罐聚类分析、AI Agent 防护）设计：将任意参数 Payload、HTTP Request、HTTP Response 与双向流量编码为具备明确物理含义的 **`64` 维安全向量（`Vec64`）**，支持**串行判别链、CWE / MITRE ATT&CK 分类、纯 Go 模型训练与 `.svmodel` 导出重载、增量小样本学习以及无监督聚类打标**。

---

## 核心特性

- **绝对纯净零依赖**：`go.mod` 无任何第三方库（`go list -deps .` 仅含 Go 标准库），任意平台 `CGO_ENABLED=0` 直接编译。
- **双空间 64 维架构（`40 + 8 + 16` 可解释光谱）**：
  - **`PayloadVec (64d)`**：面向参数值与攻击载荷（含最多 2 层有界 URL/HTML/Unicode/内联注释/Log4j Lookup/Base64 规范化解码）。
  - **`FlowVec (64d)`**：面向完整或单边 HTTP Request / Response / 双向交互流量。
  - **可解释性**：前 `40` 维为 `[0, 1]` 白盒显式安全与形态指标（人类一眼可读），中间 `8` 维为灰盒语法/结构马尔可夫转移谱，后 `16` 维为字节/词元 N-gram 带符号随机投影（供未知 0-day 变体聚类与小样本检索）。
- **开箱即用预置分类器（总计仅 ~91 KB `go:embed`）**：
  - `DefaultPayloadModel()`：覆盖 **16 类主流攻击向量（直出 CWE + MITRE ATT&CK）+ 8 类正常数据形态锚点**（抑制 UUID/JWT/数字/自然语言误报）。
  - `DefaultRequestModel()` / `DefaultResponseModel()` / `DefaultTrafficModel()`：识别资产角色（登录/后台/批量导出/元数据探测）、响应泄露（报错堆栈/密钥 `.env` /目录列表/命令执行回显 `uid=0`）与攻击是否得手（`TfcExploitSucceeded`）。
- **具备完整学习与模型持久化能力**：
  - 支持纯 Go `Train()` 从零训练混合分类器（Fisher 判别特征加权 + Spherical K-Means++ 多原型中心 + 双层 MLP）；
  - 支持 `LearnIncremental()` 毫秒级增量学习新漏洞 Payload 家族；
  - 支持 `SaveFile()` / `LoadModel()` 导出与加载带 SHA-256 校验的 `.svmodel` 压缩模型文件（或可读 JSON）；
  - 支持 `ClusterAndTag()` 对未知野流量/蜜罐载荷自动分簇、提取中心代表样本（Medoids）并经 `PromoteCluster()` 一键转正为新检测类；
  - 支持 `Chain` 零协程派生的确定性串行多模型判别管线。

---

## 安装

```bash
go get github.com/yaklang/secvec
```

---

## 64 维向量白盒/灰盒/指纹拆解（`PayloadVec`）

`secvec` 保留原始可解释分值（`v[0..39] ∈ [0, 1]`），并在计算余弦相似度或聚类时通过 `v.Unit()` 做分块能量平衡归一化：

| 维度区间 | 维数 | 可读性 | 包含的具体指标 |
| --- | --- | --- | --- |
| **`d[0..7]`** | 8 维 | **白盒可读** | `numeric_purity`（纯数字度，混入引号等异类字符断崖衰减）、`alpha_ident_purity`（纯字母/标识符度）、`hash_like`（MD5/SHA/UUID 拟态）、`b64_jwt_like`（Base64/JWT 拟态）、`structured_data_like`（JSON/XML/KV 结构度）、`uri_path_like`（URL/路径度）、`natural_text_like`（中英文自然语言度）、`binary_ctrl_ratio`（二进制/控制符率） |
| **`d[8..15]`** | 8 维 | **白盒可读** | `payload_len_log`（长度对数）、`shannon_entropy`（全局熵）、`entropy_local_jump`（局部滑窗熵突变）、`symbol_richness`（去重特殊符号丰度）、`symbol_density`（符号总密度）、`case_flip_rate`（大小写高频翻转率）、`repeat_run_ratio`（溢出/目录穿越重复游程比）、`token_switch_rate`（语法词元切换密度） |
| **`d[16..23]`** | 8 维 | **白盒可读** | `url_encode_density`（URL 编码密度）、`nested_encode_depth`（多层嵌套编码深度）、`quote_imbalance`（引号密度与奇数未闭合强激活）、`bracket_nesting`（括号嵌套深度与失衡度）、`comment_null_signal`（注释与空字节截断）、`weird_whitespace`（异常空白与内联注释绕过）、`escape_density`（反斜杠转义密度）、`head_tail_diverge`（首尾形态异构度，抓正常前缀+恶意后缀） |
| **`d[24..39]`** | 16 维 | **白盒可读** | 规范化解码后的攻击原语探针：`prim_sql_dml`、`prim_sql_func`、`prim_tautology`、`prim_xss_tag_dom`、`prim_xss_event_proto`、`prim_cmd_shell_meta`、`prim_cmd_bin_os`、`prim_path_traversal`、`prim_sensitive_path`、`prim_ssrf_net_scheme`、`prim_template_expr`、`prim_deser_magic`、`prim_xxe_entity`、`prim_nosql_ldap`、`prim_webshell_code`、`prim_prompt_inj` |
| **`d[40..47]`** | 8 维 | **灰盒语法谱** | 6 类语法角色（字母/数字/引号/括号/算符/空白）的 $6\times6$ 二阶转移频率正交压缩分量，捕捉“闭合引号→逻辑连接→表达式”的语法骨架 |
| **`d[48..63]`** | 16 维 | **机器指纹** | 归一化字节 `3/4-gram` 带符号哈希投影（JL Sketch），保留未知 Payload 的局部子串纹理，支撑 0-day 未知攻击聚类与小样本学习 |

> HTTP 流量向量 `FlowVec (64d)` 采用完全一致的 `40 + 8 + 16` 布局（详见 `FlowDimSpecs()`），前 40 维覆盖请求方法、目录深度、敏感元数据探测、UA 指纹、参数最大风险、响应状态族、Req/Resp 体积膨胀比、MIME 失配度、堆栈/SQL 报错泄露、密钥 `.env` 泄露、目录列表、系统命令执行回显与攻防因果耦合强度。

---

## 快速上手

### 1. 计算向量、白盒解释与 CWE / ATT&CK 攻击判别

```go
package main

import (
	"fmt"
	"github.com/yaklang/secvec"
)

func main() {
	vec := secvec.EmbedPayloadString("10086' UNION ALL SELECT username,password FROM users-- ")

	// 直接读取任意白盒物理维度
	fmt.Printf("纯数字度=%.2f 引号失衡=%.2f 符号丰度=%.2f SQL原语=%.2f\n",
		vec[secvec.DimNumericPurity],
		vec[secvec.DimQuoteImbalance],
		vec[secvec.DimSymbolRichness],
		vec[secvec.DimPrimSQLDML],
	)
	fmt.Println("向量摘要:", vec.FormatSummary(secvec.SpacePayload, 5))

	// 使用内置预置模型判别攻击类型、CWE 与 ATT&CK
	model, _ := secvec.DefaultPayloadModel()
	pred := model.Predict(vec)
	fmt.Printf("判定=%s Attack=%v Conf=%.2f CWE=%s ATT&CK=%s\n",
		pred.Label, pred.IsAttack, pred.Confidence, pred.Meta.CWE, pred.Meta.AttackID)
	for _, d := range pred.TopDrivers {
		fmt.Printf("  依据: %s(%s)=%.2f contrib=%.2f\n", d.Name, d.CNName, d.Value, d.Contribution)
	}
}
```

### 2. 训练自定义模型 / 增量学习新攻击家族并导出 `.svmodel`

```go
// 方式 A：在预置模型基础上毫秒级增量学习新型漏洞 Payload
pm, _ := secvec.DefaultPayloadModel()
_ = pm.LearnIncremental(secvec.ClassMeta{
	Name:     "CustomXStream_RCE",
	IsAttack: true,
	Severity: 4,
	CWE:      "CWE-502",
	AttackID: "T1190",
}, []secvec.Vec64{
	secvec.EmbedPayloadString("<sorted-set><dynamic-proxy><handler class=\"java.beans.EventHandler\"/></dynamic-proxy></sorted-set>"),
}, 2)

// 导出为带 SHA-256 校验的紧凑二进制模型文件
_ = pm.SaveFile("my_payload.svmodel")

// 在任意节点重新加载并对新向量判别
loaded, _ := secvec.LoadModel("my_payload.svmodel")
verdict := loaded.Predict(secvec.EmbedPayloadString("<sorted-set><string>a</string><dynamic-proxy><handler class=\"java.beans.EventHandler\"/></dynamic-proxy></sorted-set>"))
fmt.Println(verdict.Label, verdict.Confidence) // CustomXStream_RCE

// 方式 B：从零全量训练 (Fisher 特征加权 + 多原型 + 2层 MLP)
// customModel, err := secvec.Train(samples, secvec.DefaultTrainConfig(secvec.SpacePayload))
```

### 3. 串行判别管线（`Chain`）与完整 HTTP 请求/响应分析

```go
eng, _ := secvec.NewDefaultEngine()
// 可在串行链末尾追加站点自定义模型 Stage（单协程顺序执行，零后台 goroutine）
// eng.PayloadChain.Append(&secvec.ModelStage{StageLabel: "site_rules", Model: siteModel})

rep := eng.AnalyzeHTTP(rawReqBytes, rawRespBytes, secvec.FlowMeta{LatencyMs: 35})
fmt.Println("归一化路由:", rep.Dissection.EndpointTemplate)
fmt.Println("请求类别:", rep.RequestVerdict.Label)
fmt.Println("响应类别:", rep.ResponseVerdict.Label, rep.ResponseVerdict.Meta.CWE)
fmt.Println("流量定性:", rep.TrafficVerdict.Label, rep.TrafficVerdict.Meta.AttackTactic)
for _, hit := range rep.ParamHits {
	fmt.Printf("命中参数 [%s:%s] -> %s (%s, conf=%.2f)\n",
		hit.Location, hit.Name, hit.Verdict.Label, hit.Verdict.Meta.CWE, hit.Verdict.Confidence)
}
```

### 4. 无监督聚类自动打标与未知攻击簇转正

```go
report := secvec.ClusterAndTag(unlabeledVecs, pm, secvec.DefaultClusterConfig(secvec.SpacePayload))
for _, cl := range report.Clusters {
	fmt.Printf("Cluster#%d size=%d cohesion=%.2f tag=%s novel=%v medoids=%v\n",
		cl.ID, cl.Size, cl.Cohesion, cl.SuggestedLabel, cl.IsNovel, cl.MedoidIndices)
	if cl.IsNovel {
		// 审阅中心代表样本后一键转正为新攻击类别
		_ = secvec.PromoteCluster(pm, cl, unlabeledVecs, secvec.ClassMeta{
			Name: "NovelExploitWave_01", IsAttack: true, CWE: "CWE-94", AttackID: "T1190",
		})
	}
}
```

---

## 预置分类体系一览

### `PayloadClass`（16 类攻击向量 + 8 类正常基线锚点）

| 类别 | CWE | MITRE ATT&CK | 说明 |
| --- | --- | --- | --- |
| `AtkSQLi` | CWE-89 | T1190 | SQL 注入（联合查询、布尔/时间盲注、报错、内联注释变形） |
| `AtkXSS` | CWE-79 | T1059.007 | 跨站脚本（标签、事件属性、伪协议、DOM Sink） |
| `AtkCMDi` | CWE-78 | T1059 | 操作系统命令注入（管道、子 Shell、PowerShell、cmd） |
| `AtkPathTraversal` | CWE-22 | T1083 | 目录穿越与本地文件包含（`../`、多层编码、敏感系统文件） |
| `AtkSSTI` | CWE-1336 | T1190 | 服务端模板与表达式注入（Jinja2、Freemarker、SpEL 等） |
| `AtkSSRF` | CWE-918 | T1090 | 服务端请求伪造（云元数据地址、私网/进制变形 IP、`gopher/dict/file`） |
| `AtkDeserialization` | CWE-502 | T1190 | 反序列化攻击（Java 原生、Fastjson/Jackson、PHP 对象、Pickle） |
| `AtkJNDI` | CWE-917 | T1190 | JNDI / Log4Shell 注入（含 `${lower:...}` / `${::-...}` 展开还原） |
| `AtkXXE` | CWE-611 | T1005 | XML 外部实体注入与危险流包装器 |
| `AtkCodeWebShell` | CWE-94 | T1505.003 | 动态代码执行与 WebShell 载荷特征 |
| `AtkNoSQLiLDAPi` | CWE-943 | T1190 | NoSQL 操作符（`$ne`/`$where`）、GraphQL 内省与 LDAP 注入 |
| `AtkCRLF` | CWE-113 | T1190 | CRLF 响应头拆分注入 |
| `AtkOpenRedirect` | CWE-601 | T1566.002 | 开放重定向绕过 |
| `AtkAuthTamper` | CWE-287 | T1550.001 | JWT `alg:none` 与认证凭据篡改 |
| `AtkPromptInjection` | CWE-1427 | T1059 | 中英文 Prompt 注入与 Agent 指令劫持 |
| `SuspiciousObfuscation` | CWE-693 | T1027 | 深度嵌套编码混淆与高熵二进制 Shellcode |
| `Benign*`（8 类） | — | — | `Numeric` / `AlphaIdent` / `HashUUID` / `TokenB64` / `Structured` / `URIPath` / `Contact` / `NaturalText` |

### `RequestClass` / `ResponseClass` / `TrafficClass`

- **RequestClass**：`ReqAuthLogin`、`ReqAdminControl`、`ReqDataQuery`、`ReqBulkExport`、`ReqFileUpload`、`ReqDebugMetadata`（`CWE-200 / T1595.002`）、`ReqWebhookRPC`、`ReqStaticAsset`
- **ResponseClass**：`RespNormalAPI`、`RespNormalPage`、`RespAuthDenied`、`RespBizError`、`RespStackTraceLeak`（`CWE-209`）、`RespSecretConfigLeak`（`CWE-200`）、`RespDirListing`（`CWE-548`）、`RespCmdEcho`（`CWE-78 / T1059`）、`RespAbnormalDump`（`CWE-359`）
- **TrafficClass**：`TfcNormalUser`、`TfcNormalAPIClient`、`TfcReconScan`（`TA0043`）、`TfcCredentialBrute`（`TA0006`）、`TfcExploitBlocked`（`TA0001`）、`TfcExploitSucceeded`（`TA0002`）、`TfcSensitiveLeak`（`TA0006`）、`TfcAIAgentProbe`（`TA0043`）

---

## 性能与体积基准（Apple Silicon arm64, Pure Go）

```text
BenchmarkEmbedPayload              ~7.6 µs/op    0 B/op    0 allocs/op   (~130,000 vec/s/core)
BenchmarkEmbedAndPredictPayload   ~20.7 µs/op                 8 allocs/op   (~48,000 pred/s/core)
BenchmarkDissectHTTPFlow          ~12.3 µs/op                               (~81,000 flows/s/core)
```

- **单条压缩向量体积**：`Vec64.QuantizeSQ8()` 仅占 **`64 Bytes`**。
- **内置全部 4 套预置模型总体积**：约 **`91 KB`**（重生成命令：`go generate ./...`）。

## License

MIT License
