package secvec

import (
	"fmt"
	"math"
	"sort"
	"strings"
)

// Dim is the fixed dimensionality of all secvec embeddings.
// Layout:
//   - [0..39]  (40 dims): White-box human-interpretable metrics in [0, 1]
//   - [40..47] ( 8 dims): Semi-interpretable syntax/structure transition spectrum in [-1, 1]
//   - [48..63] (16 dims): Machine-only signed N-gram JL sketch (unit L2 norm within block)
const (
	Dim                = 64
	ExplicitDimCount   = 40
	TransitionDimStart = 40
	TransitionDimCount = 8
	SketchDimStart     = 48
	SketchDimCount     = 16
)

// Vec64 is a 64-dimensional security embedding vector.
type Vec64 [Dim]float32

// SQ8Vec64 is a scalar-quantized 64-byte representation of a Vec64 (int8 in [-127, 127]),
// reducing memory & network footprint by 4x with <0.002 cosine error.
type SQ8Vec64 [Dim]int8

// Payload dimension indices (d[0] .. d[63]).
const (
	// Group A [0..7]: Morphology & Data Type Purity (White-box)
	DimNumericPurity    = 0 // Strict numeric / float purity with step-down penalty on contamination
	DimAlphaIdentPurity = 1 // Pure alphabetic / clean identifier purity
	DimHashLike         = 2 // MD5/SHA1/SHA256 hex or 8-4-4-4-12 UUID likeness
	DimB64JWTLike       = 3 // Base64 / URL-safe Base64 / 3-part JWT likeness
	DimStructuredLike   = 4 // JSON / XML / URL-query key-value structural likeness
	DimURIPathLike      = 5 // URI scheme or file/URL path hierarchy likeness
	DimNaturalTextLike  = 6 // Natural human text likeness (vowel balance / CJK prose)
	DimBinaryCtrlRatio  = 7 // Non-printable control bytes & raw high-byte binary ratio

	// Group B [8..15]: Scale, Information Entropy & Symbol Richness (White-box)
	DimPayloadLenLog   = 8  // Normalized log length: min(ln(1+L)/ln(4097), 1)
	DimShannonEntropy  = 9  // Global byte Shannon entropy H(X)/8 in [0, 1]
	DimEntropyJump     = 10 // Max local window entropy jump (catches benign prefix + encoded payload)
	DimSymbolRichness  = 11 // Distinct punctuation/operator symbol variety
	DimSymbolDensity   = 12 // Total punctuation/operator byte density
	DimCaseFlipRate    = 13 // Adjacent upper/lower case alternation rate (sElEcT / random B64)
	DimRepeatRunRatio  = 14 // Long character run / short periodic pattern repetition (overflow / ../../../)
	DimTokenSwitchRate = 15 // Character class boundary switching rate (AST/expression complexity)

	// Group C [16..23]: Encoding Nesting & Structural Imbalance (White-box)
	DimURLEncodeDensity  = 16 // %XX percent-encoding byte coverage
	DimNestedEncodeDepth = 17 // Multi-layer encoding depth (%25XX, \uXXXX, &#x..;, nested B64)
	DimQuoteImbalance    = 18 // Quote density + unclosed odd-quote anomaly boost
	DimBracketNesting    = 19 // Max bracket nesting depth + open/close imbalance
	DimCommentNullSignal = 20 // SQL/code comment (-- , /**/, #) & null-byte (%00, \x00) truncation signal
	DimWeirdWhitespace   = 21 // Tab/CR/LF/VT/%09/%0a/inline-comment whitespace bypass ratio
	DimEscapeDensity     = 22 // Backslash escape (\', \", \x, \\) density
	DimHeadTailDiverge   = 23 // Distribution divergence between first half and second half of value

	// Group D [24..39]: Canonicalized Security Primitive Probes (White-box)
	DimPrimSQLDML        = 24 // SQL query/DML keywords & clause co-occurrence
	DimPrimSQLFunc       = 25 // SQL system/blind/error functions & metadata tables
	DimPrimTautology     = 26 // Boolean tautology & comparison injection (OR 1=1, 'a'='a')
	DimPrimXSSTagDOM     = 27 // HTML/SVG/Script tags & DOM sink primitives
	DimPrimXSSEventProto = 28 // HTML on*= event handlers & javascript:/data: schemes
	DimPrimCmdShellMeta  = 29 // Shell command separators (;, |, &&, ||, `...`, $(...))
	DimPrimCmdBinOS      = 30 // OS command & utility lexicon (sh, bash, powershell, whoami, curl...)
	DimPrimPathTraversal = 31 // Canonicalized directory traversal depth (../, ..\)
	DimPrimSensitivePath = 32 // Sensitive system/app file anchors (/etc/passwd, .env, .git, win.ini)
	DimPrimSSRFNetScheme = 33 // Internal/metadata IPs & SSRF schemes (169.254.169.254, gopher://, dict://)
	DimPrimTemplateExpr  = 34 // SSTI / EL expression delimiters ({{...}}, ${...}, __class__, Runtime)
	DimPrimDeserMagic    = 35 // Deserialization magic headers & gadget markers (rO0AB, @type, O:..., pickle)
	DimPrimXXEEntity     = 36 // XML DOCTYPE / ENTITY SYSTEM / php://filter primitives
	DimPrimNoSQLLDAP     = 37 // NoSQL ($ne, $gt, $where, $regex), GraphQL (__schema) & LDAP injection
	DimPrimWebShellCode  = 38 // Dynamic code eval/assert/base64_decode & WebShell markers
	DimPrimPromptInj     = 39 // LLM instruction override, system-prompt probe & role-token spoofing
)

// Flow dimension indices (d[0] .. d[63]) for SpaceFlow.
const (
	// Request explicit metrics [0..17]
	FlowDimMethodCode       = 0  // HTTP method risk/mutation encoding (GET/HEAD low -> POST/PUT/DELETE high)
	FlowDimPathDepth        = 1  // Normalized URL path segment depth
	FlowDimPathDynRatio     = 2  // Ratio of dynamic segments ({int}/{uuid}/{hex}) in path
	FlowDimIsStaticExt      = 3  // Static resource extension (.js/.css/.png/.woff...)
	FlowDimIsScriptAdmin    = 4  // Admin/management/script endpoint token signal (.php/.jsp/admin/config)
	FlowDimDebugMetaProbe   = 5  // Debug/metadata probe (.env, .git, actuator, swagger, openapi, debug)
	FlowDimQueryParamCount  = 6  // Normalized query parameter count
	FlowDimBodyParamCount   = 7  // Normalized body parameter / JSON leaf count
	FlowDimStructDepth      = 8  // Normalized JSON/XML nesting depth
	FlowDimHeaderRichness   = 9  // Normalized HTTP header count
	FlowDimBrowserUALike    = 10 // Standard interactive browser User-Agent likeness (vs scanner/agent/CLI)
	FlowDimScannerToolUA    = 11 // Known scanner/curl/python/go-http/agent client UA signal
	FlowDimHasAuthCred      = 12 // Presence of Authorization / session Cookie credentials
	FlowDimIsUpload         = 13 // Multipart / binary upload indicator
	FlowDimReqBytesLog      = 14 // Normalized log of request body size
	FlowDimMaxParamAttack   = 15 // Maximum attack primitive activation across all request parameters
	FlowDimMaxParamEntropy  = 16 // Maximum Shannon entropy across request parameters
	FlowDimParamAnomalyFrac = 17 // Fraction of parameters deviating from clean scalar/ident purity

	// Response & Interaction explicit metrics [18..39]
	FlowDimHasResponse      = 18 // 1.0 if response is present, 0.0 if request-only
	FlowDimStatus2xx        = 19 // HTTP 2xx success indicator
	FlowDimStatus3xx        = 20 // HTTP 3xx redirect indicator
	FlowDimStatus401_403    = 21 // HTTP 401/403 auth denied indicator
	FlowDimStatus404        = 22 // HTTP 404 not found indicator
	FlowDimStatus5xx        = 23 // HTTP 5xx server error indicator
	FlowDimRespBytesLog     = 24 // Normalized log of response body size
	FlowDimAmpRatio         = 25 // Resp/Req byte amplification ratio (high on bulk dump / exfil)
	FlowDimLatencyLog       = 26 // Normalized log of response latency (captures time-based blind delays)
	FlowDimMIMEMismatch     = 27 // Declared Content-Type vs actual body magic mismatch
	FlowDimRespIsJSON       = 28 // Structured JSON response indicator
	FlowDimRespIsHTML       = 29 // HTML document response indicator
	FlowDimHTMLScriptRatio  = 30 // Script/tag density in response body
	FlowDimJSONKeyDensity   = 31 // Key-value repetition density (high on bulk table/array dumps)
	FlowDimLineRegularity   = 32 // Line delimiter regularity (e.g. /etc/passwd colon lines or ls -la)
	FlowDimLeakStackSQL     = 33 // Stack trace / SQL error / framework exception leak signal (CWE-209)
	FlowDimLeakSecretEnv    = 34 // Private key / AWS AK / .env / password config leak signal (CWE-200)
	FlowDimLeakDirListing   = 35 // Index of / directory listing signal (CWE-548)
	FlowDimEchoCmdOutput    = 36 // OS command execution output echo (uid=, root:x:0:0, Windows IP Config)
	FlowDimAuthChallenge    = 37 // WWW-Authenticate or login-page redirect signal
	FlowDimBulkExportSignal = 38 // Content-Disposition attachment / CSV-SQL-dump / export route signal
	FlowDimReqRespCoupling  = 39 // Joint signal: high request attack primitive + abnormal response echo/leak/5xx
)

// Interpretability classifies how human-readable a vector dimension is.
type Interpretability string

const (
	InterpWhiteBox Interpretability = "whitebox" // Directly human-readable in [0, 1]
	InterpGreyBox  Interpretability = "greybox"  // Compressed syntax/structural transition rhythm
	InterpOpaque   Interpretability = "opaque"   // Machine-only hashed N-gram JL sketch
)

// DimSpec describes the semantics of a single vector coordinate.
type DimSpec struct {
	Index       int              `json:"index"`
	Name        string           `json:"name"`
	CNName      string           `json:"cn_name"`
	Group       string           `json:"group"`
	Kind        Interpretability `json:"kind"`
	Description string           `json:"description"`
}

var payloadDimSpecs = func() [Dim]DimSpec {
	var s [Dim]DimSpec
	explicit := []DimSpec{
		{0, "numeric_purity", "纯数字度", "morphology", InterpWhiteBox, "纯整数/数值纯净度（混入非数字字符断崖衰减）"},
		{1, "alpha_ident_purity", "纯字母/标识符度", "morphology", InterpWhiteBox, "纯字母或标准变量标识符纯净度"},
		{2, "hash_like", "Hash/UUID拟态", "morphology", InterpWhiteBox, "MD5/SHA十六进制串或标准UUID结构拟态指数"},
		{3, "b64_jwt_like", "Base64/JWT拟态", "morphology", InterpWhiteBox, "Base64编码块或三段式JWT令牌拟态指数"},
		{4, "structured_data_like", "结构化KV/JSON度", "morphology", InterpWhiteBox, "JSON/XML/Query键值对结构吻合度"},
		{5, "uri_path_like", "URL/文件路径度", "morphology", InterpWhiteBox, "协议头或目录斜杠路径结构强度"},
		{6, "natural_text_like", "自然语言度", "morphology", InterpWhiteBox, "英文元辅音均衡或连续中文自然语句吻合度"},
		{7, "binary_ctrl_ratio", "二进制/控制符率", "morphology", InterpWhiteBox, "不可见控制字符及原始高字节二进制占比"},

		{8, "payload_len_log", "Payload长度对数", "scale_entropy", InterpWhiteBox, "归一化对数长度 ln(1+L)/ln(4097)"},
		{9, "shannon_entropy", "全局信息熵", "scale_entropy", InterpWhiteBox, "字节Shannon熵 H(X)/8"},
		{10, "entropy_local_jump", "局部熵突变", "scale_entropy", InterpWhiteBox, "滑窗最大熵差（识别正常前缀拼接高熵载荷）"},
		{11, "symbol_richness", "符号丰度", "scale_entropy", InterpWhiteBox, "去重特殊符号种类丰富度"},
		{12, "symbol_density", "特殊符号密度", "scale_entropy", InterpWhiteBox, "运算符/标点/定界符占总字节比例"},
		{13, "case_flip_rate", "大小写翻转率", "scale_entropy", InterpWhiteBox, "相邻字母大小写高频交替率"},
		{14, "repeat_run_ratio", "重复游程比", "scale_entropy", InterpWhiteBox, "单字符长游程或短周期重复模式强度"},
		{15, "token_switch_rate", "词元切换密度", "scale_entropy", InterpWhiteBox, "字符类型切换频率（表达式语法复杂度）"},

		{16, "url_encode_density", "URL编码密度", "encoding_syntax", InterpWhiteBox, "%XX 百分号编码覆盖率"},
		{17, "nested_encode_depth", "嵌套编码深度", "encoding_syntax", InterpWhiteBox, "双重URL/Unicode/Hex/HTML实体多层编码深度"},
		{18, "quote_imbalance", "引号密度与失衡", "encoding_syntax", InterpWhiteBox, "单双反引号密度及奇数未闭合异常增强"},
		{19, "bracket_nesting", "括号嵌套与失衡", "encoding_syntax", InterpWhiteBox, "括号最大嵌套层数与开闭不配平度"},
		{20, "comment_null_signal", "注释与截断信号", "encoding_syntax", InterpWhiteBox, "-- / /**/ / # 注释与 %00 空字节截断强度"},
		{21, "weird_whitespace", "异常空白绕过", "encoding_syntax", InterpWhiteBox, "Tab/CR/LF/内联注释替代普通空格比例"},
		{22, "escape_density", "转义反斜杠密度", "encoding_syntax", InterpWhiteBox, "反斜杠转义序列密度"},
		{23, "head_tail_diverge", "首尾形态异构度", "encoding_syntax", InterpWhiteBox, "前半段与后半段字符类分布差异（抓后缀注入）"},

		{24, "prim_sql_dml", "SQL查询原语", "attack_primitive", InterpWhiteBox, "SELECT/UNION/FROM/WHERE等结构共现强度"},
		{25, "prim_sql_func", "SQL函数/盲注原语", "attack_primitive", InterpWhiteBox, "SLEEP/WAITFOR/EXTRACTVALUE/系统表原语"},
		{26, "prim_tautology", "逻辑永真结构", "attack_primitive", InterpWhiteBox, "OR/AND 永真比较算子结构 (1=1, 'a'='a')"},
		{27, "prim_xss_tag_dom", "XSS标签/DOM原语", "attack_primitive", InterpWhiteBox, "script/svg/img/iframe标签与document/alert汇点"},
		{28, "prim_xss_event_proto", "XSS事件/伪协议", "attack_primitive", InterpWhiteBox, "on*=事件处理器与javascript:/data:伪协议"},
		{29, "prim_cmd_shell_meta", "Shell管道元结构", "attack_primitive", InterpWhiteBox, "分号/管道/&&/反引号/$()子命令连接结构"},
		{30, "prim_cmd_bin_os", "OS敏感命令词根", "attack_primitive", InterpWhiteBox, "sh/bash/powershell/whoami/curl/cat等命令词根"},
		{31, "prim_path_traversal", "目录穿越原语", "attack_primitive", InterpWhiteBox, "归一化后 ../ 与 ..\\ 跨目录回溯强度"},
		{32, "prim_sensitive_path", "高敏文件路径", "attack_primitive", InterpWhiteBox, "/etc/passwd, .env, .git, win.ini, id_rsa锚点"},
		{33, "prim_ssrf_net_scheme", "SSRF内网/协议", "attack_primitive", InterpWhiteBox, "云元数据IP/私网回环地址/gopher/dict/ldap协议"},
		{34, "prim_template_expr", "模板/EL表达式", "attack_primitive", InterpWhiteBox, "{{...}}, ${...}, __class__, Runtime表达式注入"},
		{35, "prim_deser_magic", "反序列化特征", "attack_primitive", InterpWhiteBox, "rO0AB/aced0005/@type/PHP对象/Pickle魔数"},
		{36, "prim_xxe_entity", "XXE外部实体", "attack_primitive", InterpWhiteBox, "DOCTYPE/ENTITY/SYSTEM/php://filter原语"},
		{37, "prim_nosql_ldap", "NoSQL/LDAP注入", "attack_primitive", InterpWhiteBox, "$ne/$gt/$where/$regex与LDAP括号通配注入"},
		{38, "prim_webshell_code", "WebShell动态执行", "attack_primitive", InterpWhiteBox, "eval/assert/base64_decode/超全局数组执行链"},
		{39, "prim_prompt_inj", "Prompt注入原语", "attack_primitive", InterpWhiteBox, "忽略前置指令/套取SystemPrompt/角色分隔伪造"},
	}
	for _, d := range explicit {
		s[d.Index] = d
	}
	for i := 0; i < TransitionDimCount; i++ {
		idx := TransitionDimStart + i
		s[idx] = DimSpec{
			Index:       idx,
			Name:        fmt.Sprintf("syntax_rhythm_%d", i),
			CNName:      fmt.Sprintf("语法转移谱#%d", i),
			Group:       "syntax_transition",
			Kind:        InterpGreyBox,
			Description: "6类语法角色二阶马尔可夫转移频率正交压缩分量",
		}
	}
	for i := 0; i < SketchDimCount; i++ {
		idx := SketchDimStart + i
		s[idx] = DimSpec{
			Index:       idx,
			Name:        fmt.Sprintf("ngram_sketch_%d", i),
			CNName:      fmt.Sprintf("字节N-gram指纹#%d", i),
			Group:       "ngram_sketch",
			Kind:        InterpOpaque,
			Description: "归一化字节3/4-gram带符号随机投影分量（供未知变体聚类与检索）",
		}
	}
	return s
}()

var flowDimSpecs = func() [Dim]DimSpec {
	var s [Dim]DimSpec
	explicit := []DimSpec{
		{0, "method_code", "HTTP方法写属性", "req_meta", InterpWhiteBox, "请求方法变更风险编码 (GET低 -> POST/PUT/DELETE高)"},
		{1, "path_depth", "URL层级深度", "req_meta", InterpWhiteBox, "URL路径目录层级深度"},
		{2, "path_dyn_ratio", "动态路径段比例", "req_meta", InterpWhiteBox, "路径中数字/UUID/Hex动态参数段占比"},
		{3, "is_static_ext", "静态资源后缀", "req_meta", InterpWhiteBox, "前端静态资源后缀指示 (.js/.css/.png等)"},
		{4, "is_script_admin", "管理/脚本路由信号", "req_meta", InterpWhiteBox, "admin/manage/config/export或动态脚本后缀信号"},
		{5, "debug_meta_probe", "敏感元数据探测", "req_meta", InterpWhiteBox, ".env/.git/actuator/swagger/openapi/debug路径信号"},
		{6, "query_param_count", "Query参数数量", "req_struct", InterpWhiteBox, "归一化URL查询参数数量"},
		{7, "body_param_count", "Body字段数量", "req_struct", InterpWhiteBox, "归一化表单或JSON/XML叶子字段数量"},
		{8, "struct_depth", "结构嵌套深度", "req_struct", InterpWhiteBox, "JSON/XML参数树最大嵌套深度"},
		{9, "header_richness", "Header丰度", "req_struct", InterpWhiteBox, "HTTP请求头数量归一化值"},
		{10, "browser_ua_like", "标准浏览器UA度", "req_client", InterpWhiteBox, "主流交互式浏览器UA与配套头部吻合度"},
		{11, "scanner_tool_ua", "自动化工具/Agent指纹", "req_client", InterpWhiteBox, "扫描器/脚本SDK/CLI/AI-Agent客户端特征"},
		{12, "has_auth_cred", "携带鉴权凭据", "req_client", InterpWhiteBox, "携带Authorization/Cookie会话凭据指示"},
		{13, "is_upload", "文件上传特征", "req_struct", InterpWhiteBox, "multipart/form-data或二进制上传特征"},
		{14, "req_bytes_log", "请求体长度对数", "req_struct", InterpWhiteBox, "归一化请求报文体积对数"},
		{15, "max_param_attack", "参数最大攻击原语", "req_payload", InterpWhiteBox, "所有请求参数中的最高攻击原语激活值"},
		{16, "max_param_entropy", "参数最大信息熵", "req_payload", InterpWhiteBox, "所有请求参数中的最高Shannon熵"},
		{17, "param_anomaly_frac", "异常形态参数占比", "req_payload", InterpWhiteBox, "偏离纯标量/标识符形态的参数比例"},

		{18, "has_response", "包含响应报文", "resp_meta", InterpWhiteBox, "是否存在配对HTTP响应报文"},
		{19, "status_2xx", "2xx成功状态", "resp_meta", InterpWhiteBox, "响应状态码为2xx"},
		{20, "status_3xx", "3xx重定向状态", "resp_meta", InterpWhiteBox, "响应状态码为3xx"},
		{21, "status_401_403", "401/403鉴权拒绝", "resp_meta", InterpWhiteBox, "响应状态码为401或403"},
		{22, "status_404", "404不存在状态", "resp_meta", InterpWhiteBox, "响应状态码为404"},
		{23, "status_5xx", "5xx服务端异常", "resp_meta", InterpWhiteBox, "响应状态码为5xx"},
		{24, "resp_bytes_log", "响应体长度对数", "resp_struct", InterpWhiteBox, "归一化响应体字节数对数"},
		{25, "amp_ratio", "响应/请求膨胀比", "interaction", InterpWhiteBox, "响应与请求体积对数放大比"},
		{26, "latency_log", "响应耗时对数", "interaction", InterpWhiteBox, "归一化响应延迟（辅助识别时间盲注与重查询）"},
		{27, "mime_mismatch", "MIME与内容失配", "resp_struct", InterpWhiteBox, "Content-Type声明与实际Body头特征不一致度"},
		{28, "resp_is_json", "JSON响应体", "resp_struct", InterpWhiteBox, "响应体为JSON结构"},
		{29, "resp_is_html", "HTML响应体", "resp_struct", InterpWhiteBox, "响应体为HTML文档"},
		{30, "html_script_ratio", "HTML脚本标签比", "resp_struct", InterpWhiteBox, "响应中标签与脚本占比"},
		{31, "json_key_density", "结构键重复密度", "resp_struct", InterpWhiteBox, "大批量列表/全表导出JSON键重复密度"},
		{32, "line_regularity", "行结构规律度", "resp_struct", InterpWhiteBox, "多行结构规律度（如/etc/passwd或目录列表）"},
		{33, "leak_stack_sql", "报错堆栈/SQL泄露", "resp_leak", InterpWhiteBox, "未捕获异常堆栈/SQL语法错误回显强度 (CWE-209)"},
		{34, "leak_secret_env", "密钥/配置泄露", "resp_leak", InterpWhiteBox, "私钥/AKSK/.env/连接串敏感泄露强度 (CWE-200)"},
		{35, "leak_dir_listing", "目录遍历列表", "resp_leak", InterpWhiteBox, "Web目录索引列表暴露特征 (CWE-548)"},
		{36, "echo_cmd_output", "命令执行回显", "resp_leak", InterpWhiteBox, "uid=/root:x:0:0/ipconfig等系统命令回显强度"},
		{37, "auth_challenge", "登录挑战/重定向", "resp_meta", InterpWhiteBox, "WWW-Authenticate或跳转登录页特征"},
		{38, "bulk_export_signal", "批量文件导出信号", "interaction", InterpWhiteBox, "attachment下载头或批量CSV/导出路由特征"},
		{39, "req_resp_coupling", "攻防因果耦合强度", "interaction", InterpWhiteBox, "入向攻击原语与出向回显/泄露/5xx的联合耦合激活"},
	}
	for _, d := range explicit {
		s[d.Index] = d
	}
	for i := 0; i < TransitionDimCount; i++ {
		idx := TransitionDimStart + i
		s[idx] = DimSpec{
			Index:       idx,
			Name:        fmt.Sprintf("struct_rhythm_%d", i),
			CNName:      fmt.Sprintf("结构转移谱#%d", i),
			Group:       "struct_transition",
			Kind:        InterpGreyBox,
			Description: "请求/响应结构角色序列压缩分量",
		}
	}
	for i := 0; i < SketchDimCount; i++ {
		idx := SketchDimStart + i
		s[idx] = DimSpec{
			Index:       idx,
			Name:        fmt.Sprintf("flow_sketch_%d", i),
			CNName:      fmt.Sprintf("路由与骨架指纹#%d", i),
			Group:       "flow_sketch",
			Kind:        InterpOpaque,
			Description: "路径模板+Header键集合+响应JSON/DOM骨架哈希投影（供API与流量聚类）",
		}
	}
	return s
}()

// PayloadDimSpecs returns metadata for all 64 PayloadVec dimensions.
func PayloadDimSpecs() [Dim]DimSpec { return payloadDimSpecs }

// FlowDimSpecs returns metadata for all 64 FlowVec dimensions.
func FlowDimSpecs() [Dim]DimSpec { return flowDimSpecs }

// DimExplanation represents a human-interpretable dimension activation or contribution.
type DimExplanation struct {
	Index        int              `json:"index"`
	Name         string           `json:"name"`
	CNName       string           `json:"cn_name"`
	Group        string           `json:"group"`
	Kind         Interpretability `json:"kind"`
	Value        float32          `json:"value"`
	Contribution float32          `json:"contribution,omitempty"`
}

// ExplainWhiteBox returns the top-K active white-box dimensions (indices 0..39)
// sorted by activation magnitude, giving an immediate human-readable profile.
func (v Vec64) ExplainWhiteBox(space SpaceKind, topK int) []DimExplanation {
	specs := payloadDimSpecs
	if space == SpaceFlow {
		specs = flowDimSpecs
	}
	items := make([]DimExplanation, 0, ExplicitDimCount)
	for i := 0; i < ExplicitDimCount; i++ {
		val := v[i]
		if val <= 0.02 {
			continue
		}
		sp := specs[i]
		items = append(items, DimExplanation{
			Index:  i,
			Name:   sp.Name,
			CNName: sp.CNName,
			Group:  sp.Group,
			Kind:   sp.Kind,
			Value:  val,
		})
	}
	sort.Slice(items, func(i, j int) bool {
		return items[i].Value > items[j].Value
	})
	if topK > 0 && len(items) > topK {
		items = items[:topK]
	}
	return items
}

// FormatSummary formats the top white-box indicators + opaque energy summary as a concise string.
func (v Vec64) FormatSummary(space SpaceKind, topK int) string {
	exps := v.ExplainWhiteBox(space, topK)
	var b strings.Builder
	for i, e := range exps {
		if i > 0 {
			b.WriteString(", ")
		}
		fmt.Fprintf(&b, "%s(%s)=%.2f", e.Name, e.CNName, e.Value)
	}
	var rhythmNorm, sketchNorm float64
	for i := TransitionDimStart; i < SketchDimStart; i++ {
		rhythmNorm += float64(v[i] * v[i])
	}
	for i := SketchDimStart; i < Dim; i++ {
		sketchNorm += float64(v[i] * v[i])
	}
	fmt.Fprintf(&b, " | grey_rhythm=%.2f, opaque_sketch=%.2f", math.Sqrt(rhythmNorm), math.Sqrt(sketchNorm))
	return b.String()
}

// Unit returns a block-balanced, L2-normalized unit vector suitable for cosine similarity,
// clustering, and prototype matching without mutating the interpretable raw values in v.
//
// Block weights prevent any single group from dominating cosine geometry:
//   - Morphology & stats [0..23]: weight 1.00
//   - Security primitives [24..39]: weight 1.35 (boosts explicit attack semantics)
//   - Syntax transition [40..47]: weight 0.75
//   - N-gram sketch [48..63]: weight 0.85
func (v Vec64) Unit() Vec64 {
	var out Vec64
	var sumSq float64
	for i := 0; i < Dim; i++ {
		var w float32 = 1.0
		switch {
		case i >= 24 && i < 40:
			w = 1.35
		case i >= 40 && i < 48:
			w = 0.75
		case i >= 48:
			w = 0.85
		}
		val := v[i] * w
		out[i] = val
		sumSq += float64(val) * float64(val)
	}
	if sumSq > 1e-12 {
		inv := float32(1.0 / math.Sqrt(sumSq))
		for i := 0; i < Dim; i++ {
			out[i] *= inv
		}
	}
	return out
}

// Cosine computes the cosine similarity in [-1, 1] between two raw or unit Vec64 vectors
// using their block-balanced unit projections.
func Cosine(a, b Vec64) float32 {
	ua := a.Unit()
	ub := b.Unit()
	return Dot(ua, ub)
}

// Dot computes the standard inner product of two Vec64 vectors.
func Dot(a, b Vec64) float32 {
	var s float32
	for i := 0; i < Dim; i++ {
		s += a[i] * b[i]
	}
	return s
}

// WeightedCosine computes weighted cosine similarity between two unit vectors given non-negative feature weights.
func WeightedCosine(ua, ub, weights Vec64) float32 {
	var num, da, db float64
	for i := 0; i < Dim; i++ {
		w := float64(weights[i])
		a := float64(ua[i])
		b := float64(ub[i])
		num += w * a * b
		da += w * a * a
		db += w * b * b
	}
	denom := math.Sqrt(da * db)
	if denom < 1e-12 {
		return 0
	}
	return float32(num / denom)
}

// QuantizeSQ8 compresses a unit-normalized (or [-1, 1] bounded) Vec64 to 64 bytes.
func (v Vec64) QuantizeSQ8() SQ8Vec64 {
	var q SQ8Vec64
	for i := 0; i < Dim; i++ {
		x := v[i]
		if x > 1 {
			x = 1
		} else if x < -1 {
			x = -1
		}
		q[i] = int8(math.Round(float64(x * 127.0)))
	}
	return q
}

// Dequantize restores an SQ8Vec64 back to float32 Vec64.
func (q SQ8Vec64) Dequantize() Vec64 {
	var v Vec64
	const inv = 1.0 / 127.0
	for i := 0; i < Dim; i++ {
		v[i] = float32(q[i]) * inv
	}
	return v
}
