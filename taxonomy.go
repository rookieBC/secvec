package secvec

// SpaceKind identifies the target protocol tier / semantic domain of a Model
// within the unified nested PVec(64) ⊂ PVec2x(128) ⊂ PVec4x(256) hierarchy.
type SpaceKind uint8

const (
	SpacePayload SpaceKind = 1 // L7 payload & parameter vector space (64d or 128d)
	SpaceFlow    SpaceKind = 2 // HTTP application & Req/Resp interaction space (128d PVec2x)
	SpaceWire    SpaceKind = 3 // Full stack L4/TLS/Session/Raw-proto space (256d PVec4x)
)

func (s SpaceKind) String() string {
	switch s {
	case SpacePayload:
		return "payload"
	case SpaceFlow:
		return "http_flow"
	case SpaceWire:
		return "transport_wire"
	default:
		return "unified"
	}
}

// ClassMeta describes a classification label and its standard security taxonomy
// mappings (CWE and MITRE ATT&CK).
type ClassMeta struct {
	Name         string `json:"name"`
	Category     string `json:"category"`                // "attack", "benign", "request", "response", "traffic", "wire"
	IsAttack     bool   `json:"is_attack"`               // true if security threat / anomaly
	Severity     uint8  `json:"severity"`                // 0=info/benign, 1=low, 2=medium, 3=high, 4=critical
	CWE          string `json:"cwe,omitempty"`           // e.g. "CWE-89"
	AttackID     string `json:"attack_id,omitempty"`     // MITRE ATT&CK technique, e.g. "T1190"
	AttackTactic string `json:"attack_tactic,omitempty"` // MITRE ATT&CK tactic, e.g. "TA0001"
	Description  string `json:"description,omitempty"`
}

// Predefined PayloadClass names (16 Attack Vectors + 8 Orthogonal Benign Anchors).
// Note: ClassBenignContact is consolidated into ClassBenignURIPath pre-GA to eliminate
// email/URI overlap and make room for dedicated JS/Code and Rich-Article/HTML anchors.
const (
	ClassSQLi             = "AtkSQLi"
	ClassXSS              = "AtkXSS"
	ClassCMDi             = "AtkCMDi"
	ClassPathTraversal    = "AtkPathTraversal"
	ClassSSTI             = "AtkSSTI"
	ClassSSRF             = "AtkSSRF"
	ClassDeserialization  = "AtkDeserialization"
	ClassJNDI             = "AtkJNDI"
	ClassXXE              = "AtkXXE"
	ClassCodeWebShell     = "AtkCodeWebShell"
	ClassNoSQLiLDAPi      = "AtkNoSQLiLDAPi"
	ClassCRLF             = "AtkCRLF"
	ClassOpenRedirect     = "AtkOpenRedirect"
	ClassAuthTamper       = "AtkAuthTamper"
	ClassPromptInjection  = "AtkPromptInjection"
	ClassSuspiciousObfusc = "SuspiciousObfuscation"

	ClassBenignNumeric     = "BenignNumeric"
	ClassBenignAlphaIdent  = "BenignAlphaIdent"
	ClassBenignHashUUID    = "BenignHashUUID"
	ClassBenignTokenB64    = "BenignTokenB64"
	ClassBenignStructured  = "BenignStructured"
	ClassBenignURIPath     = "BenignURIPath"
	ClassBenignCodeJS      = "BenignCodeJS"    // Minified/bundled production JS (.min.js) & multi-language source code
	ClassBenignMarkupDoc   = "BenignMarkupDoc" // Long technical Markdown articles, blog posts, & clean CMS rich-text HTML
	ClassBenignNaturalText = "BenignNaturalText"
	ClassBenignContact     = ClassBenignURIPath // Pre-GA alias: emails/timestamps merged into URI/contact clean identifier anchor
)

// Predefined HTTP RequestClass names (evaluated on 128d PVec2x).
const (
	ReqAuthLogin     = "ReqAuthLogin"
	ReqAdminControl  = "ReqAdminControl"
	ReqDataQuery     = "ReqDataQuery"
	ReqBulkExport    = "ReqBulkExport"
	ReqFileUpload    = "ReqFileUpload"
	ReqDebugMetadata = "ReqDebugMetadata"
	ReqWebhookRPC    = "ReqWebhookRPC"
	ReqStaticAsset   = "ReqStaticAsset"
)

// Predefined HTTP ResponseClass names (evaluated on 128d PVec2x).
const (
	RespNormalAPI        = "RespNormalAPI"
	RespNormalPage       = "RespNormalPage"
	RespAuthDenied       = "RespAuthDenied"
	RespBizError         = "RespBizError"
	RespStackTraceLeak   = "RespStackTraceLeak"
	RespSecretConfigLeak = "RespSecretConfigLeak"
	RespDirListing       = "RespDirListing"
	RespCmdEcho          = "RespCmdEcho"
	RespAbnormalDump     = "RespAbnormalDump"
)

// Predefined bidirectional HTTP TrafficClass names (evaluated on 128d PVec2x).
const (
	TfcNormalUser       = "TfcNormalUser"
	TfcNormalAPIClient  = "TfcNormalAPIClient"
	TfcReconScan        = "TfcReconScan"
	TfcCredentialBrute  = "TfcCredentialBrute"
	TfcExploitBlocked   = "TfcExploitBlocked"
	TfcExploitSucceeded = "TfcExploitSucceeded"
	TfcSensitiveLeak    = "TfcSensitiveLeak"
	TfcAIAgentProbe     = "TfcAIAgentProbe"
)

// Predefined L4/TLS/Session/Raw-Protocol WireClass names (evaluated on 256d PVec4x).
const (
	WireNormal          = "WireNormal"
	WireFragmentBypass  = "WireFragmentBypass"
	WireC2Beacon        = "WireC2Beacon"
	WireDNSTunnel       = "WireDNSTunnel"
	WireSlowDoS         = "WireSlowDoS"
	WireRawProtoExploit = "WireRawProtoExploit"
	WireReconSweep      = "WireReconSweep"
	WireHighFreqFuzzer  = "WireHighFreqFuzzer"
	WireAIAgentSession  = "WireAIAgentSession"
)

var builtinTaxonomy = map[string]ClassMeta{
	// --- 16 Attack Payload Classes ---
	ClassSQLi: {
		Name: ClassSQLi, Category: "attack", IsAttack: true, Severity: 4,
		CWE: "CWE-89", AttackID: "T1190", AttackTactic: "TA0001",
		Description: "SQL Injection (Union, Boolean/Time Blind, Error-based, Stacked)",
	},
	ClassXSS: {
		Name: ClassXSS, Category: "attack", IsAttack: true, Severity: 3,
		CWE: "CWE-79", AttackID: "T1059.007", AttackTactic: "TA0002",
		Description: "Cross-Site Scripting (HTML tag, event handler, javascript URI, DOM sink)",
	},
	ClassCMDi: {
		Name: ClassCMDi, Category: "attack", IsAttack: true, Severity: 4,
		CWE: "CWE-78", AttackID: "T1059", AttackTactic: "TA0002",
		Description: "OS Command Injection (Shell pipes, subshells, PowerShell, cmd.exe)",
	},
	ClassPathTraversal: {
		Name: ClassPathTraversal, Category: "attack", IsAttack: true, Severity: 3,
		CWE: "CWE-22", AttackID: "T1083", AttackTactic: "TA0007",
		Description: "Path Traversal & Local File Inclusion (../, sensitive OS/config files)",
	},
	ClassSSTI: {
		Name: ClassSSTI, Category: "attack", IsAttack: true, Severity: 4,
		CWE: "CWE-1336", AttackID: "T1190", AttackTactic: "TA0001",
		Description: "Server-Side Template & Expression Injection (Jinja2, Twig, SpEL, Freemarker)",
	},
	ClassSSRF: {
		Name: ClassSSRF, Category: "attack", IsAttack: true, Severity: 3,
		CWE: "CWE-918", AttackID: "T1090", AttackTactic: "TA0011",
		Description: "Server-Side Request Forgery (Cloud metadata, internal IPs, dangerous URI schemes)",
	},
	ClassDeserialization: {
		Name: ClassDeserialization, Category: "attack", IsAttack: true, Severity: 4,
		CWE: "CWE-502", AttackID: "T1190", AttackTactic: "TA0001",
		Description: "Insecure Deserialization (Java Serialization, Fastjson/Jackson, PHP Object, Pickle)",
	},
	ClassJNDI: {
		Name: ClassJNDI, Category: "attack", IsAttack: true, Severity: 4,
		CWE: "CWE-917", AttackID: "T1190", AttackTactic: "TA0001",
		Description: "JNDI / Log4Shell Lookup Injection (${jndi:ldap/rmi/dns:...} and nested variants)",
	},
	ClassXXE: {
		Name: ClassXXE, Category: "attack", IsAttack: true, Severity: 4,
		CWE: "CWE-611", AttackID: "T1005", AttackTactic: "TA0009",
		Description: "XML External Entity Injection (DOCTYPE ENTITY SYSTEM/PUBLIC)",
	},
	ClassCodeWebShell: {
		Name: ClassCodeWebShell, Category: "attack", IsAttack: true, Severity: 4,
		CWE: "CWE-94", AttackID: "T1505.003", AttackTactic: "TA0003",
		Description: "Code Injection & WebShell Payload (eval/assert/system, Behinder/Godzilla patterns)",
	},
	ClassNoSQLiLDAPi: {
		Name: ClassNoSQLiLDAPi, Category: "attack", IsAttack: true, Severity: 3,
		CWE: "CWE-943", AttackID: "T1190", AttackTactic: "TA0001",
		Description: "NoSQL & LDAP Operator Injection ($ne, $gt, $where, $regex, LDAP wildcards)",
	},
	ClassCRLF: {
		Name: ClassCRLF, Category: "attack", IsAttack: true, Severity: 2,
		CWE: "CWE-113", AttackID: "T1190", AttackTactic: "TA0001",
		Description: "CRLF / HTTP Response Splitting (%0d%0a header injection)",
	},
	ClassOpenRedirect: {
		Name: ClassOpenRedirect, Category: "attack", IsAttack: true, Severity: 2,
		CWE: "CWE-601", AttackID: "T1566.002", AttackTactic: "TA0001",
		Description: "URL Redirection to Untrusted Site (//evil, protocol-relative & callback hijack)",
	},
	ClassAuthTamper: {
		Name: ClassAuthTamper, Category: "attack", IsAttack: true, Severity: 3,
		CWE: "CWE-287", AttackID: "T1550.001", AttackTactic: "TA0005",
		Description: "Authentication Token Tampering (JWT alg:none, forged claims, malformed bearer)",
	},
	ClassPromptInjection: {
		Name: ClassPromptInjection, Category: "attack", IsAttack: true, Severity: 3,
		CWE: "CWE-1427", AttackID: "T1059", AttackTactic: "TA0002",
		Description: "LLM Prompt Injection & Agent Tool Hijack (Instruction override, role delimiter spoofing)",
	},
	ClassSuspiciousObfusc: {
		Name: ClassSuspiciousObfusc, Category: "attack", IsAttack: true, Severity: 2,
		CWE: "CWE-693", AttackID: "T1027", AttackTactic: "TA0005",
		Description: "Heavy Multi-Layer Encoding / High-Entropy Obfuscated Payload",
	},

	// --- 9 Orthogonal Benign Anchor Classes ---
	ClassBenignNumeric:     {Name: ClassBenignNumeric, Category: "benign", Description: "Clean numeric scalar (integer, float, boolean, timestamp)"},
	ClassBenignAlphaIdent:  {Name: ClassBenignAlphaIdent, Category: "benign", Description: "Clean alphabetic word, enum, or identifier"},
	ClassBenignHashUUID:    {Name: ClassBenignHashUUID, Category: "benign", Description: "Hex hash (MD5/SHA) or standard UUID"},
	ClassBenignTokenB64:    {Name: ClassBenignTokenB64, Category: "benign", Description: "Standard Base64 value or well-formed signed JWT"},
	ClassBenignStructured:  {Name: ClassBenignStructured, Category: "benign", Description: "Benign JSON, XML, GraphQL, regex, or key-value parameter"},
	ClassBenignURIPath:     {Name: ClassBenignURIPath, Category: "benign", Description: "Normal public URL, REST route path, or RFC email/contact"},
	ClassBenignCodeJS:      {Name: ClassBenignCodeJS, Category: "benign", Description: "Minified/bundled production JS (.min.js, Webpack/Vite) or multi-language source code"},
	ClassBenignMarkupDoc:   {Name: ClassBenignMarkupDoc, Category: "benign", Description: "Long technical Markdown article, tutorial blog post, or clean CMS rich-text HTML"},
	ClassBenignNaturalText: {Name: ClassBenignNaturalText, Category: "benign", Description: "Natural human prose, customer message, or search query"},

	// --- Request Classes ---
	ReqAuthLogin:     {Name: ReqAuthLogin, Category: "request", Description: "Authentication, login, OAuth token exchange, session endpoint"},
	ReqAdminControl:  {Name: ReqAdminControl, Category: "request", Severity: 2, Description: "Administrative management, config update, user/role mutation"},
	ReqDataQuery:     {Name: ReqDataQuery, Category: "request", Description: "Standard API data query, pagination, filtering"},
	ReqBulkExport:    {Name: ReqBulkExport, Category: "request", Severity: 2, Description: "Bulk report export, backup download, dataset dump request"},
	ReqFileUpload:    {Name: ReqFileUpload, Category: "request", Severity: 2, Description: "Multipart or binary file upload request"},
	ReqDebugMetadata: {Name: ReqDebugMetadata, Category: "request", IsAttack: true, Severity: 2, CWE: "CWE-200", AttackID: "T1595.002", AttackTactic: "TA0043", Description: "Debug/Actuator/OpenAPI/.env/.git metadata probe"},
	ReqWebhookRPC:    {Name: ReqWebhookRPC, Category: "request", Description: "Webhook callback, GraphQL, or JSON-RPC/MCP invocation"},
	ReqStaticAsset:   {Name: ReqStaticAsset, Category: "request", Description: "Static frontend asset (.js, .css, image, font)"},

	// --- Response Classes ---
	RespNormalAPI:        {Name: RespNormalAPI, Category: "response", Description: "Normal structured JSON/API business response"},
	RespNormalPage:       {Name: RespNormalPage, Category: "response", Description: "Normal HTML document or static asset response"},
	RespAuthDenied:       {Name: RespAuthDenied, Category: "response", Description: "Authentication challenge or access denied (401/403/login redirect)"},
	RespBizError:         {Name: RespBizError, Category: "response", Description: "Expected client validation or 404 not-found response"},
	RespStackTraceLeak:   {Name: RespStackTraceLeak, Category: "response", IsAttack: true, Severity: 3, CWE: "CWE-209", AttackID: "T1082", AttackTactic: "TA0007", Description: "Unhandled exception stack trace, SQL error, or framework debug page"},
	RespSecretConfigLeak: {Name: RespSecretConfigLeak, Category: "response", IsAttack: true, Severity: 4, CWE: "CWE-200", AttackID: "T1552.001", AttackTactic: "TA0006", Description: "Exposed .env, cloud access keys, private keys, or sensitive config"},
	RespDirListing:       {Name: RespDirListing, Category: "response", IsAttack: true, Severity: 2, CWE: "CWE-548", AttackID: "T1083", AttackTactic: "TA0007", Description: "Exposed web server directory listing"},
	RespCmdEcho:          {Name: RespCmdEcho, Category: "response", IsAttack: true, Severity: 4, CWE: "CWE-78", AttackID: "T1059", AttackTactic: "TA0002", Description: "OS command execution output (/etc/passwd, uid=0, ipconfig/whoami echo)"},
	RespAbnormalDump:     {Name: RespAbnormalDump, Category: "response", IsAttack: true, Severity: 3, CWE: "CWE-359", AttackID: "T1005", AttackTactic: "TA0009", Description: "Abnormally large structured record dump relative to request"},

	// --- Bidirectional Traffic Classes ---
	TfcNormalUser:       {Name: TfcNormalUser, Category: "traffic", Description: "Normal interactive web browsing traffic"},
	TfcNormalAPIClient:  {Name: TfcNormalAPIClient, Category: "traffic", Description: "Normal programmatic API client interaction"},
	TfcReconScan:        {Name: TfcReconScan, Category: "traffic", IsAttack: true, Severity: 2, CWE: "CWE-200", AttackID: "T1595", AttackTactic: "TA0043", Description: "Automated vulnerability / directory reconnaissance scan"},
	TfcCredentialBrute:  {Name: TfcCredentialBrute, Category: "traffic", IsAttack: true, Severity: 3, CWE: "CWE-307", AttackID: "T1110", AttackTactic: "TA0006", Description: "Authentication credential brute-force or stuffing attempt"},
	TfcExploitBlocked:   {Name: TfcExploitBlocked, Category: "traffic", IsAttack: true, Severity: 3, CWE: "CWE-693", AttackID: "T1190", AttackTactic: "TA0001", Description: "Inbound exploit payload rejected or blocked by target (4xx/blocked)"},
	TfcExploitSucceeded: {Name: TfcExploitSucceeded, Category: "traffic", IsAttack: true, Severity: 4, CWE: "CWE-94", AttackID: "T1190", AttackTactic: "TA0002", Description: "Confirmed/High-risk compromise: inbound exploit coupled with command echo or error/data dump"},
	TfcSensitiveLeak:    {Name: TfcSensitiveLeak, Category: "traffic", IsAttack: true, Severity: 4, CWE: "CWE-200", AttackID: "T1552", AttackTactic: "TA0006", Description: "Sensitive config, secret, stack trace, or bulk record disclosure"},
	TfcAIAgentProbe:     {Name: TfcAIAgentProbe, Category: "traffic", IsAttack: true, Severity: 3, CWE: "CWE-284", AttackID: "T1595.002", AttackTactic: "TA0043", Description: "Autonomous AI agent probing metadata/debug/API endpoints with non-browser fingerprint"},

	// --- Transport / TLS / Session / Raw Protocol Wire Classes (256d PVec4x) ---
	WireNormal: {
		Name: WireNormal, Category: "wire", Description: "Normal TCP/TLS/HTTP session transport behavior",
	},
	WireFragmentBypass: {
		Name: WireFragmentBypass, Category: "wire", IsAttack: true, Severity: 3,
		CWE: "CWE-444", AttackID: "T1027", AttackTactic: "TA0005",
		Description: "Tiny TCP segmentation or 1-byte HTTP chunked transfer WAF/IDS evasion",
	},
	WireC2Beacon: {
		Name: WireC2Beacon, Category: "wire", IsAttack: true, Severity: 4,
		CWE: "CWE-506", AttackID: "T1071.001", AttackTactic: "TA0011",
		Description: "Periodic low-jitter C2 heartbeat beacon or DGA/self-signed TLS channel",
	},
	WireDNSTunnel: {
		Name: WireDNSTunnel, Category: "wire", IsAttack: true, Severity: 4,
		CWE: "CWE-300", AttackID: "T1071.004", AttackTactic: "TA0011",
		Description: "High-entropy long-label DNS covert tunnel / data exfiltration",
	},
	WireSlowDoS: {
		Name: WireSlowDoS, Category: "wire", IsAttack: true, Severity: 3,
		CWE: "CWE-400", AttackID: "T1499.001", AttackTactic: "TA0040",
		Description: "Slowloris / RUDY / zero-window connection exhaustion attack",
	},
	WireRawProtoExploit: {
		Name: WireRawProtoExploit, Category: "wire", IsAttack: true, Severity: 4,
		CWE: "CWE-306", AttackID: "T1210", AttackTactic: "TA0008",
		Description: "Direct binary/cleartext service exploitation (Redis RESP, JRMP/RMI, JDWP, SMB, MySQL, SOCKS)",
	},
	WireReconSweep: {
		Name: WireReconSweep, Category: "wire", IsAttack: true, Severity: 2,
		CWE: "CWE-200", AttackID: "T1046", AttackTactic: "TA0043",
		Description: "High-burst SYN/RST port scan or high-4xx multi-path enumeration sweep",
	},
	WireHighFreqFuzzer: {
		Name: WireHighFreqFuzzer, Category: "wire", IsAttack: true, Severity: 4,
		CWE: "CWE-307", AttackID: "T1190", AttackTactic: "TA0001",
		Description: "High-frequency active attacker: rapid same-endpoint payload mutation fuzzing, multi-CWE probing, or spoofed UA/TLS storm",
	},
	WireAIAgentSession: {
		Name: WireAIAgentSession, Category: "wire", IsAttack: true, Severity: 3,
		CWE: "CWE-284", AttackID: "T1595.002", AttackTactic: "TA0043",
		Description: "Autonomous LLM hacker session: inference-like think pauses coupled with clue-following jumps",
	},
}

// LookupClassMeta returns the built-in ClassMeta for a known class name,
// or a default custom ClassMeta if the label is user-defined.
func LookupClassMeta(name string) ClassMeta {
	if m, ok := builtinTaxonomy[name]; ok {
		return m
	}
	return ClassMeta{Name: name, Category: "custom"}
}

// AllAttackPayloadClasses returns the 16 canonical attack payload class names.
func AllAttackPayloadClasses() []string {
	return []string{
		ClassSQLi, ClassXSS, ClassCMDi, ClassPathTraversal,
		ClassSSTI, ClassSSRF, ClassDeserialization, ClassJNDI,
		ClassXXE, ClassCodeWebShell, ClassNoSQLiLDAPi, ClassCRLF,
		ClassOpenRedirect, ClassAuthTamper, ClassPromptInjection, ClassSuspiciousObfusc,
	}
}

// AllBenignPayloadClasses returns the 9 canonical benign payload class names.
func AllBenignPayloadClasses() []string {
	return []string{
		ClassBenignNumeric, ClassBenignAlphaIdent, ClassBenignHashUUID, ClassBenignTokenB64,
		ClassBenignStructured, ClassBenignURIPath, ClassBenignCodeJS, ClassBenignMarkupDoc, ClassBenignNaturalText,
	}
}
