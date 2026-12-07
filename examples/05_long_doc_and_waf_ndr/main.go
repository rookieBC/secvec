// Example 05 demonstrates secvec's zero-truncation multi-segment document engine
// (minirehs/ragel single-pass operator chains + genre coherence + outlier localization)
// and full-stack WAF + NDR real-time attacker attribution on the exact same DefaultEngine:
//
//  1. 30KB production .min.js bundle (containing SQL/HTML/localhost string literals) -> 0 FP (minified_js)
//  2. 20KB security research blog with ``` fenced PoC blocks -> Balanced 0 FP (tech_article) vs Strict alert
//  3. 20KB multi-paragraph document with a live unfenced injection buried in Paragraph #12 -> exact [ByteStart, ByteEnd) localization & block
//  4. 60-RPS SPA browser session vs 60-RPS spoofed-UA parameter fuzzer -> WAF + NDR real-time attacker identification
package main

import (
	"bytes"
	"fmt"
	"strings"

	"github.com/yaklang/secvec"
)

func build30KBMinifiedJSBundle() []byte {
	var buf bytes.Buffer
	buf.WriteString(`"use strict";!function(e,t){"object"==typeof exports&&"undefined"!=typeof module?t(exports):"function"==typeof define&&define.amd?define(["exports"],t):t((e="undefined"!=typeof globalThis?globalThis:e||self).AppBundle={})}(this,(function(exports){`)
	chunk := `function createQueryAdapter(e,t){const n=Object.assign({endpoint:"http://localhost:3000/api/v2/items",sqlHint:"SELECT id,title,status FROM catalog WHERE archived=0",template:"<div class=\"card\"><span>item</span></div>",pattern:/https?:\/\/[\w-.\/?%&=:@;#]+/g},t);if("function"!=typeof e)return null;let r=0;for(let i=0;i<16;i++){r+=i}return{fetchPage:function(p){return e(n.endpoint,{page:p,limit:20,ok:!0,extra:null})},reset:function(){r=0;return!1}}}`
	for i := 0; buf.Len() < 31000; i++ {
		fmt.Fprintf(&buf, ";const mod_%03d=%s;", i, chunk)
	}
	buf.WriteString(`exports.version="2.4.0";Object.defineProperty(exports,"__esModule",{value:!0})}));`)
	return buf.Bytes()
}

func build20KBSecurityBlog(injectInPara12 bool) ([]byte, int, int) {
	var buf bytes.Buffer
	buf.WriteString("# 企业级 WAF 与流量向量化架构演进实践\n\n")
	prosePara := "在现代云原生网关与 NDR 流量审计场景中，安全检测引擎不仅需要识别参数中的注入原语，还必须理解整篇文档的语法结构与上下文体裁，从而在零截断的前提下消除富文本技术博客与前端代码包的误报。\n\n"
	fencedPoC := "```sql\n-- 教学示例：经典联合查询注入复现语法（仅作安全研究围栏演示）\nSELECT username, password FROM admin_users WHERE id = 1 UNION ALL SELECT null, @@version--\n```\n\n"

	needleStart, needleEnd := -1, -1
	for p := 1; buf.Len() < 20500 || p <= 16; p++ {
		fmt.Fprintf(&buf, "## 第 %02d 节：流量分段与上下文门控分析\n\n", p)
		buf.WriteString(prosePara)
		if p%4 == 0 {
			buf.WriteString(fencedPoC)
		}
		if injectInPara12 && p == 12 {
			buf.WriteString("以下为用户反馈表单同步的未过滤原始检索参数记录：")
			needleStart = buf.Len()
			buf.WriteString("q=1' UNION ALL SELECT username,password FROM information_schema.tables-- -")
			needleEnd = buf.Len()
			buf.WriteString("\n\n")
		}
		buf.WriteString(strings.Repeat("通过对每个语法段落独立统计自动机推进深度与体裁一致性，我们可以保持毫秒以下的线性扫描吞吐。 ", 4))
		buf.WriteString("\n\n")
	}
	return buf.Bytes(), needleStart, needleEnd
}

func main() {
	engine, err := secvec.NewDefaultEngine()
	if err != nil {
		panic(err)
	}
	pm, err := secvec.DefaultPayloadModel()
	if err != nil {
		panic(err)
	}

	fmt.Println("=== secvec Example 05: 超长文档零截断分段定位 + WAF/NDR 实时攻击源识别 ===")

	// Case 1: 30KB Minified JS Bundle
	minJS := build30KBMinifiedJSBundle()
	repJS := secvec.AnalyzeDocument(minJS, secvec.SensitivityBalanced)
	predJS := pm.Predict2x(repJS.AggregatedVec)
	if secvec.EmbedPayload(minJS) != repJS.AggregatedVec.ToPVec() {
		panic("Matryoshka prefix identity violated on 30KB .min.js")
	}
	fmt.Printf("\n[Case 1] 30KB 生产级 .min.js 前端打包产物 (%d bytes, %d segments)\n", len(minJS), repJS.SegmentCount)
	fmt.Printf("  Genre=%-12s | MinJSCoherence=%.2f | IsAttack=%-5v | Label=%s (conf=%.2f)\n",
		repJS.DominantGenre, repJS.MinifiedJSCoherence, predJS.IsAttack, predJS.Label, predJS.Confidence)
	if predJS.IsAttack {
		panic(fmt.Sprintf("unexpected false positive on 30KB .min.js: %s", predJS.Label))
	}

	// Case 2: 20KB Security Blog with Fenced PoC Code Blocks
	blogClean, _, _ := build20KBSecurityBlog(false)
	repBlogBal := secvec.AnalyzeDocument(blogClean, secvec.SensitivityBalanced)
	predBlogBal := pm.Predict2x(repBlogBal.AggregatedVec)
	repBlogStrict := secvec.AnalyzeDocument(blogClean, secvec.SensitivityStrict)
	predBlogStrict := pm.Predict2x(repBlogStrict.AggregatedVec)
	if secvec.EmbedPayload(blogClean) != repBlogBal.AggregatedVec.ToPVec() {
		panic("Matryoshka prefix identity violated on 20KB security blog")
	}
	fmt.Printf("\n[Case 2] 20KB 含 ``` 漏洞示例围栏的安全技术博客 (%d bytes, %d segments)\n", len(blogClean), repBlogBal.SegmentCount)
	fmt.Printf("  [Balanced] Genre=%-12s | FencedRatio=%.2f | IsAttack=%-5v | Label=%s (conf=%.2f)\n",
		repBlogBal.DominantGenre, repBlogBal.FencedAttackRatio, predBlogBal.IsAttack, predBlogBal.Label, predBlogBal.Confidence)
	fmt.Printf("  [Strict]   Genre=%-12s | StrictFindings=%d | IsAttack=%-5v | Label=%s (conf=%.2f)\n",
		repBlogStrict.DominantGenre, len(repBlogStrict.Findings), predBlogStrict.IsAttack, predBlogStrict.Label, predBlogStrict.Confidence)
	if predBlogBal.IsAttack {
		panic(fmt.Sprintf("unexpected false positive on fenced security blog under Balanced: %s", predBlogBal.Label))
	}

	// Case 3: 20KB Long Document with Live Injection Buried in Paragraph #12
	blogNeedle, trueStart, trueEnd := build20KBSecurityBlog(true)
	repNeedle := secvec.AnalyzeDocument(blogNeedle, secvec.SensitivityBalanced)
	predNeedle := pm.Predict2x(repNeedle.AggregatedVec)
	if secvec.EmbedPayload(blogNeedle) != repNeedle.AggregatedVec.ToPVec() {
		panic("Matryoshka prefix identity violated on 20KB needle document")
	}
	fmt.Printf("\n[Case 3] 20KB 长文第 12 段夹带真实非围栏注入 (%d bytes, true needle=[%d..%d))\n",
		len(blogNeedle), trueStart, trueEnd)
	fmt.Printf("  Genre=%-12s | OutlierContrast=%.2f | IsAttack=%-5v | Label=%s (%s / %s, conf=%.2f)\n",
		repNeedle.DominantGenre, repNeedle.OutlierContrast, predNeedle.IsAttack, predNeedle.Label, predNeedle.Meta.CWE, predNeedle.Meta.AttackID, predNeedle.Confidence)
	if !predNeedle.IsAttack || len(repNeedle.Findings) == 0 {
		panic("failed to detect embedded needle in Paragraph #12")
	}
	f0 := repNeedle.Findings[0]
	fmt.Printf("  Localized  -> Seg#%d bytes=[%d..%d) | InFence=%v | Chain=%s (depth=%.2f, score=%.2f)\n",
		f0.Index, f0.ByteStart, f0.ByteEnd, f0.InCodeFence, f0.DominantChain, f0.MaxChainDepth, f0.AttackScore)
	if f0.ByteStart > trueEnd+64 || f0.ByteEnd < trueStart-64 {
		panic(fmt.Sprintf("needle byte offset mismatch: got [%d..%d), want overlap with [%d..%d)", f0.ByteStart, f0.ByteEnd, trueStart, trueEnd))
	}

	// Case 4: WAF + NDR Real-Time High-Frequency Attacker Attribution (60 RPS SPA vs 60 RPS Fuzzer)
	fmt.Println("\n[Case 4] WAF + NDR 实时高频源归因对比 (60 RPS 正常 SPA 浏览器 vs 60 RPS 伪造 UA 参数模糊扫描器)")

	spaReq := []byte("GET /api/v1/dashboard/widgets?tab=overview HTTP/1.1\r\nHost: console.example.com\r\nUser-Agent: Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 Chrome/126.0.0.0 Safari/537.36\r\nCookie: sid=9f8e7d6c5b4a3210\r\nAccept: application/json\r\n\r\n")
	spaResp := []byte("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{\"ok\":true,\"widgets\":12}")
	spaWire := &secvec.WireInput{
		DstPort: 443,
		Packets: []secvec.WirePacket{
			{Dir: secvec.DirClientToServer, PayloadLen: 245, TCPFlags: secvec.TCPFlagPSH | secvec.TCPFlagACK, WinSize: 65535, IATMs: 16},
			{Dir: secvec.DirServerToClient, PayloadLen: 128, TCPFlags: secvec.TCPFlagPSH | secvec.TCPFlagACK, WinSize: 65535, IATMs: 9},
		},
		TLS: &secvec.TLSInfo{
			Present: true, Version: 0x0304, CipherCount: 15, ExtensionCount: 16, HasGREASE: true, ALPN: "h2", SNI: "console.example.com",
		},
		Session: &secvec.SessionInfo{
			DurationMs: 2000, ReqCount: 120, UniquePathCount: 28, StaticAssetCount: 84,
			Status4xxCount: 0, ParamMutationRate: 0.02, ClaimedBrowserUA: true,
		},
	}
	repSPA := engine.AnalyzeFullStack(spaReq, spaResp, secvec.FlowMeta{LatencyMs: 9}, spaWire)
	fmt.Printf("  [60-RPS 正常 SPA] WireClass=%-19s | IsAttacker=%-5v | Role=%-16s | Score=%.2f\n",
		repSPA.WireVerdict.Label, repSPA.Attacker.IsAttacker, repSPA.Attacker.Role, repSPA.Attacker.Score)
	if repSPA.Attacker.IsAttacker {
		panic("unexpected attacker flag on benign 60-RPS SPA browser session")
	}

	fuzzReq := []byte("GET /api/v1/users/detail?id=1%27+UNION+ALL+SELECT+1%2C%40%40version-- HTTP/1.1\r\nHost: console.example.com\r\nUser-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/126.0.0.0\r\nAccept: */*\r\n\r\n")
	fuzzResp := []byte("HTTP/1.1 403 Forbidden\r\nContent-Type: application/json\r\n\r\n{\"error\":\"blocked\"}")
	fuzzWire := &secvec.WireInput{
		DstPort: 443,
		Packets: []secvec.WirePacket{
			{Dir: secvec.DirClientToServer, PayloadLen: 196, TCPFlags: secvec.TCPFlagPSH | secvec.TCPFlagACK, WinSize: 4096, IATMs: 14},
			{Dir: secvec.DirServerToClient, PayloadLen: 82, TCPFlags: secvec.TCPFlagPSH | secvec.TCPFlagACK, WinSize: 65535, IATMs: 4},
		},
		TLS: &secvec.TLSInfo{
			Present: true, Version: 0x0303, CipherCount: 4, ExtensionCount: 3, HasGREASE: false, ALPN: "http/1.1", SNI: "console.example.com",
		},
		Session: &secvec.SessionInfo{
			DurationMs: 2000, ReqCount: 120, UniquePathCount: 65, StaticAssetCount: 0,
			Status4xxCount: 96, ParamMutationRate: 0.90, DistinctAttackVectors: 3, ClaimedBrowserUA: true,
		},
	}
	repFuzz := engine.AnalyzeFullStack(fuzzReq, fuzzResp, secvec.FlowMeta{LatencyMs: 4}, fuzzWire)
	fmt.Printf("  [60-RPS 伪装扫描] WireClass=%-19s | IsAttacker=%-5v | Role=%-16s | Score=%.2f | HighFreq=%v\n",
		repFuzz.WireVerdict.Label, repFuzz.Attacker.IsAttacker, repFuzz.Attacker.Role, repFuzz.Attacker.Score, repFuzz.Attacker.HighFrequency)
	if !repFuzz.Attacker.IsAttacker {
		panic("failed to attribute 60-RPS spoofed-UA parameter fuzzer as attacker")
	}
}
