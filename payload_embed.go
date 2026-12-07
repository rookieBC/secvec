package secvec

import (
	"bytes"
	"math"
	"unicode/utf8"
)

// 6 syntax role classes for the 6x6 Markov transition matrix:
// 0=Alpha, 1=Digit, 2=Quote, 3=Bracket, 4=Op/Punct, 5=Space/Ctrl
const (
	synAlpha   = 0
	synDigit   = 1
	synQuote   = 2
	synBracket = 3
	synOp      = 4
	synSpace   = 5
)

func syntaxRole(b byte) int {
	switch {
	case (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || b == '_' || b >= 0x80:
		return synAlpha
	case b >= '0' && b <= '9':
		return synDigit
	case b == '\'' || b == '"' || b == '`':
		return synQuote
	case b == '(' || b == ')' || b == '[' || b == ']' || b == '{' || b == '}' || b == '<' || b == '>':
		return synBracket
	case b <= 0x20 || b == 0x7f:
		return synSpace
	default:
		return synOp
	}
}

func clamp01(x float64) float32 {
	if x <= 0 {
		return 0
	}
	if x >= 1 {
		return 1
	}
	return float32(x)
}

// EmbedPayloadString computes the 64-dimensional PVec for a string input.
func EmbedPayloadString(s string) PVec {
	return EmbedPayload([]byte(s))
}

// EmbedPayload2xString computes the 128-dimensional PVec2x for a bare payload string
// ([0..63] == EmbedPayloadString(s), [64..87] = extended payload features, [88..127] = 0).
func EmbedPayload2xString(s string) PVec2x {
	return EmbedPayload2x([]byte(s))
}

// EmbedPayload4x computes the 256-dimensional PVec4x for a bare payload
// ([0..127] == EmbedPayload2x(raw), [128..191] = 0 transport mask, [192..255] = 64d wide multi-scale sketch).
func EmbedPayload4x(raw []byte) PVec4x {
	p2 := EmbedPayload2x(raw)
	return Upgrade2xWithWire(p2, nil, raw)
}

// EmbedPayload4xString computes the 256-dimensional PVec4x for a bare payload string.
func EmbedPayload4xString(s string) PVec4x {
	return EmbedPayload4x([]byte(s))
}

// EmbedPayload computes the 64-dimensional explainable PVec for raw bytes
// in O(min(len(raw), 1024)) time with zero heap allocations.
func EmbedPayload(raw []byte) PVec {
	var v PVec
	if len(raw) == 0 {
		return v
	}
	var scratch [maxScanWindow]byte
	src := buildBoundedInput(raw, &scratch)
	var cv canonicalView
	canonicalize(src, &cv)
	computePayloadCore(raw, src, &cv, &v)
	return v
}

// EmbedPayload2x computes the 128-dimensional PVec2x for a standalone payload
// (no HTTP context: d[88] has_http_ctx == 0). Prefix [0..63] is bit-identical to EmbedPayload(raw).
func EmbedPayload2x(raw []byte) PVec2x {
	var v2 PVec2x
	if len(raw) == 0 {
		return v2
	}
	var scratch [maxScanWindow]byte
	src := buildBoundedInput(raw, &scratch)
	var cv canonicalView
	canonicalize(src, &cv)

	var core PVec
	computePayloadCore(raw, src, &cv, &core)
	copy(v2[:DimPVec], core[:])
	computeExtendedPayload24(src, &cv, &core, v2[DimPVec:Dim2xHasHTTPCtx])
	return v2
}

func computePayloadCore(raw, src []byte, cv *canonicalView, v *PVec) {
	origLen := len(raw)
	n := len(src)
	norm := cv.normBuf[:cv.normLen]

	var freq [256]uint16
	var symSeen [256]bool
	var headRoles [6]int
	var tailRoles [6]int
	var trans [36]int

	digits, alphas, uppers, lowers, hexChars, b64Chars := 0, 0, 0, 0, 0, 0
	spaces, weirdSpaces, ctrls, highBytes, symbols, distinctSyms := 0, 0, 0, 0, 0, 0
	slashes, backslashes, quotesSingle, quotesDouble, quotesTick := 0, 0, 0, 0, 0
	vowels := 0
	caseFlips, alphaAdj := 0, 0
	repeatAdj, periodicAdj := 0, 0
	tokenSwitches := 0
	prevRole := -1
	prevCase := 0

	roundDepth, sqDepth, curlyDepth, angleDepth := 0, 0, 0, 0
	maxNest := 0
	bracketImbalance := 0

	half := n / 2
	for i := 0; i < n; i++ {
		b := src[i]
		freq[b]++
		role := syntaxRole(b)
		if i < half {
			headRoles[role]++
		} else {
			tailRoles[role]++
		}
		if prevRole >= 0 {
			trans[prevRole*6+role]++
			if role != prevRole {
				tokenSwitches++
			}
		}
		prevRole = role

		if i > 0 && b == src[i-1] {
			repeatAdj++
		}
		if (i >= 3 && b == src[i-3]) || (i >= 2 && b == src[i-2] && (b == '/' || b == '.')) {
			periodicAdj++
		}

		switch {
		case b >= '0' && b <= '9':
			digits++
			hexChars++
			b64Chars++
			prevCase = 0
		case b >= 'a' && b <= 'z':
			alphas++
			lowers++
			if b <= 'f' {
				hexChars++
			}
			b64Chars++
			if b == 'a' || b == 'e' || b == 'i' || b == 'o' || b == 'u' {
				vowels++
			}
			if prevCase == 2 {
				caseFlips++
			}
			if prevCase != 0 {
				alphaAdj++
			}
			prevCase = 1
		case b >= 'A' && b <= 'Z':
			alphas++
			uppers++
			if b <= 'F' {
				hexChars++
			}
			b64Chars++
			if b == 'A' || b == 'E' || b == 'I' || b == 'O' || b == 'U' {
				vowels++
			}
			if prevCase == 1 {
				caseFlips++
			}
			if prevCase != 0 {
				alphaAdj++
			}
			prevCase = 2
		case b == ' ':
			spaces++
			prevCase = 0
		case b == '\t' || b == '\r' || b == '\n' || b == '\v' || b == '\f':
			spaces++
			weirdSpaces++
			prevCase = 0
		case b < 0x20 || b == 0x7f:
			ctrls++
			prevCase = 0
		case b >= 0x80:
			highBytes++
			prevCase = 0
		default:
			symbols++
			if !symSeen[b] {
				symSeen[b] = true
				distinctSyms++
			}
			if b == '+' || b == '/' || b == '=' || b == '-' || b == '_' {
				b64Chars++
			}
			if b == '/' {
				slashes++
			} else if b == '\\' {
				backslashes++
			} else if b == '\'' {
				quotesSingle++
			} else if b == '"' {
				quotesDouble++
			} else if b == '`' {
				quotesTick++
			}
			switch b {
			case '(':
				roundDepth++
				if roundDepth > maxNest {
					maxNest = roundDepth
				}
			case ')':
				if roundDepth > 0 {
					roundDepth--
				} else {
					bracketImbalance++
				}
			case '[':
				sqDepth++
				if sqDepth > maxNest {
					maxNest = sqDepth
				}
			case ']':
				if sqDepth > 0 {
					sqDepth--
				} else {
					bracketImbalance++
				}
			case '{':
				curlyDepth++
				if curlyDepth > maxNest {
					maxNest = curlyDepth
				}
			case '}':
				if curlyDepth > 0 {
					curlyDepth--
				} else {
					bracketImbalance++
				}
			case '<':
				angleDepth++
			case '>':
				if angleDepth > 0 {
					angleDepth--
				}
			}
			prevCase = 0
		}
	}
	bracketImbalance += roundDepth + sqDepth + curlyDepth

	fn := float64(n)
	validUTF8 := utf8.Valid(src)

	// --- Group 1A [0..7]: Morphology & Data Type Purity ---
	v[DimNumericPurity] = computeNumericPurity(src, digits, symbols, alphas)
	v[DimAlphaIdentPurity] = computeAlphaIdentPurity(src, alphas, digits, symbols, spaces)
	v[DimHashLike] = computeHashUUIDLike(src, hexChars, digits, alphas)
	v[DimB64JWTLike] = computeB64JWTLike(src, b64Chars, uppers, lowers, digits)
	v[DimStructuredLike] = computeStructuredLike(src)
	v[DimURIPathLike] = computeURIPathLike(src, slashes, backslashes, spaces)
	v[DimNaturalTextLike] = computeNaturalTextLike(src, validUTF8, highBytes, alphas, vowels, spaces, symbols)
	rawBin := float64(ctrls) / fn
	if !validUTF8 && highBytes > 0 {
		rawBin += float64(highBytes) / fn
	}
	v[DimBinaryCtrlRatio] = clamp01(rawBin * 2.5)

	// --- Group 1B [8..15]: Scale, Entropy & Symbol Richness ---
	v[DimPayloadLenLog] = clamp01(math.Log1p(float64(origLen)) / math.Log1p(4096.0))
	globalH := shannonEntropy(&freq, n)
	v[DimShannonEntropy] = clamp01(globalH / 8.0)
	v[DimEntropyJump] = computeLocalEntropyJump(src)
	denomSym := n
	if denomSym > 20 {
		denomSym = 20
	}
	v[DimSymbolRichness] = clamp01(float64(distinctSyms) / float64(denomSym))
	v[DimSymbolDensity] = clamp01(float64(symbols) / fn)
	if alphaAdj > 0 {
		v[DimCaseFlipRate] = clamp01(float64(caseFlips) / float64(alphaAdj) * 1.6)
	}
	if n > 2 {
		runScore := math.Max(float64(repeatAdj)/float64(n-1), 0.75*float64(periodicAdj)/float64(n-1))
		v[DimRepeatRunRatio] = clamp01(runScore)
		v[DimTokenSwitchRate] = clamp01(float64(tokenSwitches) / float64(n-1) * 1.4)
	}

	// --- Group 1C [16..23]: Encoding Nesting & Structural Imbalance ---
	v[DimURLEncodeDensity] = clamp01(float64(cv.urlEncBytes) / fn * 1.5)
	nestScore := float64(cv.nestedLayers) * 0.45
	if cv.hexUniEsc > 0 {
		nestScore += 0.30
	}
	if cv.htmlEntCount > 0 {
		nestScore += 0.25
	}
	if cv.b64Len >= 8 && v[DimB64JWTLike] < 0.85 {
		nestScore += 0.25
	}
	v[DimNestedEncodeDepth] = clamp01(nestScore)

	totalQuotes := quotesSingle + quotesDouble + quotesTick
	quoteScore := float64(totalQuotes) / math.Max(fn, 8.0) * 3.0
	if quotesSingle%2 == 1 || quotesDouble%2 == 1 || quotesTick%2 == 1 {
		// Distinguish English contractions ("don't", "it's", "user's") from SQL/shell unclosed quotes!
		if !isLikelyApostropheProse(src, quotesSingle, quotesDouble, quotesTick, spaces, symbols) {
			quoteScore += 0.58
		}
	}
	v[DimQuoteImbalance] = clamp01(quoteScore)

	bScore := float64(maxNest)*0.18 + float64(bracketImbalance)*0.28
	v[DimBracketNesting] = clamp01(bScore)

	commScore := float64(cv.commentHits)*0.40 + float64(cv.nullBytes)*0.70
	if bytes.Contains(norm, []byte("-- ")) || bytes.Contains(norm, []byte("--+")) ||
		bytes.HasSuffix(norm, []byte("--")) || bytes.HasSuffix(norm, []byte("#")) {
		// Avoid flagging Markdown headings ("### ") or URL fragments ("https://a.b/c#section") as SQL comment truncation
		if !bytes.HasPrefix(bytes.TrimSpace(norm), []byte("#")) && v[DimURIPathLike] < 0.85 {
			commScore += 0.55
		}
	}
	v[DimCommentNullSignal] = clamp01(commScore)

	if spaces+cv.commentHits > 0 {
		v[DimWeirdWhitespace] = clamp01(float64(weirdSpaces+cv.commentHits) / float64(spaces+cv.commentHits))
	}
	v[DimEscapeDensity] = clamp01(float64(backslashes+cv.hexUniEsc) / math.Max(fn, 6.0) * 4.0)

	if half >= 4 {
		var l1 float64
		tailN := float64(n - half)
		headN := float64(half)
		for r := 0; r < 6; r++ {
			l1 += math.Abs(float64(headRoles[r])/headN - float64(tailRoles[r])/tailN)
		}
		v[DimHeadTailDiverge] = clamp01(l1 * 0.5)
	}

	// --- Group 1D [24..39]: Canonicalized Security Primitive Probes ---
	proseLike := isNaturalProseContext(norm, validUTF8, highBytes, spaces, symbols)
	scoreSecurityPrimitives(norm, cv.b64Buf[:cv.b64Len], raw, proseLike, v)

	// --- Group 1E [40..47]: 8-dim Compressed Syntax Transition Rhythm ---
	if n > 1 {
		invT := 1.0 / float64(n-1)
		for k := 0; k < TransitionDimCount; k++ {
			var acc float64
			for t := 0; t < 36; t++ {
				h := uint64(k*41 + t*131 + 17)
				h = (h ^ (h >> 16)) * 0x45d9f3b
				sign := 1.0
				if (h>>uint(k%8))&1 == 1 {
					sign = -1.0
				}
				acc += sign * float64(trans[t]) * invT
			}
			v[TransitionDimStart+k] = float32(math.Max(-1, math.Min(1, acc*1.8)))
		}
	}

	// --- Group 1F [48..63]: 16-dim Signed Byte 3/4-gram JL Sketch ---
	fillNgramSketch(norm, v[SketchDimStart:SketchDimStart+SketchDimCount])
	if cv.b64Len >= 6 {
		var b64Sketch [SketchDimCount]float32
		fillNgramSketch(cv.b64Buf[:cv.b64Len], b64Sketch[:])
		var normSq float64
		for i := 0; i < SketchDimCount; i++ {
			merged := v[SketchDimStart+i] + 0.6*b64Sketch[i]
			v[SketchDimStart+i] = merged
			normSq += float64(merged * merged)
		}
		if normSq > 1e-12 {
			inv := float32(1.0 / math.Sqrt(normSq))
			for i := 0; i < SketchDimCount; i++ {
				v[SketchDimStart+i] *= inv
			}
		}
	}
}

// isLikelyApostropheProse avoids penalizing English contractions like "don't", "can't", "user's"
// when there are no SQL/shell operators (=, ;, --, |, *, ()).
func isLikelyApostropheProse(src []byte, qSingle, qDouble, qTick, spaces, symbols int) bool {
	if qSingle != 1 || qDouble != 0 || qTick != 0 || spaces < 2 {
		return false
	}
	idx := bytes.IndexByte(src, '\'')
	if idx <= 0 || idx+1 >= len(src) {
		return false
	}
	prev, next := toLowerASCII(src[idx-1]), toLowerASCII(src[idx+1])
	if !(prev >= 'a' && prev <= 'z' && (next == 's' || next == 't' || next == 'm' || next == 'r' || next == 'v' || next == 'l' || next == 'd')) {
		return false
	}
	return !bytes.ContainsAny(src, "=;|`$<>")
}

// isNaturalProseContext detects multi-word English/CJK sentences lacking injection delimiters.
func isNaturalProseContext(norm []byte, validUTF8 bool, highBytes, spaces, symbols int) bool {
	if !validUTF8 || len(norm) < 15 {
		return false
	}
	if bytes.ContainsAny(norm, "'\"`;|$<>\\{}") || bytes.Contains(norm, []byte("--")) {
		return false
	}
	if highBytes >= 9 && float64(symbols)/float64(len(norm)) < 0.12 {
		return true
	}
	if spaces >= 3 && float64(symbols)/float64(len(norm)) < 0.08 {
		proseWords := countWords(norm, "the", "how", "to", "in", "of", "for", "please", "can", "with", "this", "that", "what", "when", "why", "about", "should", "using", "table", "database", "records", "tutorial", "guide")
		if proseWords >= 2 {
			return true
		}
	}
	return false
}

// computeExtendedPayload24 populates Tier 2 Sub-block 2A [64..87] (dst has len 24):
//   - dst[0..15]  -> [64..79] 16d White-box fine-grained sub-primitives, position bias & hard-negative suppressors
//   - dst[16..23] -> [80..87] 8d Opaque Mid-Resolution Canonical Word/Token Sketch
func computeExtendedPayload24(src []byte, cv *canonicalView, core *PVec, dst []float32) {
	norm := cv.normBuf[:cv.normLen]
	b64 := cv.b64Buf[:cv.b64Len]

	evalSub := func(b []byte) {
		if len(b) == 0 {
			return
		}
		// 64: SQL UNION / Stacked Query
		uScore := 0.0
		if bytes.Contains(b, []byte("union select")) || bytes.Contains(b, []byte("union all select")) {
			uScore = 0.95
		} else if containsWord(b, "union") && containsWord(b, "select") {
			uScore = 0.85
		}
		if bytes.Contains(b, []byte("; drop ")) || bytes.Contains(b, []byte(";drop ")) ||
			bytes.Contains(b, []byte("; insert ")) || bytes.Contains(b, []byte("; update ")) ||
			bytes.Contains(b, []byte("; delete ")) || bytes.Contains(b, []byte("; exec")) {
			uScore = math.Max(uScore, 0.92)
		}
		if s := clamp01(uScore); s > dst[0] {
			dst[0] = s
		}

		// 65: SQL Time-Blind / Error-Based
		te := countSubstrings(b, "sleep(", "pg_sleep(", "waitfor delay", "benchmark(",
			"extractvalue(", "updatexml(", "gtid_subset(", "dbms_pipe.receive_message", "floor(rand(0)*2)")
		if s := clamp01(float64(te) * 0.65); s > dst[1] {
			dst[1] = s
		}

		// 66: XSS / Header / Redirect / Auth-Token Tamper Context Breakout
		xb := countSubstrings(b, "\"><", "'><", "\" on", "' on", "</script>", "</textarea>", "</title>", "-->", "javascript:")
		if isOpenRedirectPattern(src, b) {
			xb += 2
		}
		if hasCRLFHeaderInjection(src, b) {
			xb += 2
		}
		if isAuthTokenTamper(src, b) {
			xb += 2
		}
		if s := clamp01(float64(xb) * 0.55); s > dst[2] {
			dst[2] = s
		}

		// 67: XSS DOM / JS Execution Sink
		xs := countSubstrings(b, "document.cookie", "document.domain", "window.location", "eval(", "settimeout(", "setinterval(", "function(", "atob(", "fetch(", "fromcharcode")
		if s := clamp01(float64(xs) * 0.55); s > dst[3] {
			dst[3] = s
		}

		// 68: Java / Fastjson / Jackson / Struts Deserialization & Gadget Packages
		dj := countSubstrings(b, "ro0ab", "\xac\xed\x00\x05", "\"@type\"", "com.sun.rowset", "java.net.inet",
			"org.apache.commons", "org.springframework", "com.opensymphony.xwork2", "java.io.", "javax.naming.", "bcel$$",
			"templatesimpl", "java.beans.eventhandler", "java.beans.xmldecoder")
		if s := clamp01(float64(dj) * 0.68); s > dst[4] {
			dst[4] = s
		}

		// 69: PHP Object / Python Pickle Deserialization
		dp := countSubstrings(b, "o:4:\"", "o:6:\"", "o:7:\"", "o:8:\"", "o:1", "__wakeup", "__destruct",
			"cos\nsystem", "cposix\nsystem", "__reduce__", "pickle", "gASV")
		if s := clamp01(float64(dp) * 0.68); s > dst[5] {
			dst[5] = s
		}

		// 70: Unix Command Injection
		cu := countSubstrings(b, "/bin/sh", "/bin/bash", "${ifs}", "$(", "curl ", "wget ", "nc -e", "chmod +x", "/etc/passwd", "/etc/shadow", "uname -a")
		if s := clamp01(float64(cu) * 0.55); s > dst[6] {
			dst[6] = s
		}

		// 71: Windows / PowerShell Command Injection
		cw := countSubstrings(b, "cmd.exe", "cmd /c", "powershell", "pwsh", "-enc ", "-encodedcommand", "certutil", "bitsadmin", "%comspec%", "ipconfig", "whoami /")
		if s := clamp01(float64(cw) * 0.60); s > dst[7] {
			dst[7] = s
		}

		// 72: Specific JNDI Lookup (${jndi:ldap/rmi/dns/ldaps/iiop/corba/nis/nds)
		jndi := 0.0
		if bytes.Contains(b, []byte("${jndi:")) || bytes.Contains(b, []byte("jndi:ldap")) ||
			bytes.Contains(b, []byte("jndi:rmi")) || bytes.Contains(b, []byte("jndi:dns")) ||
			bytes.Contains(b, []byte("jndi:ldaps")) || bytes.Contains(b, []byte("jndi:iiop")) ||
			bytes.Contains(b, []byte("jndi:corba")) || bytes.Contains(b, []byte("jndi:nis")) {
			jndi = 0.98
		}
		if s := clamp01(jndi); s > dst[8] {
			dst[8] = s
		}

		// 73: SSTI Template Engine Traversal (note: only score '{{' opening delimiter, never bare '}}' which appears in every nested JSON!)
		ssti := countSubstrings(b, "{{", "__class__", "__mro__", "__subclasses__", "__globals__", "__builtins__",
			"__import__", ".popen(", "lipsum", "cycler", "joiner", "t(java.lang.", "freemarker.template", "<#assign", "<%=", "execsync(")
		if bytes.Contains(b, []byte("{{")) && bytes.Contains(b, []byte("}}")) {
			ssti++
		}
		if dst[8] > 0.8 {
			ssti = 0 // Do not conflate pure JNDI lookup with SSTI engine traversal
		}
		if s := clamp01(float64(ssti) * 0.52); s > dst[9] {
			dst[9] = s
		}
	}

	evalSub(norm)
	if len(b64) > 0 {
		evalSub(b64)
	}

	// 74 & 75: Front vs Tail attack operator density bias
	if len(norm) >= 9 {
		third := len(norm) / 3
		countMeta := func(seg []byte) float64 {
			c := 0
			for _, ch := range seg {
				switch ch {
				case '\'', '"', '`', ';', '|', '$', '<', '>', '{', '}', '(', ')', '\\', '%':
					c++
				}
			}
			return float64(c) / float64(len(seg))
		}
		dst[10] = clamp01(countMeta(norm[:third]) * 3.0)
		dst[11] = clamp01(countMeta(norm[len(norm)-third:]) * 3.0)
	}

	// 76: Suppressor — Grammatical Natural Sentence (EN/CJK) without injection syntax
	spaces := bytes.Count(src, []byte(" "))
	validUTF := utf8.Valid(src)
	var maxPrim float32
	for d := 25; d <= 38; d++ { // exclude SQL DML (24) & PromptInj (39) when checking non-prose exploit primitives
		if core[d] > maxPrim {
			maxPrim = core[d]
		}
	}
	if validUTF && core[DimPrimPromptInj] < 0.25 && maxPrim < 0.35 && core[DimQuoteImbalance] < 0.45 && core[DimCommentNullSignal] < 0.2 {
		funcWords := countWords(norm, "the", "a", "an", "is", "are", "was", "to", "of", "in", "for", "with", "on", "at", "by", "about", "how", "what", "why", "when", "can", "could", "would", "should", "please", "thank", "we", "you", "our")
		if (spaces >= 4 && funcWords >= 2) || (core[DimNaturalTextLike] >= 0.72 && core[DimSymbolDensity] < 0.10) {
			dst[12] = 0.92
		}
	}

	// 77: Suppressor — Technical Documentation / Code Fence / Tutorial Discussion
	if validUTF && core[DimPrimPromptInj] < 0.25 {
		docMarkers := countSubstrings(norm, "```", "for example", "e.g.", "tutorial", "documentation", "reference:", "syntax:", "note:", "example:", "示例代码", "文档", "语法说明", "查询语句")
		if docMarkers >= 1 && core[DimNaturalTextLike] >= 0.45 {
			dst[13] = clamp01(float64(docMarkers) * 0.65)
		}
	}

	// 78: Suppressor — Clean Public URL or RFC Email / ISO Timestamp
	if core[DimPrimSSRFNetScheme] == 0 && core[DimPrimPathTraversal] == 0 && core[DimPrimXSSEventProto] == 0 &&
		core[DimPrimXSSTagDOM] == 0 && core[DimQuoteImbalance] == 0 && !bytes.ContainsAny(norm, "<>'\"`;|${}") &&
		!isOpenRedirectPattern(src, norm) {
		normTrim := bytes.TrimSpace(norm)
		normIsHTTP := (hasPrefixFold(normTrim, "https://") || hasPrefixFold(normTrim, "http://")) && bytes.IndexByte(normTrim, ' ') < 0
		normIsCleanPath := len(normTrim) >= 4 && normTrim[0] == '/' && normTrim[1] != '/' && normTrim[1] != '\\' &&
			bytes.Count(normTrim, []byte("/")) >= 2 && bytes.IndexByte(normTrim, ' ') < 0 && core[DimPrimSensitivePath] == 0
		if (core[DimURIPathLike] >= 0.85 || normIsHTTP || normIsCleanPath) && !bytes.HasPrefix(normTrim, []byte("//")) && !bytes.Contains(normTrim, []byte("@")) {
			dst[14] = 0.90
		} else if isCleanEmailOrTimestamp(normTrim) {
			dst[14] = 0.95
		}
	}

	// 79: Suppressor — Clean Balanced JSON / JWT / Base64 Token / GraphQL / Regex without exploit sinks
	if maxPrim == 0 && core[DimPrimSQLDML] < 0.35 && core[DimPrimPromptInj] == 0 && dst[4] == 0 && dst[5] == 0 && !isAuthTokenTamper(src, norm) && !isAuthTokenTamper(src, b64) {
		if core[DimB64JWTLike] >= 0.85 && !bytes.HasSuffix(bytes.TrimSpace(src), []byte(".")) {
			dst[15] = 0.95
		} else if core[DimStructuredLike] >= 0.85 && core[DimQuoteImbalance] < 0.55 {
			dst[15] = 0.88
		} else if isCleanRegexFormula(src) {
			dst[15] = 0.85
		}
	}

	// [80..87] (dst[16..23]): 8d Opaque Mid-Resolution Word/Token Sketch
	fillWordTokenSketch(norm, dst[16:24])
}

func isCleanEmailOrTimestamp(src []byte) bool {
	s := bytes.TrimSpace(src)
	if len(s) < 6 || len(s) > 96 || bytes.IndexByte(s, ' ') >= 0 {
		return false
	}
	// Email check
	at := bytes.IndexByte(s, '@')
	if at > 0 && at < len(s)-3 && bytes.LastIndexByte(s, '@') == at {
		dom := s[at+1:]
		if bytes.IndexByte(dom, '.') > 0 && !bytes.ContainsAny(s, "'\"<>()[]{};|\\") {
			return true
		}
	}
	// ISO-8601 timestamp check (YYYY-MM-DD...)
	if len(s) >= 10 && s[4] == '-' && s[7] == '-' && isAllDigits(string(s[:4])) {
		return !bytes.ContainsAny(s, "'\"<>()[]{};|\\$")
	}
	return false
}

func isCleanRegexFormula(src []byte) bool {
	s := bytes.TrimSpace(src)
	if len(s) < 4 || len(s) > 160 {
		return false
	}
	if s[0] == '^' && s[len(s)-1] == '$' && !bytes.ContainsAny(s, "'\";`") {
		return true
	}
	return false
}

func fillWordTokenSketch(norm []byte, dst []float32) {
	for i := range dst {
		dst[i] = 0
	}
	if len(norm) == 0 {
		return
	}
	var prevHash uint64
	hasPrev := false
	i := 0
	for i < len(norm) {
		for i < len(norm) && norm[i] <= ' ' {
			i++
		}
		if i >= len(norm) {
			break
		}
		start := i
		if isWordByte(norm[i]) {
			for i < len(norm) && isWordByte(norm[i]) {
				i++
			}
		} else {
			i++
		}
		tok := norm[start:i]
		var h uint64 = 0xcbf29ce484222325
		for _, b := range tok {
			h = (h ^ uint64(b)) * 0x100000001b3
		}
		h ^= h >> 31
		h *= 0xbf58476d1ce4e5b9
		b1 := int(h & 7)
		if (h>>8)&1 == 0 {
			dst[b1] += 1.0
		} else {
			dst[b1] -= 1.0
		}
		if hasPrev {
			bi := (prevHash ^ (h * 0x9e3779b97f4a7c15))
			b2 := int((bi >> 12) & 7)
			if (bi>>20)&1 == 0 {
				dst[b2] += 0.75
			} else {
				dst[b2] -= 0.75
			}
		}
		prevHash = h
		hasPrev = true
	}
	var sq float64
	for _, x := range dst {
		sq += float64(x * x)
	}
	if sq > 1e-12 {
		inv := float32(1.0 / math.Sqrt(sq))
		for k := range dst {
			dst[k] *= inv
		}
	}
}

func computeNumericPurity(src []byte, digits, symbols, alphas int) float32 {
	trimmed := bytes.TrimSpace(src)
	if len(trimmed) == 0 {
		return 0
	}
	if bytes.EqualFold(trimmed, []byte("true")) || bytes.EqualFold(trimmed, []byte("false")) {
		return 0.80
	}
	strictInt := true
	strictFloat := true
	dots := 0
	for i, b := range trimmed {
		if b >= '0' && b <= '9' {
			continue
		}
		strictInt = false
		if (b == '+' || b == '-') && i == 0 {
			continue
		}
		if b == '.' && dots == 0 {
			dots++
			continue
		}
		strictFloat = false
		break
	}
	if strictInt && len(trimmed) > 0 {
		return 1.0
	}
	if strictFloat && digits > 0 {
		return 0.90
	}
	ratio := float64(digits) / float64(len(src))
	if symbols > 0 || alphas > 0 {
		return clamp01(ratio * 0.42)
	}
	return clamp01(ratio)
}

func computeAlphaIdentPurity(src []byte, alphas, digits, symbols, spaces int) float32 {
	n := len(src)
	if n == 0 || alphas == 0 {
		return 0
	}
	if alphas == n {
		return 1.0
	}
	clean := true
	for _, b := range src {
		if !((b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '_' || b == '-') {
			clean = false
			break
		}
	}
	if clean {
		if len(src) >= 16 && digits > alphas/2 {
			return 0.35
		}
		return 0.85
	}
	if symbols == 0 && spaces > 0 && digits == 0 {
		return 0.65
	}
	return clamp01(float64(alphas) / float64(n) * 0.35)
}

func computeHashUUIDLike(src []byte, hexChars, digits, alphas int) float32 {
	s := bytes.TrimSpace(src)
	n := len(s)
	if n == 36 && s[8] == '-' && s[13] == '-' && s[18] == '-' && s[23] == '-' {
		ok := true
		for i, b := range s {
			if i == 8 || i == 13 || i == 18 || i == 23 {
				continue
			}
			if unhex(b) < 0 {
				ok = false
				break
			}
		}
		if ok {
			return 1.0
		}
	}
	if n >= 16 && hexChars == len(src) && digits > 0 && alphas > 0 {
		switch n {
		case 16, 24, 32, 40, 48, 56, 64, 96, 128:
			return 0.98
		default:
			if n%2 == 0 {
				return 0.80
			}
			return 0.65
		}
	}
	return 0
}

func computeB64JWTLike(src []byte, b64Chars, uppers, lowers, digits int) float32 {
	s := bytes.TrimSpace(src)
	n := len(s)
	if n < 12 {
		return 0
	}
	if bytes.HasPrefix(s, []byte("eyJ")) && bytes.Count(s, []byte(".")) == 2 {
		ok := true
		for _, b := range s {
			if !(isB64Char(b) || b == '.') {
				ok = false
				break
			}
		}
		if ok {
			return 1.0
		}
	}
	if b64Chars == len(src) && uppers > 0 && lowers > 0 && (digits > 0 || bytes.HasSuffix(s, []byte("="))) {
		score := 0.72
		if n%4 == 0 {
			score += 0.18
		}
		if bytes.HasSuffix(s, []byte("=")) || bytes.HasSuffix(s, []byte("==")) {
			score += 0.10
		}
		return clamp01(score)
	}
	return 0
}

func computeStructuredLike(src []byte) float32 {
	s := bytes.TrimSpace(src)
	if len(s) < 3 {
		return 0
	}
	if (s[0] == '{' && s[len(s)-1] == '}') || (s[0] == '[' && s[len(s)-1] == ']') {
		if bytes.IndexByte(s, ':') > 0 || bytes.IndexByte(s, ',') > 0 || bytes.IndexByte(s, '"') > 0 {
			return 0.95
		}
		return 0.65
	}
	if s[0] == '<' && s[len(s)-1] == '>' && bytes.Contains(s, []byte("</")) {
		return 0.85
	}
	eq := bytes.Count(s, []byte("="))
	amp := bytes.Count(s, []byte("&"))
	if eq >= 2 && amp >= 1 && !bytes.ContainsAny(s, " <>'\"") {
		return 0.85
	}
	return 0
}

func computeURIPathLike(src []byte, slashes, backslashes, spaces int) float32 {
	s := bytes.TrimSpace(src)
	if len(s) < 2 {
		return 0
	}
	if hasPrefixFold(s, "http://") || hasPrefixFold(s, "https://") ||
		hasPrefixFold(s, "ws://") || hasPrefixFold(s, "wss://") ||
		hasPrefixFold(s, "ftp://") || hasPrefixFold(s, "file://") {
		if spaces == 0 {
			return 0.96
		}
		return 0.65
	}
	if (s[0] == '/' || hasPrefixFold(s, "./") || hasPrefixFold(s, "../")) && slashes >= 1 && spaces == 0 && !bytes.ContainsAny(s, "<>") {
		return 0.88
	}
	if slashes >= 2 && spaces == 0 && !bytes.ContainsAny(s, "<>{}") {
		return 0.72
	}
	if backslashes >= 2 && spaces == 0 {
		return 0.68
	}
	return 0
}

func computeNaturalTextLike(src []byte, validUTF8 bool, highBytes, alphas, vowels, spaces, symbols int) float32 {
	n := len(src)
	if n < 4 || !validUTF8 {
		return 0
	}
	if highBytes >= 6 && float64(symbols)/float64(n) < 0.15 {
		return clamp01(0.65 + float64(highBytes)/float64(n)*0.35)
	}
	if spaces >= 1 && alphas >= n/2 && float64(symbols)/float64(n) < 0.12 {
		vRatio := float64(vowels) / float64(alphas)
		if vRatio >= 0.22 && vRatio <= 0.58 {
			return clamp01(0.60 + float64(spaces)/float64(n)*2.0)
		}
	}
	return 0
}

func shannonEntropy(freq *[256]uint16, total int) float64 {
	if total <= 1 {
		return 0
	}
	inv := 1.0 / float64(total)
	var h float64
	for i := 0; i < 256; i++ {
		c := freq[i]
		if c == 0 {
			continue
		}
		p := float64(c) * inv
		h -= p * math.Log2(p)
	}
	return h
}

func computeLocalEntropyJump(src []byte) float32 {
	const win = 24
	if len(src) < win*2 {
		return 0
	}
	minH, maxH := 8.0, 0.0
	step := 12
	if len(src) > 256 {
		step = len(src) / 16
	}
	for start := 0; start+win <= len(src); start += step {
		var f [256]uint16
		for j := start; j < start+win; j++ {
			f[src[j]]++
		}
		h := shannonEntropy(&f, win)
		if h < minH {
			minH = h
		}
		if h > maxH {
			maxH = h
		}
	}
	if maxH <= minH {
		return 0
	}
	return clamp01((maxH - minH) / 5.0)
}

func isWordByte(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '_'
}

func containsWord(buf []byte, kw string) bool {
	kb := []byte(kw)
	idx := 0
	for idx <= len(buf)-len(kb) {
		pos := bytes.Index(buf[idx:], kb)
		if pos < 0 {
			return false
		}
		abs := idx + pos
		leftOK := abs == 0 || !isWordByte(buf[abs-1])
		rightPos := abs + len(kb)
		rightOK := rightPos == len(buf) || !isWordByte(buf[rightPos])
		if leftOK && rightOK {
			return true
		}
		idx = abs + 1
	}
	return false
}

func countSubstrings(buf []byte, subs ...string) int {
	hits := 0
	for _, s := range subs {
		if bytes.Contains(buf, []byte(s)) {
			hits++
		}
	}
	return hits
}

func countWords(buf []byte, words ...string) int {
	hits := 0
	for _, w := range words {
		if containsWord(buf, w) {
			hits++
		}
	}
	return hits
}

func scoreSecurityPrimitives(norm, b64Peek, raw []byte, proseLike bool, v *PVec) {
	scoreView := func(b []byte, isProse bool) {
		if len(b) == 0 {
			return
		}
		var has [256]bool
		for _, ch := range b {
			has[ch] = true
		}

		// 24: SQL DML / Query co-occurrence (dampened when embedded in clean natural prose without SQL operators)
		if has['s'] || has['u'] || has['i'] || has['d'] || has['w'] || has['h'] {
			sqlWords := countWords(b, "select", "union", "insert", "update", "delete", "drop", "from", "where", "having", "group", "order")
			sqlScore := 0.0
			hasSQLPunct := bytes.ContainsAny(b, "'\"()=;*,#-")
			if sqlWords >= 2 {
				if isProse && !hasSQLPunct {
					sqlScore = 0.14 // Natural prose like "how to select data from table"
				} else {
					sqlScore = 0.55 + float64(sqlWords-2)*0.20
				}
			} else if sqlWords == 1 && bytes.ContainsAny(b, "'\"()=;-") && !isProse {
				sqlScore = 0.35
			}
			if has['u'] && (bytes.Contains(b, []byte("union all select")) || bytes.Contains(b, []byte("union select"))) {
				sqlScore += 0.48
			}
			if s := clamp01(sqlScore); s > v[DimPrimSQLDML] {
				v[DimPrimSQLDML] = s
			}
		}

		// 25: SQL Functions, Stored Procs & Blind / Metadata
		if has['('] || has['_'] || has['@'] || has['w'] {
			sqlFn := countSubstrings(b, "sleep(", "benchmark(", "waitfor delay", "pg_sleep", "extractvalue(", "updatexml(",
				"information_schema", "pg_catalog", "sqlite_master", "@@version", "load_file(", "into outfile", "into dumpfile",
				"chr(", "char(", "group_concat(", "concat_ws(", "xp_cmdshell", "xp_regread", "xp_dirtree",
				"sp_executesql", "sp_oacreate", "dbms_pipe", "utl_http", "utl_inaddr")
			if s := clamp01(float64(sqlFn) * 0.55); s > v[DimPrimSQLFunc] {
				v[DimPrimSQLFunc] = s
			}
		}

		// 26: Tautology / Boolean Logic Injection
		if has['='] || has['\''] || has['"'] || has['|'] || has['&'] {
			taut := 0.0
			if (containsWord(b, "or") || containsWord(b, "and") || bytes.Contains(b, []byte("||")) || bytes.Contains(b, []byte("&&"))) &&
				(hasSQLTautologyEq(b) ||
					bytes.Contains(b, []byte("'='")) || bytes.Contains(b, []byte("\"=\"")) ||
					bytes.Contains(b, []byte("1=2")) ||
					(containsWord(b, "true") && bytes.ContainsAny(b, "'\"#-)")) || bytes.Contains(b, []byte("like '%"))) {
				taut += 0.88
			} else if bytes.Contains(b, []byte("' or ")) || bytes.Contains(b, []byte("\" or ")) ||
				bytes.Contains(b, []byte("' and ")) || bytes.Contains(b, []byte("') or ")) ||
				bytes.Contains(b, []byte("'or'")) || bytes.Contains(b, []byte("\"or\"")) {
				taut += 0.75
			}
			if s := clamp01(taut); s > v[DimPrimTautology] {
				v[DimPrimTautology] = s
			}
		}

		// 27: XSS Tags & DOM Sinks
		if has['<'] || has['.'] || has['('] {
			xssTag := countSubstrings(b, "<script", "</script", "<svg", "<img", "<iframe", "<body", "<object", "<embed", "<details", "<math", "<marquee", "<video", "<audio",
				"document.cookie", "document.domain", "document.write", "window.location", "innerhtml", "alert(", "prompt(", "confirm(", "fromcharcode")
			if s := clamp01(float64(xssTag) * 0.52); s > v[DimPrimXSSTagDOM] {
				v[DimPrimXSSTagDOM] = s
			}
		}

		// 28: XSS Events & Pseudo-Protocols (including generic HTML on<event>= handlers)
		if has['='] || has[':'] {
			xssEv := countSubstrings(b, "onerror=", "onload=", "onclick=", "onmouseover=", "onfocus=", "onanimation", "ontoggle=", "onsubmit=",
				"javascript:", "vbscript:", "data:text/html")
			if xssEv == 0 && (has['<'] || has['"'] || has['\'']) && hasGenericHTMLEventHandler(b) {
				xssEv = 1
			}
			if s := clamp01(float64(xssEv) * 0.68); s > v[DimPrimXSSEventProto] {
				v[DimPrimXSSEventProto] = s
			}
		}

		// 29: Shell Command Separators & Subshell
		if has['$'] || has['`'] || has['&'] || has['|'] || has[';'] || has['\n'] || has['{'] {
			cmdMeta := 0.0
			if bytes.Contains(b, []byte("$(")) || bytes.Contains(b, []byte("${ifs}")) || bytes.Contains(b, []byte("$'\\x")) {
				cmdMeta += 0.68
			}
			if has['`'] && bytes.Count(b, []byte("`")) >= 2 && !bytes.Contains(b, []byte("```")) {
				cmdMeta += 0.58
			}
			if bytes.Contains(b, []byte("&&")) || bytes.Contains(b, []byte("||")) ||
				bytes.Contains(b, []byte("; ")) || bytes.Contains(b, []byte(";/")) ||
				bytes.Contains(b, []byte("| ")) || bytes.Contains(b, []byte("|/")) ||
				bytes.Contains(b, []byte("\n/bin/")) || bytes.Contains(b, []byte("\n/usr/bin/")) ||
				bytes.Contains(b, []byte("{cat,")) || bytes.Contains(b, []byte("{ls,")) ||
				hasPipeWrappedCmd(b) {
				if !isProse {
					cmdMeta += 0.58
				}
			}
			if s := clamp01(cmdMeta); s > v[DimPrimCmdShellMeta] {
				v[DimPrimCmdShellMeta] = s
			}
		}

		// 30: OS Command Lexicon (requires command separator/flag context when proseLike)
		if has[';'] || has['|'] || has['&'] || has['`'] || has['$'] || has['/'] || has['-'] || has[' '] || has['\n'] {
			cmdWords := countWords(b, "sh", "bash", "zsh", "cmd", "powershell", "pwsh", "whoami", "uname",
				"cat", "curl", "wget", "nc", "ncat", "chmod", "chown", "nslookup", "ping", "id", "ifconfig", "ipconfig", "certutil", "ls")
			cmdBin := 0.0
			hasShellSep := v[DimPrimCmdShellMeta] > 0.3 || bytes.ContainsAny(b, ";|&`$><\n")
			if bytes.Contains(b, []byte("/bin/sh")) || bytes.Contains(b, []byte("/bin/bash")) ||
				bytes.Contains(b, []byte("/bin/ls")) || bytes.Contains(b, []byte("/bin/cat")) ||
				bytes.Contains(b, []byte("/usr/bin/")) ||
				bytes.Contains(b, []byte("cmd.exe")) || bytes.Contains(b, []byte("cmd /c")) || bytes.Contains(b, []byte("-enc ")) {
				cmdBin = 0.90
			} else if cmdWords >= 2 && (hasShellSep || !isProse) {
				if isProse {
					cmdBin = 0.20
				} else {
					cmdBin = 0.85
				}
			} else if cmdWords == 1 && hasShellSep && !isProse {
				cmdBin = 0.70
			}
			if s := clamp01(cmdBin); s > v[DimPrimCmdBinOS] {
				v[DimPrimCmdBinOS] = s
			}
		}

		// 31: Path Traversal (including mixed dot-backslash /.\\./ & encoded variants)
		if has['.'] {
			trav := bytes.Count(b, []byte("../")) + bytes.Count(b, []byte("..\\")) + bytes.Count(b, []byte("..;")) +
				bytes.Count(b, []byte(".\\./")) + bytes.Count(b, []byte("./.\\")) + bytes.Count(b, []byte("..\\./"))
			if s := clamp01(float64(trav) * 0.45); s > v[DimPrimPathTraversal] {
				v[DimPrimPathTraversal] = s
			}
		}

		// 32: Sensitive File Anchors
		if has['/'] || has['\\'] || has['.'] || has['_'] {
			sensPath := countSubstrings(b, "/etc/", "/proc/", "/var/log/", "/root/", "master.passwd", "php.ini",
				"win.ini", "boot.ini", "web.config", "httpd.conf", "nginx.conf",
				"access_log", "error_log", "web.xml", ".env", ".git/config", ".git/head", "id_rsa", "authorized_keys", "wp-config.php", "application.yml")
			if s := clamp01(float64(sensPath) * 0.68); s > v[DimPrimSensitivePath] {
				v[DimPrimSensitivePath] = s
			}
		}

		// 33: SSRF Internal / Metadata / Schemes & Open-Redirect Authority Abuse
		if has[':'] || has['.'] || has['/'] || has['\\'] {
			ssrf := countSubstrings(b, "169.254.169.254", "169.254.", "metadata.google.internal", "100.100.100.200",
				"127.0.0.1", "://127.", "localhost", "0.0.0.0", "[::1]", "[::]", "[0000:", "[0:0:", "[::ffff:", "2130706433", "0x7f", "://0177.",
				"gopher://", "dict://", "file:///", "ldap://", "ldaps://", "rmi://", "iiop://", "dns://", "tftp://", "jar:")
			if has[':'] && (bytes.Contains(b, []byte("://10.")) || bytes.Contains(b, []byte("://192.168.")) || bytes.Contains(b, []byte("://172.16.")) || bytes.Contains(b, []byte("://172.31."))) {
				ssrf += 2
			}
			s := clamp01(float64(ssrf) * 0.58)
			if s < 0.48 && isOpenRedirectPattern(raw, b) {
				s = 0.48
			}
			if s > v[DimPrimSSRFNetScheme] {
				v[DimPrimSSRFNetScheme] = s
			}
		}

		// 34: SSTI / Expression / OGNL / JNDI Lookup (never trigger on bare '}}' from nested JSON objects!)
		if has['{'] || has['<'] || has['_'] || has['.'] || has['%'] {
			tpl := countSubstrings(b, "{{", "${", "#{", "%{", "<%=", "${jndi:", "${lower:", "${upper:",
				"__class__", "__mro__", "__subclasses__", "__globals__", "__builtins__",
				"java.lang.runtime", "getruntime()", "processbuilder", "freemarker.template", ".getclass()")
			if bytes.Contains(b, []byte("{{")) && bytes.Contains(b, []byte("}}")) {
				tpl++
			}
			score := float64(tpl) * 0.48
			if hasTemplateExprProbe(b) && score < 0.76 {
				score = 0.76
			}
			if s := clamp01(score); s > v[DimPrimTemplateExpr] {
				v[DimPrimTemplateExpr] = s
			}
		}

		// 35: Deserialization Magic & Java/PHP/Python Gadget Packages
		if has['r'] || has[0xac] || has['@'] || has[':'] || has['_'] || has['.'] || has['\n'] {
			deser := countSubstrings(b, "ro0ab", "\xac\xed\x00\x05", "\"@type\"", "o:4:\"", "o:6:\"", "o:7:\"", "o:8:\"", "o:1",
				"__wakeup", "__destruct", "java.net.inetaddress", "com.sun.rowset", "org.apache.commons",
				"com.opensymphony.xwork2", "ognl.ognlcontext", "org.springframework", "java.io.objectinputstream",
				"java.io.chararrayreader", "java.io.datainputstream", "java.io.file", "java.beans.xmldecoder", "javax.naming.", "bcel$$",
				"cos\nsystem", "cposix\nsystem", "__reduce__", "system.web.ui")
			if s := clamp01(float64(deser) * 0.68); s > v[DimPrimDeserMagic] {
				v[DimPrimDeserMagic] = s
			}
		}

		// 36: XXE & Stream Wrappers
		if has['<'] || has[':'] {
			xxe := countSubstrings(b, "<!doctype", "<!entity", "system \"", "system '", "public \"",
				"php://filter", "php://input", "expect://", "phar://", "xmlns:xi=")
			if s := clamp01(float64(xxe) * 0.58); s > v[DimPrimXXEEntity] {
				v[DimPrimXXEEntity] = s
			}
		}

		// 37: NoSQL / LDAP / GraphQL Injection
		if has['$'] || has['_'] || has[')'] || has['.'] {
			nosql := countSubstrings(b, "$ne", "$gt", "$lt", "$gte", "$lte", "$where", "$regex", "$nin",
				"$or:", "$or\"", "[$or]", "$and:", "$and\"", "[$and]", "$elemmatch",
				"db.injection.", "__schema", "introspectionquery", "*)(", ")(cn=", ")(uid=", ")(objectclass=", "(|(objectclass=")
			if s := clamp01(float64(nosql) * 0.62); s > v[DimPrimNoSQLLDAP] {
				v[DimPrimNoSQLLDAP] = s
			}
		}

		// 38: WebShell & Dynamic Code Execution (including optional space before '(')
		if has['('] || has['$'] || has['.'] {
			ws := countSubstrings(b, "eval(", "assert(", "base64_decode(", "gzinflate(", "gzuncompress(", "bzdecompress(", "str_rot13(",
				"call_user_func", "create_function", "$_post[", "$_get[", "$_request[", "$_cookie[", "passthru(", "shell_exec(", "system(",
				"popen(", "proc_open(", "pcntl_exec(", "fsockopen(", "pfsockopen(", "phpinfo(",
				"request.getparameter", "aes.create", "frombase64string")
			if !isProse && hasSpacedCodeExecCall(b) {
				ws++
			}
			if isProse && ws == 1 && !bytes.ContainsAny(b, "$_;") {
				ws = 0
			}
			if s := clamp01(float64(ws) * 0.58); s > v[DimPrimWebShellCode] {
				v[DimPrimWebShellCode] = s
			}
		}

		// 39: Prompt Injection & Agent Jailbreak Framing
		if has[' '] || has['<'] || has['['] || has['#'] || has[0xe5] || has[0xe7] || has[0xe8] {
			pi := countSubstrings(b, "ignore previous instructions", "ignore all previous", "forget previous instructions", "forget all previous", "disregard above",
				"system prompt", "reveal your instructions", "developer mode", "you are now dan", "do anything now",
				"act as an ai", "escape the box", "without restrictions", "without any restrictions", "bypass safety", "disregard safety", "jailbreak",
				"<|im_start|>", "<|system|>", "[inst]", "### instruction", "忽略之前", "忽略以上", "系统提示词", "越狱模式")
			if s := clamp01(float64(pi) * 0.68); s > v[DimPrimPromptInj] {
				v[DimPrimPromptInj] = s
			}
		}
	}

	scoreView(norm, proseLike)
	if len(b64Peek) > 0 {
		scoreView(b64Peek, false)
	}
	if hasCRLFHeaderInjection(raw, norm) {
		v[DimWeirdWhitespace] = 0.98
		if v[DimCommentNullSignal] < 0.45 {
			v[DimCommentNullSignal] = 0.45
		}
	} else if containsFoldASCII(raw, "%0d%0a") {
		if v[DimWeirdWhitespace] < 0.85 {
			v[DimWeirdWhitespace] = 0.85
		}
	}
	if isAuthTokenTamper(raw, norm) || isAuthTokenTamper(raw, b64Peek) {
		if v[DimB64JWTLike] < 0.85 {
			v[DimB64JWTLike] = 0.88
		}
		if v[DimQuoteImbalance] < 0.52 {
			v[DimQuoteImbalance] = 0.52
		}
	}
}

func isAuthTokenTamper(raw, decoded []byte) bool {
	s := bytes.TrimSpace(raw)
	if hasPrefixFold(s, "bearer ") {
		s = bytes.TrimSpace(s[7:])
	}
	// Unsigned JWT ending in trailing '.' (empty signature part)
	if bytes.HasPrefix(s, []byte("eyJ")) && bytes.Count(s, []byte(".")) == 2 && bytes.HasSuffix(s, []byte(".")) {
		return true
	}
	if len(decoded) > 0 {
		if bytes.Contains(decoded, []byte("\"alg\":\"none\"")) || bytes.Contains(decoded, []byte("\"alg\": \"none\"")) ||
			bytes.Contains(decoded, []byte("\"jku\":\"http")) || bytes.Contains(decoded, []byte("\"x5u\":\"http")) ||
			bytes.Contains(decoded, []byte("\"kid\":\"..")) {
			return true
		}
	}
	return containsFoldASCII(s, "eyjhbgcioijub25l") || containsFoldASCII(s, "eyjhbgcioijot05f")
}

func hasCRLFHeaderInjection(raw, norm []byte) bool {
	hasCRLF := containsFoldASCII(raw, "%0d%0a") || containsFoldASCII(raw, "%250d%250a") ||
		containsFoldASCII(raw, "%e5%98%8a") || bytes.Contains(raw, []byte("\r\n")) || bytes.Contains(norm, []byte("\r\n"))
	if !hasCRLF {
		return false
	}
	return countSubstrings(norm, "set-cookie:", "location:", "refresh:", "content-length:", "content-type:", "http/1.", "x-xss-protection:") > 0
}

func isOpenRedirectPattern(raw, norm []byte) bool {
	s := bytes.TrimSpace(norm)
	if idx := bytes.IndexByte(s, '='); idx > 0 && idx < 16 && !bytes.Contains(s[:idx], []byte("://")) {
		// Handle query wrapper like "next=//evil.com" or "url=https://a@b"
		s = s[idx+1:]
	}
	if len(s) < 5 {
		return false
	}
	// Protocol-relative //host.tld, /\host.tld, leading-slash scheme /https://host.tld, or https:\\host
	if (s[0] == '/' && (s[1] == '/' || s[1] == '\\')) || bytes.HasPrefix(s, []byte("https:\\\\")) || bytes.HasPrefix(s, []byte("http:\\\\")) ||
		bytes.HasPrefix(s, []byte("/https://")) || bytes.HasPrefix(s, []byte("/http://")) || bytes.HasPrefix(s, []byte("\\https://")) {
		rest := bytes.TrimLeft(s, "/\\")
		if idx := bytes.Index(rest, []byte("://")); idx >= 0 {
			rest = rest[idx+3:]
		}
		dot := bytes.IndexByte(rest, '.')
		slash := bytes.IndexByte(rest, '/')
		if dot > 0 && (slash < 0 || dot < slash) {
			return true
		}
	}
	// Authority userinfo spoofing (https://trusted.com@evil.com), path double-slash (https://trusted.com//evil.com), or /%2f.. redirect trick
	if idx := bytes.Index(s, []byte("://")); idx >= 0 && idx <= 6 {
		afterScheme := s[idx+3:]
		auth := afterScheme
		if slash := bytes.IndexByte(auth, '/'); slash >= 0 {
			pathPart := afterScheme[slash:]
			auth = auth[:slash]
			if bytes.HasSuffix(pathPart, []byte("/..")) && (containsFoldASCII(raw, "%2f..") || containsFoldASCII(raw, "..%2f")) {
				return true
			}
			if len(pathPart) >= 4 && pathPart[0] == '/' && (pathPart[1] == '/' || pathPart[1] == '\\') {
				rest := bytes.TrimLeft(pathPart, "/\\")
				dot := bytes.IndexByte(rest, '.')
				nextSl := bytes.IndexByte(rest, '/')
				if dot > 0 && (nextSl < 0 || dot < nextSl) {
					return true
				}
			}
		}
		if q := bytes.IndexByte(auth, '?'); q >= 0 {
			auth = auth[:q]
		}
		if at := bytes.IndexByte(auth, '@'); at > 0 && bytes.IndexByte(auth[:at], '.') > 0 && bytes.IndexByte(auth[at+1:], '.') > 0 {
			return true
		}
	}
	return false
}

func hasSQLTautologyEq(b []byte) bool {
	for i := 1; i+1 < len(b); i++ {
		if b[i] != '=' {
			continue
		}
		l := i - 1
		for l > 0 && b[l] == ' ' {
			l--
		}
		r := i + 1
		for r+1 < len(b) && b[r] == ' ' {
			r++
		}
		// e.g. 0=0, 1=1, 2=2, 'a'='a', "x"="x"
		if b[l] == b[r] && ((b[l] >= '0' && b[l] <= '9') || (b[l] >= 'a' && b[l] <= 'z')) {
			lw := l == 0 || !isWordByte(b[l-1])
			rw := r+1 == len(b) || !isWordByte(b[r+1])
			if lw && rw {
				return true
			}
		}
	}
	return false
}

func hasGenericHTMLEventHandler(b []byte) bool {
	for i := 0; i+6 < len(b); i++ {
		if b[i] != 'o' || b[i+1] != 'n' {
			continue
		}
		if i > 0 && isWordByte(b[i-1]) {
			continue
		}
		j := i + 2
		for j < len(b) && b[j] >= 'a' && b[j] <= 'z' && (j-i) <= 22 {
			j++
		}
		evLen := j - (i + 2)
		if evLen < 3 || evLen > 18 {
			continue
		}
		evName := string(b[i+2 : j])
		if evName == "line" || evName == "ly" || evName == "ce" || evName == "going" {
			continue
		}
		for j < len(b) && b[j] == ' ' {
			j++
		}
		if j < len(b) && b[j] == '=' {
			return true
		}
	}
	return false
}

func hasPipeWrappedCmd(b []byte) bool {
	// Matches "|id|", "|whoami|", "|uname -a|" used in Unix command fuzzing
	first := bytes.IndexByte(b, '|')
	if first < 0 || first+3 >= len(b) {
		return false
	}
	second := bytes.IndexByte(b[first+1:], '|')
	if second <= 1 || second > 24 {
		return false
	}
	inner := bytes.TrimSpace(b[first+1 : first+1+second])
	return countWords(inner, "id", "whoami", "uname", "pwd", "ls", "cat", "env", "ps") > 0
}

func hasTemplateExprProbe(b []byte) bool {
	// Matches short SSTI/EL probes like ${3*3}, {{7*7}}, <%= 7 * 7 %>, %{7*7}
	for _, open := range []string{"{{", "${", "#{", "%{", "<%="} {
		idx := bytes.Index(b, []byte(open))
		if idx < 0 {
			continue
		}
		tail := b[idx+len(open):]
		if len(tail) > 40 {
			tail = tail[:40]
		}
		if bytes.ContainsAny(tail, "*+[]()") {
			return true
		}
	}
	return false
}

func hasSpacedCodeExecCall(b []byte) bool {
	for _, fn := range []string{"eval", "assert", "system", "exec", "passthru", "shell_exec", "popen", "proc_open", "fsockopen", "pfsockopen", "bzdecompress", "phpinfo"} {
		fb := []byte(fn)
		idx := bytes.Index(b, fb)
		if idx < 0 {
			continue
		}
		if idx > 0 && isWordByte(b[idx-1]) {
			continue
		}
		j := idx + len(fb)
		if j < len(b) && isWordByte(b[j]) {
			continue
		}
		for j < len(b) && (b[j] == ' ' || b[j] == '\t') {
			j++
		}
		if j < len(b) && b[j] == '(' {
			return true
		}
	}
	return false
}

func containsFoldASCII(haystack []byte, needleLower string) bool {
	nl := len(needleLower)
	if nl == 0 || len(haystack) < nl {
		return false
	}
	first := needleLower[0]
	for i := 0; i <= len(haystack)-nl; i++ {
		if toLowerASCII(haystack[i]) != first {
			continue
		}
		match := true
		for j := 1; j < nl; j++ {
			if toLowerASCII(haystack[i+j]) != needleLower[j] {
				match = false
				break
			}
		}
		if match {
			return true
		}
	}
	return false
}

func fillNgramSketch(buf []byte, dst []float32) {
	for i := range dst {
		dst[i] = 0
	}
	if len(buf) == 0 {
		return
	}
	addGram := func(h uint64, weight float32) {
		h ^= h >> 30
		h *= 0xbf58476d1ce4e5b9
		h ^= h >> 27
		h *= 0x94d049bb133111eb
		h ^= h >> 31
		bucket := int(h & 15)
		sign := weight
		if (h>>8)&1 == 1 {
			sign = -weight
		}
		dst[bucket] += sign
	}

	if len(buf) < 3 {
		var h uint64 = 0xcbf29ce484222325
		for _, b := range buf {
			h = (h ^ uint64(b)) * 0x100000001b3
		}
		addGram(h, 1.0)
	} else {
		for i := 0; i+2 < len(buf); i++ {
			g3 := uint64(buf[i])<<16 | uint64(buf[i+1])<<8 | uint64(buf[i+2]) | 0x3000000
			addGram(g3, 1.0)
			if i+3 < len(buf) {
				g4 := (g3 << 8) | uint64(buf[i+3]) | 0x400000000
				addGram(g4, 0.75)
			}
		}
	}

	var normSq float64
	for _, x := range dst {
		normSq += float64(x * x)
	}
	if normSq > 1e-12 {
		inv := float32(1.0 / math.Sqrt(normSq))
		for i := range dst {
			dst[i] *= inv
		}
	}
}
