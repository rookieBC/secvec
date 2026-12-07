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

// EmbedPayloadString computes the 64-dimensional PayloadVec for a string input.
func EmbedPayloadString(s string) Vec64 {
	return EmbedPayload([]byte(s))
}

// EmbedPayload computes the 64-dimensional explainable PayloadVec for raw bytes
// in O(min(len(raw), 1024)) time with zero external dependencies.
//
// Layout:
//   - v[0..39] : 40 white-box metrics in [0, 1]
//   - v[40..47]: 8 syntax transition rhythm projections in [-1, 1]
//   - v[48..63]: 16 signed 3/4-gram JL sketch dimensions (unit norm)
func EmbedPayload(raw []byte) Vec64 {
	var v Vec64
	origLen := len(raw)
	if origLen == 0 {
		return v
	}

	var scratch [maxScanWindow]byte
	src := buildBoundedInput(raw, &scratch)
	n := len(src)

	var cv canonicalView
	canonicalize(src, &cv)
	norm := cv.normBuf[:cv.normLen]

	// --- Single-pass character, entropy, run, and transition statistics ---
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
	prevCase := 0 // 1=lower, 2=upper

	// Bracket nesting & balance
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

	// --- Group A [0..7]: Morphology & Data Type Purity ---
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

	// --- Group B [8..15]: Scale, Entropy & Symbol Richness ---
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

	// --- Group C [16..23]: Encoding Nesting & Structural Imbalance ---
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
		quoteScore += 0.58 // Strong step-up on unclosed odd quote (e.g. 10086')
	}
	v[DimQuoteImbalance] = clamp01(quoteScore)

	bScore := float64(maxNest)*0.18 + float64(bracketImbalance)*0.28
	v[DimBracketNesting] = clamp01(bScore)

	commScore := float64(cv.commentHits)*0.40 + float64(cv.nullBytes)*0.70
	if bytes.Contains(norm, []byte("-- ")) || bytes.Contains(norm, []byte("--+")) ||
		bytes.HasSuffix(norm, []byte("--")) || bytes.HasSuffix(norm, []byte("#")) {
		commScore += 0.55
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

	// --- Group D [24..39]: Canonicalized Security Primitive Probes ---
	scoreSecurityPrimitives(norm, cv.b64Buf[:cv.b64Len], src, &v)

	// --- Group E [40..47]: 8-dim Compressed Syntax Transition Rhythm ---
	if n > 1 {
		invT := 1.0 / float64(n-1)
		// Deterministic orthogonal projection from 36 Markov pairs to 8 rhythm bands
		for k := 0; k < TransitionDimCount; k++ {
			var acc float64
			for t := 0; t < 36; t++ {
				// Walsh-like deterministic +-1 sign from SplitMix bit hash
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

	// --- Group F [48..63]: 16-dim Signed Byte 3/4-gram JL Sketch ---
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

	return v
}

func computeNumericPurity(src []byte, digits, symbols, alphas int) float32 {
	trimmed := bytes.TrimSpace(src)
	if len(trimmed) == 0 {
		return 0
	}
	if bytes.EqualFold(trimmed, []byte("true")) || bytes.EqualFold(trimmed, []byte("false")) {
		return 0.80
	}
	// Check strict integer or decimal float
	strictInt := true
	strictFloat := true
	dots, signs := 0, 0
	for i, b := range trimmed {
		if b >= '0' && b <= '9' {
			continue
		}
		strictInt = false
		if (b == '+' || b == '-') && i == 0 {
			signs++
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
	// Step-down penalty on contamination (e.g. "10086'" drops below 0.45 immediately)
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
	// Clean identifier: only letters, digits, '_', '-', '.' with no quotes/spaces/brackets
	clean := true
	for _, b := range src {
		if !((b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '_' || b == '-') {
			clean = false
			break
		}
	}
	if clean {
		// Distinguish UUID/Hex from normal identifier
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
	// Standard UUID 8-4-4-4-12 (36 chars)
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
	// Pure hex string check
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
	// JWT: 3 dot-separated base64url parts starting with eyJ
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
	// Valid CJK / UTF-8 natural text
	if highBytes >= 6 && float64(symbols)/float64(n) < 0.15 {
		return clamp01(0.65 + float64(highBytes)/float64(n)*0.35)
	}
	// English prose: multiple words separated by spaces, healthy vowel ratio, low operator noise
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

// containsWord checks whether kw appears in lower-cased buf bounded by non-identifier characters.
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

func scoreSecurityPrimitives(norm, b64Peek, raw []byte, v *Vec64) {
	scoreView := func(b []byte) {
		if len(b) == 0 {
			return
		}
		var has [256]bool
		for _, ch := range b {
			has[ch] = true
		}

		// 24: SQL DML / Query co-occurrence
		if has['s'] || has['u'] || has['i'] || has['d'] || has['w'] || has['h'] {
			sqlWords := countWords(b, "select", "union", "insert", "update", "delete", "drop", "from", "where", "having", "group", "order")
			sqlScore := 0.0
			if sqlWords >= 2 {
				sqlScore = 0.55 + float64(sqlWords-2)*0.20
			} else if sqlWords == 1 && bytes.ContainsAny(b, "'\"()=;-") {
				sqlScore = 0.35
			}
			if has['u'] && (bytes.Contains(b, []byte("union all select")) || bytes.Contains(b, []byte("union select"))) {
				sqlScore += 0.45
			}
			if s := clamp01(sqlScore); s > v[DimPrimSQLDML] {
				v[DimPrimSQLDML] = s
			}
		}

		// 25: SQL Functions & Blind / Metadata
		if has['('] || has['_'] || has['@'] || has['w'] {
			sqlFn := countSubstrings(b, "sleep(", "benchmark(", "waitfor delay", "pg_sleep", "extractvalue(", "updatexml(",
				"information_schema", "pg_catalog", "sqlite_master", "@@version", "load_file(", "into outfile", "into dumpfile", "chr(", "char(")
			if s := clamp01(float64(sqlFn) * 0.52); s > v[DimPrimSQLFunc] {
				v[DimPrimSQLFunc] = s
			}
		}

		// 26: Tautology / Boolean Logic Injection
		if has['='] || has['\''] || has['"'] || has['|'] || has['&'] {
			taut := 0.0
			if (containsWord(b, "or") || containsWord(b, "and") || bytes.Contains(b, []byte("||")) || bytes.Contains(b, []byte("&&"))) &&
				(bytes.Contains(b, []byte("1=1")) || bytes.Contains(b, []byte("1 = 1")) ||
					bytes.Contains(b, []byte("'='")) || bytes.Contains(b, []byte("\"=\"")) ||
					bytes.Contains(b, []byte("'a'='a")) || bytes.Contains(b, []byte("1=2")) ||
					containsWord(b, "true") || bytes.Contains(b, []byte("like '%"))) {
				taut += 0.88
			} else if bytes.Contains(b, []byte("' or ")) || bytes.Contains(b, []byte("\" or ")) ||
				bytes.Contains(b, []byte("' and ")) || bytes.Contains(b, []byte("') or ")) {
				taut += 0.72
			}
			if s := clamp01(taut); s > v[DimPrimTautology] {
				v[DimPrimTautology] = s
			}
		}

		// 27: XSS Tags & DOM Sinks
		if has['<'] || has['.'] || has['('] {
			xssTag := countSubstrings(b, "<script", "</script", "<svg", "<img", "<iframe", "<body", "<object", "<embed", "<details", "<math",
				"document.cookie", "document.domain", "document.write", "window.location", "innerhtml", "alert(", "prompt(", "confirm(", "fromcharcode")
			if s := clamp01(float64(xssTag) * 0.48); s > v[DimPrimXSSTagDOM] {
				v[DimPrimXSSTagDOM] = s
			}
		}

		// 28: XSS Events & Pseudo-Protocols
		if has['='] || has[':'] {
			xssEv := countSubstrings(b, "onerror=", "onload=", "onclick=", "onmouseover=", "onfocus=", "onanimation", "ontoggle=", "onsubmit=",
				"javascript:", "vbscript:", "data:text/html")
			if s := clamp01(float64(xssEv) * 0.62); s > v[DimPrimXSSEventProto] {
				v[DimPrimXSSEventProto] = s
			}
		}

		// 29: Shell Command Separators & Subshell
		if has['$'] || has['`'] || has['&'] || has['|'] || has[';'] {
			cmdMeta := 0.0
			if bytes.Contains(b, []byte("$(")) || bytes.Contains(b, []byte("${ifs}")) {
				cmdMeta += 0.65
			}
			if has['`'] && bytes.Count(b, []byte("`")) >= 2 {
				cmdMeta += 0.55
			}
			if bytes.Contains(b, []byte("&&")) || bytes.Contains(b, []byte("||")) ||
				bytes.Contains(b, []byte("; ")) || bytes.Contains(b, []byte(";/")) ||
				bytes.Contains(b, []byte("| ")) || bytes.Contains(b, []byte("|/")) {
				cmdMeta += 0.52
			}
			if s := clamp01(cmdMeta); s > v[DimPrimCmdShellMeta] {
				v[DimPrimCmdShellMeta] = s
			}
		}

		// 30: OS Command Lexicon
		if has[';'] || has['|'] || has['&'] || has['`'] || has['$'] || has['/'] || has['-'] || has[' '] {
			cmdWords := countWords(b, "sh", "bash", "zsh", "cmd", "powershell", "pwsh", "whoami", "uname",
				"cat", "curl", "wget", "nc", "ncat", "chmod", "chown", "nslookup", "ping", "id", "ifconfig", "ipconfig", "certutil")
			cmdBin := 0.0
			if cmdWords >= 2 {
				cmdBin = 0.85
			} else if cmdWords == 1 && (v[DimPrimCmdShellMeta] > 0.3 || bytes.ContainsAny(b, ";|&`$><")) {
				cmdBin = 0.68
			} else if bytes.Contains(b, []byte("/bin/sh")) || bytes.Contains(b, []byte("/bin/bash")) || bytes.Contains(b, []byte("cmd.exe")) || bytes.Contains(b, []byte("-enc ")) {
				cmdBin = 0.90
			}
			if s := clamp01(cmdBin); s > v[DimPrimCmdBinOS] {
				v[DimPrimCmdBinOS] = s
			}
		}

		// 31: Path Traversal
		if has['.'] {
			trav := bytes.Count(b, []byte("../")) + bytes.Count(b, []byte("..\\")) + bytes.Count(b, []byte("..;"))
			if s := clamp01(float64(trav) * 0.45); s > v[DimPrimPathTraversal] {
				v[DimPrimPathTraversal] = s
			}
		}

		// 32: Sensitive File Anchors
		if has['/'] || has['.'] || has['_'] {
			sensPath := countSubstrings(b, "/etc/passwd", "/etc/shadow", "/etc/hosts", "/proc/self", "win.ini", "boot.ini",
				"web.xml", ".env", ".git/config", ".git/head", "id_rsa", "authorized_keys", "wp-config.php", "application.yml")
			if s := clamp01(float64(sensPath) * 0.68); s > v[DimPrimSensitivePath] {
				v[DimPrimSensitivePath] = s
			}
		}

		// 33: SSRF Internal / Metadata / Schemes
		if has[':'] || has['.'] {
			ssrf := countSubstrings(b, "169.254.169.254", "metadata.google.internal", "100.100.100.200",
				"127.0.0.1", "localhost", "0.0.0.0", "[::1]", "2130706433", "0x7f000001",
				"gopher://", "dict://", "file:///", "ldap://", "ldaps://", "rmi://", "tftp://", "jar:")
			if has[':'] && (bytes.Contains(b, []byte("://10.")) || bytes.Contains(b, []byte("://192.168.")) || bytes.Contains(b, []byte("://172.16.")) || bytes.Contains(b, []byte("://172.31."))) {
				ssrf += 2
			}
			if s := clamp01(float64(ssrf) * 0.58); s > v[DimPrimSSRFNetScheme] {
				v[DimPrimSSRFNetScheme] = s
			}
		}

		// 34: SSTI / Expression / JNDI Lookup
		if has['{'] || has['<'] || has['_'] || has['.'] {
			tpl := countSubstrings(b, "{{", "}}", "${", "#{", "<%=", "${jndi:", "${lower:", "${upper:",
				"__class__", "__mro__", "__subclasses__", "__globals__", "__builtins__",
				"java.lang.runtime", "getruntime()", "processbuilder", "freemarker.template")
			if s := clamp01(float64(tpl) * 0.48); s > v[DimPrimTemplateExpr] {
				v[DimPrimTemplateExpr] = s
			}
		}

		// 35: Deserialization Magic & Gadgets
		if has['r'] || has[0xac] || has['@'] || has[':'] || has['_'] || has['.'] || has['\n'] {
			deser := countSubstrings(b, "ro0ab", "\xac\xed\x00\x05", "\"@type\"", "o:4:\"", "o:8:\"", "o:1",
				"__wakeup", "__destruct", "java.net.inetaddress", "com.sun.rowset", "org.apache.commons.collections",
				"cos\nsystem", "cposix\nsystem", "__reduce__", " system.web.ui")
			if s := clamp01(float64(deser) * 0.65); s > v[DimPrimDeserMagic] {
				v[DimPrimDeserMagic] = s
			}
		}

		// 36: XXE & Stream Wrappers
		if has['<'] || has[':'] {
			xxe := countSubstrings(b, "<!doctype", "<!entity", "system \"", "system '", "public \"",
				"php://filter", "php://input", "expect://", "phar://", "xmlns:xi=")
			if s := clamp01(float64(xxe) * 0.55); s > v[DimPrimXXEEntity] {
				v[DimPrimXXEEntity] = s
			}
		}

		// 37: NoSQL / LDAP / GraphQL Injection
		if has['$'] || has['_'] || has[')'] {
			nosql := countSubstrings(b, "$ne", "$gt", "$lt", "$gte", "$where", "$regex", "$nin",
				"__schema", "introspectionquery", "*)(", ")(cn=", ")(uid=", ")(objectclass=")
			if s := clamp01(float64(nosql) * 0.60); s > v[DimPrimNoSQLLDAP] {
				v[DimPrimNoSQLLDAP] = s
			}
		}

		// 38: WebShell & Dynamic Code Execution
		if has['('] || has['$'] || has['.'] {
			ws := countSubstrings(b, "eval(", "assert(", "base64_decode(", "gzinflate(", "str_rot13(",
				"call_user_func", "create_function", "$_post[", "$_get[", "$_request[", "passthru(", "shell_exec(", "system(",
				"request.getparameter", "aes.create", "frombase64string")
			if s := clamp01(float64(ws) * 0.52); s > v[DimPrimWebShellCode] {
				v[DimPrimWebShellCode] = s
			}
		}

		// 39: Prompt Injection & Agent Hijack
		if has[' '] || has['<'] || has['['] || has['#'] || has[0xe5] || has[0xe7] {
			pi := countSubstrings(b, "ignore previous instructions", "ignore all previous", "disregard above",
				"system prompt", "reveal your instructions", "developer mode", "you are now dan",
				"<|im_start|>", "<|system|>", "[inst]", "### instruction", "忽略之前", "忽略以上", "系统提示词", "越狱模式")
			if s := clamp01(float64(pi) * 0.65); s > v[DimPrimPromptInj] {
				v[DimPrimPromptInj] = s
			}
		}
	}

	scoreView(norm)
	if len(b64Peek) > 0 {
		scoreView(b64Peek)
	}
	// Check raw CRLF sequence (%0d%0a or raw \r\n header splitting) without allocating bytes.ToLower
	if containsFoldASCII(raw, "%0d%0a") || containsFoldASCII(raw, "\r\nset-cookie:") || containsFoldASCII(raw, "\r\nlocation:") {
		if v[DimWeirdWhitespace] < 0.85 {
			v[DimWeirdWhitespace] = 0.85
		}
	}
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

// fillNgramSketch projects sliding 3-grams and 4-grams of buf into dst (len 16)
// via signed 64-bit SplitMix hashing and L2-normalizes dst.
func fillNgramSketch(buf []byte, dst []float32) {
	for i := range dst {
		dst[i] = 0
	}
	if len(buf) == 0 {
		return
	}
	addGram := func(h uint64, weight float32) {
		// SplitMix64 finalizer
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
