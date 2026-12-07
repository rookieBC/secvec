package secvec

import (
	"bytes"
	"math"
	"strconv"
	"strings"
)

// ParamLocation identifies where a parameter was extracted in an HTTP message.
type ParamLocation string

const (
	LocPath   ParamLocation = "path"
	LocQuery  ParamLocation = "query"
	LocBody   ParamLocation = "body"
	LocHeader ParamLocation = "header"
	LocCookie ParamLocation = "cookie"
)

// ParamSlot holds a single extracted HTTP parameter and its 64d PayloadVec.
type ParamSlot struct {
	Location ParamLocation `json:"location"`
	Name     string        `json:"name"`
	Value    string        `json:"value"`
	Vec      Vec64         `json:"vec"`
}

// FlowMeta supplies optional out-of-band telemetry (e.g. measured round-trip latency).
type FlowMeta struct {
	LatencyMs float64
}

// FlowDissection contains the structured parse of an HTTP Request/Response pair,
// every extracted parameter's individual PayloadVec, the pooled request PayloadVec,
// and the 64-dimensional FlowVec.
type FlowDissection struct {
	Method           string      `json:"method"`
	RawPath          string      `json:"raw_path"`
	EndpointTemplate string      `json:"endpoint_template"`
	StatusCode       int         `json:"status_code"`
	ContentType      string      `json:"content_type"`
	RespContentType  string      `json:"resp_content_type"`
	Params           []ParamSlot `json:"params"`
	AggPayloadVec    Vec64       `json:"agg_payload_vec"`
	FlowVec          Vec64       `json:"flow_vec"`
}

// EmbedRequest computes FlowVec for a standalone raw HTTP request (no response yet).
func EmbedRequest(rawReq []byte) Vec64 {
	return DissectHTTP(rawReq, nil, FlowMeta{}).FlowVec
}

// EmbedResponse computes FlowVec for a standalone raw HTTP response.
func EmbedResponse(rawResp []byte) Vec64 {
	return DissectHTTP(nil, rawResp, FlowMeta{}).FlowVec
}

// EmbedFlow computes FlowVec for a raw HTTP request + response transaction.
func EmbedFlow(rawReq, rawResp []byte, meta FlowMeta) Vec64 {
	return DissectHTTP(rawReq, rawResp, meta).FlowVec
}

// DissectHTTP parses rawReq and/or rawResp in pure Go (zero external deps),
// embeds extracted parameters serially, aggregates AggPayloadVec via max-margin pooling,
// and populates the 64-dimensional explainable FlowVec.
func DissectHTTP(rawReq, rawResp []byte, meta FlowMeta) FlowDissection {
	var fd FlowDissection
	var fv Vec64
	var sketchTokens []string
	var structRoles []int // sequence of structural tokens for grey-box transition [40..47]

	// ==================== 1. Parse HTTP Request ====================
	if len(rawReq) > 0 {
		head, body := splitHTTPHeadBody(rawReq)
		lines := bytes.Split(head, []byte("\n"))
		if len(lines) > 0 {
			reqLine := bytes.TrimRight(lines[0], "\r")
			m, target := parseRequestLine(reqLine)
			fd.Method = m
			fv[FlowDimMethodCode] = encodeMethodRisk(m)
			sketchTokens = append(sketchTokens, "M:"+m)
			structRoles = append(structRoles, 0)

			rawPath, rawQuery := splitPathQuery(target)
			fd.RawPath = string(rawPath)
			tpl, depth, dynCount, pathParams := normalizePath(rawPath)
			fd.EndpointTemplate = m + " " + tpl
			sketchTokens = append(sketchTokens, "P:"+tpl)

			if depth > 0 {
				fv[FlowDimPathDepth] = clamp01(float64(depth) / 8.0)
				fv[FlowDimPathDynRatio] = clamp01(float64(dynCount) / float64(depth))
			}
			scorePathSignals(rawPath, &fv)

			for _, pp := range pathParams {
				fd.Params = append(fd.Params, ParamSlot{
					Location: LocPath,
					Name:     pp[0],
					Value:    pp[1],
					Vec:      EmbedPayloadString(pp[1]),
				})
				structRoles = append(structRoles, 1)
			}

			if len(rawQuery) > 0 {
				qCount := extractKVQuery(rawQuery, LocQuery, &fd.Params, 32)
				fv[FlowDimQueryParamCount] = clamp01(float64(qCount) / 16.0)
				for i := 0; i < qCount && i < 8; i++ {
					structRoles = append(structRoles, 2)
				}
			}
		}

		// Request Headers
		hdrCount := 0
		hasAcceptLang, hasSecFetch := false, false
		uaVal := ""
		for i := 1; i < len(lines); i++ {
			ln := bytes.TrimRight(lines[i], "\r")
			if len(ln) == 0 {
				continue
			}
			colon := bytes.IndexByte(ln, ':')
			if colon <= 0 {
				continue
			}
			hdrCount++
			kLower := strings.ToLower(strings.TrimSpace(string(ln[:colon])))
			val := strings.TrimSpace(string(ln[colon+1:]))
			sketchTokens = append(sketchTokens, "H:"+kLower)
			structRoles = append(structRoles, 3)

			switch kLower {
			case "content-type":
				fd.ContentType = strings.ToLower(val)
				if strings.Contains(fd.ContentType, "multipart/form-data") || strings.Contains(fd.ContentType, "octet-stream") {
					fv[FlowDimIsUpload] = 1.0
				}
			case "user-agent":
				uaVal = val
				fd.Params = append(fd.Params, ParamSlot{
					Location: LocHeader, Name: "user-agent", Value: val, Vec: EmbedPayloadString(val),
				})
			case "accept-language":
				hasAcceptLang = true
			case "sec-fetch-mode", "sec-ch-ua":
				hasSecFetch = true
			case "authorization", "x-api-key", "x-auth-token":
				fv[FlowDimHasAuthCred] = 1.0
				fd.Params = append(fd.Params, ParamSlot{
					Location: LocHeader, Name: kLower, Value: val, Vec: EmbedPayloadString(val),
				})
			case "cookie":
				if fv[FlowDimHasAuthCred] < 0.8 {
					fv[FlowDimHasAuthCred] = 0.8
				}
				extractCookies(val, &fd.Params, 16)
			case "referer", "origin", "x-forwarded-for", "x-real-ip", "x-original-url", "x-rewrite-url", "host":
				if kLower != "host" || strings.ContainsAny(val, "'\"${}<>;/\\") {
					fd.Params = append(fd.Params, ParamSlot{
						Location: LocHeader, Name: kLower, Value: val, Vec: EmbedPayloadString(val),
					})
				}
			default:
				if strings.HasPrefix(kLower, "x-") && len(fd.Params) < 48 {
					fd.Params = append(fd.Params, ParamSlot{
						Location: LocHeader, Name: kLower, Value: val, Vec: EmbedPayloadString(val),
					})
				}
			}
		}
		fv[FlowDimHeaderRichness] = clamp01(float64(hdrCount) / 18.0)
		scoreUserAgent(uaVal, hasAcceptLang, hasSecFetch, hdrCount, &fv)

		// Request Body
		fv[FlowDimReqBytesLog] = clamp01(math.Log1p(float64(len(body))) / math.Log1p(65536.0))
		if len(body) > 0 {
			bodyTrim := bytes.TrimSpace(body)
			bodyParams, maxDepth := extractBodyParams(bodyTrim, fd.ContentType, &fd.Params, &sketchTokens, 36)
			fv[FlowDimBodyParamCount] = clamp01(float64(bodyParams) / 20.0)
			fv[FlowDimStructDepth] = clamp01(float64(maxDepth) / 6.0)
			structRoles = append(structRoles, 4)
		}

		// Pool parameter PayloadVecs via Max-Margin Pooling
		if len(fd.Params) > 0 {
			fd.AggPayloadVec = poolParamVectors(fd.Params, &fv)
		}
	}

	// ==================== 2. Parse HTTP Response ====================
	if len(rawResp) > 0 {
		fv[FlowDimHasResponse] = 1.0
		head, body := splitHTTPHeadBody(rawResp)
		lines := bytes.Split(head, []byte("\n"))
		if len(lines) > 0 {
			status := parseStatusCode(bytes.TrimRight(lines[0], "\r"))
			fd.StatusCode = status
			sketchTokens = append(sketchTokens, "S:"+strconv.Itoa(status/100)+"xx")
			switch {
			case status >= 200 && status < 300:
				fv[FlowDimStatus2xx] = 1.0
			case status >= 300 && status < 400:
				fv[FlowDimStatus3xx] = 1.0
			case status == 401 || status == 403:
				fv[FlowDimStatus401_403] = 1.0
			case status == 404:
				fv[FlowDimStatus404] = 1.0
			case status >= 500 && status < 600:
				fv[FlowDimStatus5xx] = 1.0
			}
		}

		for i := 1; i < len(lines); i++ {
			ln := bytes.TrimRight(lines[i], "\r")
			colon := bytes.IndexByte(ln, ':')
			if colon <= 0 {
				continue
			}
			kLower := strings.ToLower(strings.TrimSpace(string(ln[:colon])))
			valLower := strings.ToLower(strings.TrimSpace(string(ln[colon+1:])))
			sketchTokens = append(sketchTokens, "RH:"+kLower)
			structRoles = append(structRoles, 5)
			switch kLower {
			case "content-type":
				fd.RespContentType = valLower
			case "www-authenticate":
				fv[FlowDimAuthChallenge] = 1.0
			case "location":
				if strings.Contains(valLower, "login") || strings.Contains(valLower, "auth") || strings.Contains(valLower, "sso") {
					fv[FlowDimAuthChallenge] = 0.9
				}
			case "content-disposition":
				if strings.Contains(valLower, "attachment") || strings.Contains(valLower, "filename=") {
					fv[FlowDimBulkExportSignal] = 0.95
				}
			}
		}

		fv[FlowDimRespBytesLog] = clamp01(math.Log1p(float64(len(body))) / math.Log1p(131072.0))
		if len(rawReq) > 0 {
			ratio := math.Log1p(float64(len(body))) - math.Log1p(float64(len(rawReq)))
			if ratio > 0 {
				fv[FlowDimAmpRatio] = clamp01(ratio / 6.0)
			}
		}
		if meta.LatencyMs > 0 {
			fv[FlowDimLatencyLog] = clamp01(math.Log1p(meta.LatencyMs) / math.Log1p(10000.0))
		}

		analyzeResponseBody(body, fd.RespContentType, &fv, &sketchTokens)

		// Joint Request-Response Attack Coupling [FlowDimReqRespCoupling]
		reqAtk := float64(fv[FlowDimMaxParamAttack])
		if fv[FlowDimDebugMetaProbe] > float32(reqAtk) {
			reqAtk = float64(fv[FlowDimDebugMetaProbe])
		}
		respBad := math.Max(
			math.Max(float64(fv[FlowDimEchoCmdOutput]), float64(fv[FlowDimLeakSecretEnv])),
			math.Max(float64(fv[FlowDimLeakStackSQL]), float64(fv[FlowDimLeakDirListing])),
		)
		if fv[FlowDimStatus2xx] > 0.5 && fv[FlowDimAmpRatio] > 0.65 && reqAtk > 0.45 {
			respBad = math.Max(respBad, 0.75)
		}
		fv[FlowDimReqRespCoupling] = clamp01(math.Sqrt(reqAtk * respBad))
	}

	// ==================== 3. Grey-box Structural Rhythm [40..47] ====================
	if len(structRoles) > 1 {
		var stTrans [36]int
		for i := 1; i < len(structRoles); i++ {
			a, b := structRoles[i-1]%6, structRoles[i]%6
			stTrans[a*6+b]++
		}
		inv := 1.0 / float64(len(structRoles)-1)
		for k := 0; k < TransitionDimCount; k++ {
			var acc float64
			for t := 0; t < 36; t++ {
				sign := 1.0
				if ((k*37 + t*97) & 2) != 0 {
					sign = -1.0
				}
				acc += sign * float64(stTrans[t]) * inv
			}
			fv[TransitionDimStart+k] = float32(math.Max(-1, math.Min(1, acc*1.6)))
		}
	}

	// ==================== 4. Opaque Route/Header/Schema Sketch [48..63] ====================
	fillTokenSketch(sketchTokens, fv[SketchDimStart:SketchDimStart+SketchDimCount])

	fd.FlowVec = fv
	return fd
}

func splitHTTPHeadBody(raw []byte) (head, body []byte) {
	if idx := bytes.Index(raw, []byte("\r\n\r\n")); idx >= 0 {
		return raw[:idx], raw[idx+4:]
	}
	if idx := bytes.Index(raw, []byte("\n\n")); idx >= 0 {
		return raw[:idx], raw[idx+2:]
	}
	return raw, nil
}

func parseRequestLine(line []byte) (method, target string) {
	sp1 := bytes.IndexByte(line, ' ')
	if sp1 <= 0 {
		return "GET", string(line)
	}
	method = strings.ToUpper(string(line[:sp1]))
	rest := bytes.TrimLeft(line[sp1+1:], " ")
	sp2 := bytes.IndexByte(rest, ' ')
	if sp2 < 0 {
		return method, string(rest)
	}
	return method, string(rest[:sp2])
}

func splitPathQuery(target string) (pathPart, queryPart []byte) {
	// Strip scheme://host if proxy-form URI
	if idx := strings.Index(target, "://"); idx > 0 {
		rest := target[idx+3:]
		if sl := strings.IndexByte(rest, '/'); sl >= 0 {
			target = rest[sl:]
		} else {
			target = "/"
		}
	}
	if q := strings.IndexByte(target, '?'); q >= 0 {
		return []byte(target[:q]), []byte(target[q+1:])
	}
	return []byte(target), nil
}

func encodeMethodRisk(m string) float32 {
	switch m {
	case "GET", "HEAD", "OPTIONS":
		return 0.15
	case "POST":
		return 0.65
	case "PUT", "PATCH":
		return 0.80
	case "DELETE":
		return 0.92
	default:
		return 1.0 // TRACE, CONNECT, PROPFIND, arbitrary custom verb
	}
}

func normalizePath(rawPath []byte) (tpl string, depth, dynCount int, dynParams [][2]string) {
	p := string(rawPath)
	if p == "" || p == "/" {
		return "/", 0, 0, nil
	}
	parts := strings.Split(strings.Trim(p, "/"), "/")
	normParts := make([]string, 0, len(parts))
	for i, seg := range parts {
		if seg == "" {
			continue
		}
		depth++
		switch {
		case isAllDigits(seg):
			normParts = append(normParts, "{int}")
			dynCount++
			dynParams = append(dynParams, [2]string{"path." + strconv.Itoa(i), seg})
		case isUUIDSeg(seg):
			normParts = append(normParts, "{uuid}")
			dynCount++
			dynParams = append(dynParams, [2]string{"path." + strconv.Itoa(i), seg})
		case len(seg) >= 16 && isAllHex(seg):
			normParts = append(normParts, "{hex}")
			dynCount++
			dynParams = append(dynParams, [2]string{"path." + strconv.Itoa(i), seg})
		case strings.ContainsAny(seg, "'\"<>()${};|%") || seg == "..":
			normParts = append(normParts, "{suspect}")
			dynCount++
			dynParams = append(dynParams, [2]string{"path." + strconv.Itoa(i), seg})
		default:
			normParts = append(normParts, strings.ToLower(seg))
		}
	}
	return "/" + strings.Join(normParts, "/"), depth, dynCount, dynParams
}

func isAllDigits(s string) bool {
	if len(s) == 0 {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func isAllHex(s string) bool {
	for i := 0; i < len(s); i++ {
		if unhex(s[i]) < 0 {
			return false
		}
	}
	return len(s) > 0
}

func isUUIDSeg(s string) bool {
	if len(s) != 36 || s[8] != '-' || s[13] != '-' || s[18] != '-' || s[23] != '-' {
		return false
	}
	for i := 0; i < 36; i++ {
		if i == 8 || i == 13 || i == 18 || i == 23 {
			continue
		}
		if unhex(s[i]) < 0 {
			return false
		}
	}
	return true
}

func scorePathSignals(rawPath []byte, fv *Vec64) {
	lp := strings.ToLower(string(rawPath))
	for _, ext := range []string{".js", ".css", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".woff", ".woff2", ".ttf", ".map"} {
		if strings.HasSuffix(lp, ext) {
			fv[FlowDimIsStaticExt] = 1.0
			break
		}
	}
	for _, tok := range []string{"/admin", "/manage", "/console", "/internal", "/system", "/config", "/role", "/permission", ".php", ".jsp", ".asp", ".aspx", "/cgi-bin"} {
		if strings.Contains(lp, tok) {
			fv[FlowDimIsScriptAdmin] = 0.90
			break
		}
	}
	for _, tok := range []string{"/export", "/download", "/backup", "/dump", ".sql", ".bak", ".zip", ".tar.gz"} {
		if strings.Contains(lp, tok) {
			fv[FlowDimBulkExportSignal] = 0.90
			break
		}
	}
	for _, tok := range []string{"/.env", "/.git", "/actuator", "/swagger", "/openapi", "/api-docs", "/debug", "/phpinfo", "/server-status", "/.well-known", "/metrics", "/pprof", "/graphql"} {
		if strings.Contains(lp, tok) {
			fv[FlowDimDebugMetaProbe] = 0.95
			break
		}
	}
}

func extractKVQuery(raw []byte, loc ParamLocation, out *[]ParamSlot, limit int) int {
	pairs := bytes.Split(raw, []byte("&"))
	cnt := 0
	for _, p := range pairs {
		if len(p) == 0 {
			continue
		}
		cnt++
		if len(*out) >= limit {
			continue
		}
		eq := bytes.IndexByte(p, '=')
		var k, v string
		if eq >= 0 {
			k = string(p[:eq])
			v = string(p[eq+1:])
		} else {
			k = "_raw"
			v = string(p)
		}
		// Replace '+' with space in query/form values before embedding
		vClean := strings.ReplaceAll(v, "+", " ")
		*out = append(*out, ParamSlot{
			Location: loc,
			Name:     k,
			Value:    v,
			Vec:      EmbedPayloadString(vClean),
		})
	}
	return cnt
}

func extractCookies(cookieHdr string, out *[]ParamSlot, limit int) {
	parts := strings.Split(cookieHdr, ";")
	for _, p := range parts {
		if len(*out) >= limit {
			return
		}
		p = strings.TrimSpace(p)
		eq := strings.IndexByte(p, '=')
		if eq <= 0 {
			continue
		}
		k := p[:eq]
		v := p[eq+1:]
		*out = append(*out, ParamSlot{
			Location: LocCookie,
			Name:     k,
			Value:    v,
			Vec:      EmbedPayloadString(v),
		})
	}
}

func scoreUserAgent(ua string, hasAcceptLang, hasSecFetch bool, hdrCount int, fv *Vec64) {
	lu := strings.ToLower(ua)
	if lu == "" {
		fv[FlowDimScannerToolUA] = 0.70
		return
	}
	for _, tool := range []string{"sqlmap", "nuclei", "nikto", "nmap", "masscan", "zgrab", "gobuster", "dirbuster", "ffuf", "xray", "awvs", "burp", "curl/", "wget/", "python-requests", "python-httpx", "aiohttp", "go-http-client", "okhttp", "axios/", "claude", "gpt", "agent"} {
		if strings.Contains(lu, tool) {
			fv[FlowDimScannerToolUA] = 0.95
			return
		}
	}
	if strings.Contains(lu, "mozilla/5.0") && (strings.Contains(lu, "applewebkit") || strings.Contains(lu, "gecko")) {
		score := 0.55
		if hasAcceptLang {
			score += 0.25
		}
		if hasSecFetch || hdrCount >= 7 {
			score += 0.20
		}
		fv[FlowDimBrowserUALike] = clamp01(score)
	}
}

// extractBodyParams extracts leaf values from JSON, URL-encoded forms, XML, or raw bodies
// using a lightweight single-pass scanner without encoding/json reflection overhead.
func extractBodyParams(body []byte, contentType string, out *[]ParamSlot, sketchTokens *[]string, limit int) (count, maxDepth int) {
	if len(body) == 0 {
		return 0, 0
	}
	if (body[0] == '{' || body[0] == '[') || strings.Contains(contentType, "json") {
		return scanJSONLeaves(body, out, sketchTokens, limit)
	}
	if strings.Contains(contentType, "x-www-form-urlencoded") || (bytes.Contains(body, []byte("=")) && !bytes.ContainsAny(body, "<>\n")) {
		cnt := extractKVQuery(body, LocBody, out, limit)
		return cnt, 1
	}
	// XML or multipart or raw payload
	if len(*out) < limit {
		*out = append(*out, ParamSlot{
			Location: LocBody,
			Name:     "_body",
			Value:    string(body[:minInt(len(body), 512)]),
			Vec:      EmbedPayload(body),
		})
	}
	depth := bytes.Count(body[:minInt(len(body), 1024)], []byte("<")) / 2
	if depth > 6 {
		depth = 6
	}
	return 1, depth
}

func scanJSONLeaves(b []byte, out *[]ParamSlot, sketchTokens *[]string, limit int) (count, maxDepth int) {
	depth := 0
	n := len(b)
	var lastKey string
	expectVal := false

	for i := 0; i < n; {
		c := b[i]
		switch c {
		case '{', '[':
			depth++
			if depth > maxDepth {
				maxDepth = depth
			}
			expectVal = (c == '[')
			i++
		case '}', ']':
			if depth > 0 {
				depth--
			}
			expectVal = false
			i++
		case ':':
			expectVal = true
			i++
		case ',':
			expectVal = false
			i++
		case '"':
			strVal, next := readJSONString(b, i)
			i = next
			// Peek ahead skipping whitespace to see if ':' follows (meaning this string is a key!)
			j := i
			for j < n && (b[j] == ' ' || b[j] == '\t' || b[j] == '\r' || b[j] == '\n') {
				j++
			}
			if j < n && b[j] == ':' {
				lastKey = strVal
				*sketchTokens = append(*sketchTokens, "JK:"+strings.ToLower(strVal))
			} else {
				count++
				if len(*out) < limit {
					k := lastKey
					if k == "" {
						k = "json_item"
					}
					*out = append(*out, ParamSlot{
						Location: LocBody, Name: k, Value: strVal, Vec: EmbedPayloadString(strVal),
					})
				}
				expectVal = false
			}
		default:
			if expectVal && ((c >= '0' && c <= '9') || c == '-' || c == 't' || c == 'f' || c == 'n') {
				start := i
				for i < n && b[i] != ',' && b[i] != '}' && b[i] != ']' && b[i] > ' ' {
					i++
				}
				lit := string(b[start:i])
				count++
				if len(*out) < limit && lit != "null" {
					k := lastKey
					if k == "" {
						k = "json_scalar"
					}
					*out = append(*out, ParamSlot{
						Location: LocBody, Name: k, Value: lit, Vec: EmbedPayloadString(lit),
					})
				}
				expectVal = false
			} else {
				i++
			}
		}
	}
	return count, maxDepth
}

func readJSONString(b []byte, startQuote int) (string, int) {
	var sb strings.Builder
	i := startQuote + 1
	for i < len(b) {
		c := b[i]
		if c == '\\' && i+1 < len(b) {
			sb.WriteByte(b[i])
			sb.WriteByte(b[i+1])
			i += 2
			continue
		}
		if c == '"' {
			return sb.String(), i + 1
		}
		sb.WriteByte(c)
		i++
	}
	return sb.String(), len(b)
}

func poolParamVectors(params []ParamSlot, fv *Vec64) Vec64 {
	var maxAtk, maxEnt float32
	anomalous := 0
	bestIdx := 0
	bestRisk := float32(-1)

	for idx, p := range params {
		pv := p.Vec
		if pv[DimShannonEntropy] > maxEnt {
			maxEnt = pv[DimShannonEntropy]
		}
		var pAtk float32
		for d := 24; d < 40; d++ {
			if pv[d] > pAtk {
				pAtk = pv[d]
			}
		}
		if pAtk > maxAtk {
			maxAtk = pAtk
		}
		clean := pv[DimNumericPurity] > 0.8 || pv[DimAlphaIdentPurity] > 0.8 || pv[DimHashLike] > 0.85
		if !clean && (pAtk > 0.25 || pv[DimQuoteImbalance] > 0.4 || pv[DimSymbolRichness] > 0.25) {
			anomalous++
		}
		risk := pAtk*2.0 + pv[DimQuoteImbalance]*0.5 + pv[DimBracketNesting]*0.4 + pv[DimSymbolRichness]*0.4
		if risk > bestRisk {
			bestRisk = risk
			bestIdx = idx
		}
	}

	fv[FlowDimMaxParamAttack] = maxAtk
	fv[FlowDimMaxParamEntropy] = maxEnt
	fv[FlowDimParamAnomalyFrac] = clamp01(float64(anomalous) / float64(len(params)))

	// Max-Margin Pooling: preserve explicit attack maximums across all params while blending with highest-risk param
	agg := params[bestIdx].Vec
	for _, p := range params {
		for d := 16; d < 40; d++ {
			if p.Vec[d] > agg[d] {
				agg[d] = p.Vec[d]
			}
		}
	}
	return agg
}

func parseStatusCode(statusLine []byte) int {
	sp := bytes.IndexByte(statusLine, ' ')
	if sp < 0 || sp+4 > len(statusLine) {
		return 0
	}
	rest := bytes.TrimLeft(statusLine[sp+1:], " ")
	if len(rest) < 3 {
		return 0
	}
	code, err := strconv.Atoi(string(rest[:3]))
	if err != nil {
		return 0
	}
	return code
}

func analyzeResponseBody(body []byte, respCT string, fv *Vec64, sketchTokens *[]string) {
	if len(body) == 0 {
		return
	}
	sample := body
	if len(sample) > 4096 {
		sample = sample[:4096]
	}
	trim := bytes.TrimSpace(sample)
	if len(trim) == 0 {
		return
	}

	looksJSON := trim[0] == '{' || trim[0] == '['
	looksHTML := hasPrefixFold(trim, "<!doctype html") || hasPrefixFold(trim, "<html") || bytes.Contains(trim[:minInt(len(trim), 256)], []byte("<head")) || bytes.Contains(trim[:minInt(len(trim), 256)], []byte("<body"))

	if looksJSON || strings.Contains(respCT, "json") {
		fv[FlowDimRespIsJSON] = 1.0
	}
	if looksHTML || strings.Contains(respCT, "html") {
		fv[FlowDimRespIsHTML] = 1.0
	}
	if (strings.Contains(respCT, "json") && looksHTML) || (strings.Contains(respCT, "image/") && (looksHTML || looksJSON)) {
		fv[FlowDimMIMEMismatch] = 1.0
	}

	lower := bytes.ToLower(sample)
	fn := float64(len(sample))

	// HTML tag & script ratio
	tagCnt := bytes.Count(lower, []byte("<")) + bytes.Count(lower, []byte(">"))
	scrCnt := bytes.Count(lower, []byte("<script")) * 16
	fv[FlowDimHTMLScriptRatio] = clamp01(float64(tagCnt+scrCnt) / fn * 3.0)

	// JSON key repetition density (captures bulk record arrays)
	colonQuotes := bytes.Count(sample, []byte("\":"))
	fv[FlowDimJSONKeyDensity] = clamp01(float64(colonQuotes) / math.Max(fn/24.0, 4.0))

	// Extract top response JSON keys into sketchTokens for response-shape clustering
	if looksJSON {
		extractResponseSchemaKeys(sample, sketchTokens, 16)
	}

	// Line delimiter regularity (/etc/passwd x:0:0: or repetitive table rows)
	lines := bytes.Split(sample, []byte("\n"))
	if len(lines) >= 4 {
		colonLines := 0
		for _, ln := range lines {
			if bytes.Count(ln, []byte(":")) >= 5 {
				colonLines++
			}
		}
		fv[FlowDimLineRegularity] = clamp01(float64(colonLines)/float64(len(lines)) + float64(len(lines))/80.0*0.3)
	}

	// Leak 1: Stack trace / SQL error / Debug leak (CWE-209)
	stackHits := countSubstrings(lower,
		"sql syntax", "mysql_fetch", "ora-0", "postgresql query failed", "sqlite3::sqlexception", "unclosed quotation mark",
		"traceback (most recent call last)", "exception in thread", "at java.", "at org.springframework",
		"referenceerror:", "typeerror:", "syntaxerror:", "fatal error:", "stack trace:", "panic: runtime error")
	fv[FlowDimLeakStackSQL] = clamp01(float64(stackHits) * 0.55)

	// Leak 2: Secrets / .env / Cloud credentials / Private keys (CWE-200)
	secHits := countSubstrings(lower,
		"-----begin rsa private key", "-----begin openssh private key", "-----begin private key",
		"aws_secret_access_key", "aws_access_key_id", "akia", "db_password=", "database_url=",
		"redis_password", "jwt_secret", "api_secret", "\"private_key\":")
	fv[FlowDimLeakSecretEnv] = clamp01(float64(secHits) * 0.60)

	// Leak 3: Directory listing (CWE-548)
	dirHits := countSubstrings(lower, "index of /", "<title>index of", "parent directory</a>", "directory listing for /")
	fv[FlowDimLeakDirListing] = clamp01(float64(dirHits) * 0.65)

	// Leak 4: Command execution echo (uid=0(root), /etc/passwd, ipconfig)
	echoHits := countSubstrings(lower,
		"uid=", "gid=", "groups=", "root:x:0:0:", "daemon:x:", "/bin/bash", "/sbin/nologin",
		"windows ip configuration", "volume serial number", "directory of c:\\", "total 0\ndrwx")
	fv[FlowDimEchoCmdOutput] = clamp01(float64(echoHits) * 0.55)
}

func extractResponseSchemaKeys(sample []byte, sketchTokens *[]string, limit int) {
	added := 0
	for i := 0; i < len(sample) && added < limit; i++ {
		if sample[i] == '"' {
			key, next := readJSONString(sample, i)
			i = next
			j := i
			for j < len(sample) && sample[j] <= ' ' {
				j++
			}
			if j < len(sample) && sample[j] == ':' && len(key) <= 32 {
				*sketchTokens = append(*sketchTokens, "RK:"+strings.ToLower(key))
				added++
			}
		}
	}
}

func fillTokenSketch(tokens []string, dst []float32) {
	for i := range dst {
		dst[i] = 0
	}
	for _, tok := range tokens {
		var h uint64 = 0xcbf29ce484222325
		for i := 0; i < len(tok); i++ {
			h = (h ^ uint64(tok[i])) * 0x100000001b3
		}
		h ^= h >> 30
		h *= 0xbf58476d1ce4e5b9
		h ^= h >> 31
		bucket := int(h & 15)
		sign := float32(1.0)
		if (h>>7)&1 == 1 {
			sign = -1.0
		}
		dst[bucket] += sign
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

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}
