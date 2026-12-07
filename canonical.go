package secvec

import "encoding/base64"

const maxScanWindow = 1024 // Bounded scan window: head 768B + tail 256B for giant blobs

// canonicalView holds bounded decoded representations and encoding telemetry
// computed in stack buffers without heap allocations on typical inputs.
type canonicalView struct {
	normBuf      [maxScanWindow]byte
	normLen      int
	b64Buf       [384]byte
	b64Len       int
	urlEncBytes  int
	htmlEntCount int
	hexUniEsc    int
	commentHits  int
	nullBytes    int
	nestedLayers int
}

func unhex(b byte) int {
	switch {
	case b >= '0' && b <= '9':
		return int(b - '0')
	case b >= 'a' && b <= 'f':
		return int(b - 'a' + 10)
	case b >= 'A' && b <= 'F':
		return int(b - 'A' + 10)
	default:
		return -1
	}
}

func toLowerASCII(b byte) byte {
	if b >= 'A' && b <= 'Z' {
		return b + ('a' - 'A')
	}
	return b
}

// buildBoundedInput caps arbitrarily large inputs to maxScanWindow bytes
// while preserving both head (768B) and tail (256B) to defeat padding bypasses.
func buildBoundedInput(raw []byte, scratch *[maxScanWindow]byte) []byte {
	if len(raw) <= maxScanWindow {
		return raw
	}
	const headN = 768
	const tailN = maxScanWindow - headN - 1
	copy(scratch[:headN], raw[:headN])
	scratch[headN] = ' '
	copy(scratch[headN+1:], raw[len(raw)-tailN:])
	return scratch[:]
}

// decodePass performs one pass of URL (%XX), backslash (\xXX, \u00XX), HTML entity,
// and SQL inline comment (/**/) normalization into dst, returning bytes written and whether any decoding occurred.
func decodePass(src []byte, dst []byte, cv *canonicalView, pass int) (int, bool) {
	n := len(src)
	w := 0
	changed := false
	for i := 0; i < n && w < len(dst); {
		b := src[i]
		if b == 0 {
			cv.nullBytes++
			dst[w] = 0
			w++
			i++
			continue
		}
		// 1. Percent encoding %XX
		if b == '%' && i+2 < n {
			hi, lo := unhex(src[i+1]), unhex(src[i+2])
			if hi >= 0 && lo >= 0 {
				dec := byte((hi << 4) | lo)
				if pass == 0 {
					cv.urlEncBytes += 3
				}
				if dec == 0 {
					cv.nullBytes++
				}
				dst[w] = toLowerASCII(dec)
				w++
				i += 3
				changed = true
				continue
			}
			// IIS %u00XX unicode encoding
			if (src[i+1] == 'u' || src[i+1] == 'U') && i+5 < n {
				h1, h2, h3, h4 := unhex(src[i+2]), unhex(src[i+3]), unhex(src[i+4]), unhex(src[i+5])
				if h1 == 0 && h2 == 0 && h3 >= 0 && h4 >= 0 {
					cv.hexUniEsc++
					dst[w] = toLowerASCII(byte((h3 << 4) | h4))
					w++
					i += 6
					changed = true
					continue
				}
			}
		}

		// 2. Backslash hex/unicode escape (\xXX, \u00XX)
		if b == '\\' && i+3 < n {
			if src[i+1] == 'x' || src[i+1] == 'X' {
				hi, lo := unhex(src[i+2]), unhex(src[i+3])
				if hi >= 0 && lo >= 0 {
					cv.hexUniEsc++
					dst[w] = toLowerASCII(byte((hi << 4) | lo))
					w++
					i += 4
					changed = true
					continue
				}
			}
			if (src[i+1] == 'u' || src[i+1] == 'U') && i+5 < n {
				h1, h2, h3, h4 := unhex(src[i+2]), unhex(src[i+3]), unhex(src[i+4]), unhex(src[i+5])
				if h1 == 0 && h2 == 0 && h3 >= 0 && h4 >= 0 {
					cv.hexUniEsc++
					dst[w] = toLowerASCII(byte((h3 << 4) | h4))
					w++
					i += 6
					changed = true
					continue
				}
			}
		}

		// 3. HTML entities (&lt; &gt; &quot; &apos; &amp; &#xXX; &#DD;)
		if b == '&' && i+3 < n {
			if dec, adv := tryDecodeHTMLEntity(src[i:]); adv > 0 {
				cv.htmlEntCount++
				dst[w] = toLowerASCII(dec)
				w++
				i += adv
				changed = true
				continue
			}
		}

		// 3b. Log4j / EL single-char lookup obfuscation: ${lower:x}, ${upper:x}, ${::-x}, ${env:FOO:-x}
		if b == '$' && i+4 < n && src[i+1] == '{' {
			if ch, adv := tryUnrollLookupChar(src[i:]); adv > 0 {
				cv.hexUniEsc++
				dst[w] = toLowerASCII(ch)
				w++
				i += adv
				changed = true
				continue
			}
		}

		// 4. SQL / C inline comment /**/ or /*!50000 ... */
		if b == '/' && i+3 < n && src[i+1] == '*' {
			if i+2 < n && src[i+2] == '!' {
				// MySQL versioned comment /*!50000union*/ -> keep inner payload!
				cv.commentHits += 2
				j := i + 3
				for j < n && src[j] >= '0' && src[j] <= '9' {
					j++
				}
				dst[w] = ' '
				w++
				i = j
				changed = true
				continue
			}
			// Regular /* ... */ -> collapse to single space (up to 48 chars lookahead)
			end := -1
			limit := i + 64
			if limit > n {
				limit = n
			}
			for j := i + 2; j+1 < limit; j++ {
				if src[j] == '*' && src[j+1] == '/' {
					end = j + 2
					break
				}
			}
			if end > 0 {
				cv.commentHits++
				dst[w] = ' '
				w++
				i = end
				changed = true
				continue
			}
		}
		if b == '*' && i+1 < n && src[i+1] == '/' {
			cv.commentHits++
			dst[w] = ' '
			w++
			i += 2
			changed = true
			continue
		}

		dst[w] = toLowerASCII(b)
		w++
		i++
	}
	return w, changed
}

func tryDecodeHTMLEntity(s []byte) (byte, int) {
	// Numeric &#x...; or &#...;
	if len(s) >= 4 && s[1] == '#' {
		if s[2] == 'x' || s[2] == 'X' {
			val := 0
			j := 3
			for j < len(s) && j < 9 && s[j] != ';' {
				h := unhex(s[j])
				if h < 0 {
					return 0, 0
				}
				val = (val << 4) | h
				j++
			}
			if j > 3 && j < len(s) && s[j] == ';' && val > 0 && val < 128 {
				return byte(val), j + 1
			}
			return 0, 0
		}
		val := 0
		j := 2
		for j < len(s) && j < 8 && s[j] != ';' {
			if s[j] < '0' || s[j] > '9' {
				return 0, 0
			}
			val = val*10 + int(s[j]-'0')
			j++
		}
		if j > 2 && j < len(s) && s[j] == ';' && val > 0 && val < 128 {
			return byte(val), j + 1
		}
		return 0, 0
	}
	// Common named entities
	switch {
	case hasPrefixFold(s, "&lt;"):
		return '<', 4
	case hasPrefixFold(s, "&gt;"):
		return '>', 4
	case hasPrefixFold(s, "&amp;"):
		return '&', 5
	case hasPrefixFold(s, "&quot;"):
		return '"', 6
	case hasPrefixFold(s, "&apos;"):
		return '\'', 6
	}
	return 0, 0
}

func hasPrefixFold(s []byte, p string) bool {
	if len(s) < len(p) {
		return false
	}
	for i := 0; i < len(p); i++ {
		if toLowerASCII(s[i]) != p[i] {
			return false
		}
	}
	return true
}

// tryUnrollLookupChar collapses ${lower:X}, ${upper:X}, ${::-X}, ${env:BAR:-X} -> X.
func tryUnrollLookupChar(s []byte) (byte, int) {
	// Find first closing '}' within 32 bytes without nested '${'
	limit := len(s)
	if limit > 32 {
		limit = 32
	}
	end := -1
	for i := 2; i < limit; i++ {
		if s[i] == '$' && i+1 < limit && s[i+1] == '{' {
			return 0, 0 // inner nested lookup will be unrolled when scanner reaches i
		}
		if s[i] == '}' {
			end = i
			break
		}
	}
	if end < 4 {
		return 0, 0
	}
	inner := s[2:end] // e.g. "lower:j" or "::-j" or "env:FOO:-j"
	if hasPrefixFold(inner, "lower:") && len(inner) == 7 {
		return inner[6], end + 1
	}
	if hasPrefixFold(inner, "upper:") && len(inner) == 7 {
		return inner[6], end + 1
	}
	// Default value syntax "...:-X" (used in ${::-j} and ${env:BAR:-j})
	for i := 0; i+2 < len(inner); i++ {
		if inner[i] == ':' && inner[i+1] == '-' && i+3 == len(inner) {
			return inner[i+2], end + 1
		}
	}
	return 0, 0
}

func canonicalize(src []byte, cv *canonicalView) {
	var bufA [maxScanWindow]byte
	var bufB [maxScanWindow]byte
	n1, ch1 := decodePass(src, bufA[:], cv, 0)
	if !ch1 {
		copy(cv.normBuf[:n1], bufA[:n1])
		cv.normLen = n1
	} else {
		cv.nestedLayers = 1
		n2, ch2 := decodePass(bufA[:n1], bufB[:], cv, 1)
		if !ch2 {
			copy(cv.normBuf[:n2], bufB[:n2])
			cv.normLen = n2
		} else {
			cv.nestedLayers = 2
			n3, _ := decodePass(bufB[:n2], cv.normBuf[:], cv, 2)
			cv.normLen = n3
		}
	}

	// Optional inner Base64 peek if token looks like Base64 or contains a clear B64 segment (len 16..384)
	tryDecodeBase64Peek(src, cv)
}

func isB64Char(b byte) bool {
	return (b >= 'A' && b <= 'Z') || (b >= 'a' && b <= 'z') ||
		(b >= '0' && b <= '9') || b == '+' || b == '/' || b == '-' || b == '_' || b == '='
}

func tryDecodeBase64Peek(src []byte, cv *canonicalView) {
	// Find longest contiguous Base64-like run of length >= 16
	bestStart, bestLen := 0, 0
	curStart := -1
	for i := 0; i < len(src); i++ {
		if isB64Char(src[i]) {
			if curStart < 0 {
				curStart = i
			}
		} else {
			if curStart >= 0 {
				if i-curStart > bestLen {
					bestStart, bestLen = curStart, i-curStart
				}
				curStart = -1
			}
		}
	}
	if curStart >= 0 && len(src)-curStart > bestLen {
		bestStart, bestLen = curStart, len(src)-curStart
	}
	if bestLen < 16 {
		return
	}
	if bestLen > 512 {
		bestLen = 512
	}
	seg := src[bestStart : bestStart+bestLen]
	// Require mix of upper + lower/digit so plain words aren't decoded as B64 noise
	hasUpper, hasLower, hasDigitOrPad := false, false, false
	for _, b := range seg {
		if b >= 'A' && b <= 'Z' {
			hasUpper = true
		} else if b >= 'a' && b <= 'z' {
			hasLower = true
		} else if (b >= '0' && b <= '9') || b == '=' || b == '+' || b == '/' {
			hasDigitOrPad = true
		}
	}
	if !(hasUpper && (hasLower || hasDigitOrPad)) {
		return
	}
	// Trim right to multiple of 4 if unpadded URL-safe
	var decBuf [384]byte
	enc := base64.StdEncoding
	for _, b := range seg {
		if b == '-' || b == '_' {
			enc = base64.URLEncoding
			break
		}
	}
	trimmed := seg
	if rem := len(trimmed) % 4; rem != 0 {
		enc = base64.RawURLEncoding
		if enc == base64.RawURLEncoding {
			for _, b := range seg {
				if b == '+' || b == '/' {
					enc = base64.RawStdEncoding
					break
				}
			}
		}
	}
	n, err := enc.Decode(decBuf[:], trimmed)
	if err != nil || n < 4 {
		return
	}
	// Keep decoded peek if printable ASCII ratio >= 0.70 or Java serialization magic
	printable := 0
	for i := 0; i < n; i++ {
		c := decBuf[i]
		if (c >= 0x20 && c < 0x7f) || c == '\n' || c == '\r' || c == '\t' {
			printable++
		}
		decBuf[i] = toLowerASCII(c)
	}
	isJavaMagic := n >= 4 && decBuf[0] == 0xac && decBuf[1] == 0xed
	if isJavaMagic || float64(printable)/float64(n) >= 0.72 {
		if n > len(cv.b64Buf) {
			n = len(cv.b64Buf)
		}
		copy(cv.b64Buf[:n], decBuf[:n])
		cv.b64Len = n
	}
}
