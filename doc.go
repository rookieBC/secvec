// Package secvec provides high-speed, human-explainable Matryoshka security
// vectorization (PVec 64d ⊂ PVec2x 128d ⊂ PVec4x 256d), CWE / MITRE ATT&CK
// classification, syntax-aware long-document segmentation, WAF + NDR real-time
// attacker attribution, and supervised & unsupervised learning.
//
// Build & runtime notes (v2+):
//   - Requires CGO_ENABLED=1: backed by github.com/yaklang/minirehs (Teddy SIMD
//     SSSE3/NEON literal prefilter + C99 Glushkov bit-parallel MVS + PCRE2) and
//     its Go-native Ragel-style operator chain compiler (minirehs/ragel).
//   - Unified 3-tier Matryoshka spaces with strict bit-level prefix identity:
//     1. PVec   ( 64d): [0..63]  L7 Core Payload Layer (40 white-box + 8 syntax/operator transition + 16 N-gram sketch).
//     2. PVec2x (128d): [0..127] PVec + [64..87] Extended Sub-Primitives & Code/JS/Article Suppressors + [88..127] HTTP WAF Interaction.
//     3. PVec4x (256d): [0..255] PVec2x + [128..191] L4/TLS/Session/High-Freq NDR Attacker Attribution + [192..255] 64d Wide Sketch.
//   - Zero-blind-spot syntax-aware segmentation: arbitrarily long .min.js bundles,
//     multi-language source files, large JSONs, and 20KB+ Markdown/HTML articles
//     are segmented cleanly without 1024B truncation, distinguishing fenced PoC
//     documentation from needle-in-a-haystack live injections.
package secvec
