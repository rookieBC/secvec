// Package secvec provides high-speed, human-explainable Matryoshka security
// vectorization (PVec 64d ⊂ PVec2x 128d ⊂ PVec4x 256d), CWE / MITRE ATT&CK
// risk scoring, syntax-aware long-document segmentation, WAF + NDR telemetry
// enrichment / attacker attribution, and supervised & unsupervised learning.
//
// Positioning & applicability (v2.2):
//   - Designed as a **non-blocking** explainable vectorization, continuous risk-
//     scoring, alert triage / prioritization, similarity search, and unsupervised
//     clustering engine (ClusterAndTag), rather than a standalone single-threshold
//     inline hard-blocking WAF/IPS. Downstream policy engines should combine
//     confidence, OOD flags, per-parameter ParamHits, Findings, and wire telemetry
//     with exact rule/syntax verification before taking enforcement actions.
//
// Build & runtime notes (v2+):
//   - Requires CGO_ENABLED=1: backed by github.com/yaklang/minirehs (Teddy SIMD
//     SSSE3/NEON literal prefilter + C99 Glushkov bit-parallel MVS + PCRE2) and
//     its Go-native Ragel-style operator chain compiler (minirehs/ragel).
//   - Unified 3-tier Matryoshka spaces with strict bit-level prefix identity:
//     1. PVec   ( 64d): [0..63]  L7 Core Payload Layer (40 white-box + 8 Paley/Walsh-Hadamard syntax transitions + 16 N-gram sketch).
//     2. PVec2x (128d): [0..127] PVec + [64..87] Extended Sub-Primitives & Code/JS/Article Suppressors + [88..127] HTTP WAF Interaction.
//     3. PVec4x (256d): [0..255] PVec2x + [128..191] L4/TLS/Session/High-Freq NDR Attacker Attribution + [192..255] 64d Wide Sketch.
//   - Bounded multi-window syntax-aware segmentation: avoids naive 1024B head
//     truncation on long .min.js bundles, source files, large JSONs, and 20KB+
//     articles by scanning full inputs up to 64KB directly and performing DoS-safe
//     bounded multi-window (4x16KB delimiter/UTF-8 aligned, fence-preserving)
//     sampling on oversized blobs, distinguishing fenced PoC blocks from live needles.
package secvec
