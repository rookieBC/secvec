// Package secvec provides zero-dependency, ultra-fast, and human-explainable
// 64-dimensional security vectorization, CWE / MITRE ATT&CK attack classification,
// HTTP Request/Response/Traffic profiling, serial model chaining, and pure-Go
// supervised & unsupervised learning.
//
// Design highlights:
//   - Zero external dependencies: pure Go standard library only.
//   - Dual 64-dimensional spaces:
//     1. PayloadVec (64d): 40 explicit human-readable security & morphology metrics
//        + 8 syntax transition rhythm dimensions + 16 signed byte N-gram sketch dimensions.
//     2. FlowVec (64d): 40 explicit HTTP Request/Response/Interaction metrics
//        + 8 structural transition dimensions + 16 route/header/schema sketch dimensions.
//   - Built-in learning & persistence: train multi-prototype + 2-layer MLP classifiers
//     directly in pure Go CPU, export/import compact .svmodel files, incrementally
//     learn new attack payload families, cluster unlabeled traffic, and chain models serially.
package secvec
