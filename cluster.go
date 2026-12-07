package secvec

import "sort"

// ClusterConfig configures two-stage unsupervised clustering & auto-tagging across 64/128/256d spaces.
type ClusterConfig struct {
	Space               SpaceKind
	InputDim            int     // 64, 128, or 256 (0 = auto-infer from input)
	SimilarityThreshold float32 // Canopy cosine threshold to form a new cluster (default 0.78)
	MaxClusters         int     // Upper bound on cluster count (default 64)
	MinClusterSize      int     // Clusters smaller than this are marked noise/singleton (default 2)
	AutoTagMinConf      float32 // Minimum confidence to inherit label from reference Model (default 0.65)
}

// DefaultClusterConfig returns sensible defaults for payload, HTTP flow, or wire clustering.
func DefaultClusterConfig(space SpaceKind) ClusterConfig {
	dim := DimPVec
	switch space {
	case SpaceFlow:
		dim = DimPVec2x
	case SpaceWire:
		dim = DimPVec4x
	}
	return ClusterConfig{
		Space:               space,
		InputDim:            dim,
		SimilarityThreshold: 0.78,
		MaxClusters:         64,
		MinClusterSize:      2,
		AutoTagMinConf:      0.65,
	}
}

// Cluster represents a discovered homogeneous group of vectors with medoid samples
// and optional auto-suggested taxonomy labels.
type Cluster struct {
	ID              int              `json:"id"`
	Dim             int              `json:"dim"`
	Size            int              `json:"size"`
	Cohesion        float32          `json:"cohesion"`
	CentroidUnit    []float32        `json:"centroid_unit"`
	CentroidRaw     []float32        `json:"centroid_raw"`
	MemberIndices   []int            `json:"member_indices"`
	MedoidIndices   []int            `json:"medoid_indices"`
	TopFeatures     []DimExplanation `json:"top_features"`
	SuggestedLabel  string           `json:"suggested_label"`
	SuggestedMeta   ClassMeta        `json:"suggested_meta"`
	MatchConfidence float32          `json:"match_confidence"`
	IsNovel         bool             `json:"is_novel"`
}

// ClusterReport summarizes unsupervised clustering results.
type ClusterReport struct {
	Clusters       []Cluster `json:"clusters"`
	NoiseIndices   []int     `json:"noise_indices"`
	NovelClusters  int       `json:"novel_clusters"`
	TaggedClusters int       `json:"tagged_clusters"`
}

// ClusterAndTag clusters 64d PVec vectors (v1 compatible).
func ClusterAndTag(rawVecs []PVec, refModel *Model, cfg ClusterConfig) ClusterReport {
	slices := make([][]float32, len(rawVecs))
	for i := range rawVecs {
		v := rawVecs[i]
		slices[i] = v[:]
	}
	cfg.InputDim = DimPVec
	return ClusterAndTagSlices(slices, refModel, cfg)
}

// ClusterAndTag2x clusters 128d PVec2x vectors.
func ClusterAndTag2x(rawVecs []PVec2x, refModel *Model, cfg ClusterConfig) ClusterReport {
	slices := make([][]float32, len(rawVecs))
	for i := range rawVecs {
		v := rawVecs[i]
		slices[i] = v[:]
	}
	cfg.InputDim = DimPVec2x
	return ClusterAndTagSlices(slices, refModel, cfg)
}

// ClusterAndTag4x clusters 256d PVec4x vectors.
func ClusterAndTag4x(rawVecs []PVec4x, refModel *Model, cfg ClusterConfig) ClusterReport {
	slices := make([][]float32, len(rawVecs))
	for i := range rawVecs {
		v := rawVecs[i]
		slices[i] = v[:]
	}
	cfg.InputDim = DimPVec4x
	return ClusterAndTagSlices(slices, refModel, cfg)
}

// ClusterAndTagSlices groups unlabeled vectors of dimension 64, 128, or 256 via Canopy +
// Spherical K-Means refinement, extracts medoid indices and white-box explanations, and
// auto-tags known CWE/ATT&CK clusters while highlighting novel clusters.
func ClusterAndTagSlices(rawVecs [][]float32, refModel *Model, cfg ClusterConfig) ClusterReport {
	n := len(rawVecs)
	if n == 0 {
		return ClusterReport{}
	}
	D := cfg.InputDim
	if !ValidInputDim(D) {
		if ValidInputDim(len(rawVecs[0])) {
			D = len(rawVecs[0])
		} else {
			D = DimPVec
		}
	}
	if cfg.SimilarityThreshold <= 0 {
		cfg.SimilarityThreshold = 0.78
	}
	if cfg.MaxClusters <= 0 {
		cfg.MaxClusters = 64
	}
	if cfg.MinClusterSize <= 0 {
		cfg.MinClusterSize = 2
	}
	if cfg.AutoTagMinConf <= 0 {
		cfg.AutoTagMinConf = 0.65
	}

	ones := make([]float32, D)
	for i := range ones {
		ones[i] = 1.0
	}
	adapted := make([][]float32, n)
	units := make([][]float32, n)
	for i, rv := range rawVecs {
		buf := make([]float32, D)
		copy(buf, rv[:minInt(len(rv), D)])
		adapted[i] = buf
		u := make([]float32, D)
		TierUnitInto(u, buf)
		units[i] = u
	}

	// Stage 1: Online Canopy leader pass using active-subspace cosine
	var centers [][]float32
	assign := make([]int, n)
	for i := 0; i < n; i++ {
		bestC := -1
		bestSim := float32(-2.0)
		for c := range centers {
			sim := WeightedActiveCosine(units[i], centers[c], ones)
			if sim > bestSim {
				bestSim = sim
				bestC = c
			}
		}
		if bestC >= 0 && (bestSim >= cfg.SimilarityThreshold || len(centers) >= cfg.MaxClusters) {
			assign[i] = bestC
		} else {
			centers = append(centers, append([]float32(nil), units[i]...))
			assign[i] = len(centers) - 1
		}
	}

	// Stage 2: Block-normalized Spherical K-Means refinement
	k := len(centers)
	for iter := 0; iter < 8; iter++ {
		for c := 0; c < k; c++ {
			sum := make([]float32, D)
			cnt := 0
			for i := 0; i < n; i++ {
				if assign[i] == c {
					for d := 0; d < D; d++ {
						sum[d] += units[i][d]
					}
					cnt++
				}
			}
			if cnt > 0 {
				normalizeByBlock64InPlace(sum)
				centers[c] = sum
			}
		}
		changed := false
		for i := 0; i < n; i++ {
			bestC := 0
			bestSim := float32(-2.0)
			for c := 0; c < k; c++ {
				sim := WeightedActiveCosine(units[i], centers[c], ones)
				if sim > bestSim {
					bestSim = sim
					bestC = c
				}
			}
			if assign[i] != bestC {
				assign[i] = bestC
				changed = true
			}
		}
		if !changed {
			break
		}
	}

	var report ClusterReport
	for c := 0; c < k; c++ {
		var members []int
		sumRaw := make([]float32, D)
		var sumSim float64
		for i := 0; i < n; i++ {
			if assign[i] == c {
				members = append(members, i)
				for d := 0; d < D; d++ {
					sumRaw[d] += adapted[i][d]
				}
				sumSim += float64(WeightedActiveCosine(units[i], centers[c], ones))
			}
		}
		if len(members) < cfg.MinClusterSize {
			report.NoiseIndices = append(report.NoiseIndices, members...)
			continue
		}
		invM := float32(1.0 / float64(len(members)))
		for d := 0; d < D; d++ {
			sumRaw[d] *= invM
		}

		ranked := make([]int, len(members))
		copy(ranked, members)
		sort.Slice(ranked, func(i, j int) bool {
			return WeightedActiveCosine(units[ranked[i]], centers[c], ones) > WeightedActiveCosine(units[ranked[j]], centers[c], ones)
		})
		medN := minInt(3, len(ranked))

		cl := Cluster{
			Dim:           D,
			Size:          len(members),
			Cohesion:      float32(sumSim / float64(len(members))),
			CentroidUnit:  centers[c],
			CentroidRaw:   sumRaw,
			MemberIndices: members,
			MedoidIndices: ranked[:medN],
			TopFeatures:   ExplainSlice(sumRaw, 5),
			IsNovel:       true,
		}
		if refModel != nil {
			pred := refModel.PredictSlice(sumRaw)
			cl.MatchConfidence = pred.Confidence
			if !pred.IsOOD && pred.Confidence >= cfg.AutoTagMinConf && pred.ProtoSimilarity >= 0.64 {
				cl.SuggestedLabel = pred.Label
				cl.SuggestedMeta = pred.Meta
				cl.IsNovel = false
			}
		}
		report.Clusters = append(report.Clusters, cl)
	}

	sort.Slice(report.Clusters, func(i, j int) bool {
		return report.Clusters[i].Size > report.Clusters[j].Size
	})
	for i := range report.Clusters {
		report.Clusters[i].ID = i
		if report.Clusters[i].IsNovel {
			report.Clusters[i].SuggestedLabel = "NovelCluster#" + itoaSmall(i)
			report.NovelClusters++
		} else {
			report.TaggedClusters++
		}
	}
	return report
}

// PromoteCluster teaches dstModel to recognize a discovered 64d Cluster (v1 compatible).
func PromoteCluster(dstModel *Model, cl Cluster, allVecs []PVec, meta ClassMeta) error {
	slices := make([][]float32, 0, len(cl.MemberIndices))
	for _, idx := range cl.MemberIndices {
		if idx >= 0 && idx < len(allVecs) {
			v := allVecs[idx]
			slices = append(slices, append([]float32(nil), v[:]...))
		}
	}
	return dstModel.LearnIncrementalSlice(meta, slices, 2)
}

// PromoteClusterSlices teaches dstModel to recognize a discovered 64/128/256d Cluster.
func PromoteClusterSlices(dstModel *Model, cl Cluster, allVecs [][]float32, meta ClassMeta) error {
	slices := make([][]float32, 0, len(cl.MemberIndices))
	for _, idx := range cl.MemberIndices {
		if idx >= 0 && idx < len(allVecs) {
			slices = append(slices, allVecs[idx])
		}
	}
	return dstModel.LearnIncrementalSlice(meta, slices, 2)
}

func itoaSmall(x int) string {
	if x == 0 {
		return "0"
	}
	var buf [12]byte
	pos := len(buf)
	for x > 0 {
		pos--
		buf[pos] = byte('0' + x%10)
		x /= 10
	}
	return string(buf[pos:])
}
