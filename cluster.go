package secvec

import "sort"

// ClusterConfig configures two-stage unsupervised clustering & auto-tagging.
type ClusterConfig struct {
	Space               SpaceKind
	SimilarityThreshold float32 // Canopy cosine threshold to form a new cluster (default 0.78)
	MaxClusters         int     // Upper bound on cluster count (default 64)
	MinClusterSize      int     // Clusters smaller than this are marked noise/singleton (default 2)
	AutoTagMinConf      float32 // Minimum confidence/similarity to inherit label from reference Model (default 0.68)
}

// DefaultClusterConfig returns sensible defaults for payload or flow clustering.
func DefaultClusterConfig(space SpaceKind) ClusterConfig {
	return ClusterConfig{
		Space:               space,
		SimilarityThreshold: 0.78,
		MaxClusters:         64,
		MinClusterSize:      2,
		AutoTagMinConf:      0.68,
	}
}

// Cluster represents a discovered homogeneous group of vectors with medoid samples
// and optional auto-suggested taxonomy labels.
type Cluster struct {
	ID              int              `json:"id"`
	Size            int              `json:"size"`
	Cohesion        float32          `json:"cohesion"`         // Mean cosine similarity to centroid
	CentroidUnit    Vec64            `json:"centroid_unit"`    // Unit centroid vector
	CentroidRaw     Vec64            `json:"centroid_raw"`     // Mean raw interpretable vector
	MemberIndices   []int            `json:"member_indices"`   // Input slice indices belonging to cluster
	MedoidIndices   []int            `json:"medoid_indices"`   // Up to 3 real sample indices closest to centroid
	TopFeatures     []DimExplanation `json:"top_features"`     // Top white-box traits characterizing this cluster
	SuggestedLabel  string           `json:"suggested_label"`  // Auto-matched class or "NovelCluster#<id>"
	SuggestedMeta   ClassMeta        `json:"suggested_meta"`   // Inherited CWE / ATT&CK if matched
	MatchConfidence float32          `json:"match_confidence"` // Reference model confidence on centroid
	IsNovel         bool             `json:"is_novel"`         // True if tight cluster does not match known classes
}

// ClusterReport summarizes unsupervised clustering results.
type ClusterReport struct {
	Clusters       []Cluster `json:"clusters"`
	NoiseIndices   []int     `json:"noise_indices"`
	NovelClusters  int       `json:"novel_clusters"`
	TaggedClusters int       `json:"tagged_clusters"`
}

// ClusterAndTag groups unlabeled vectors via Canopy + Spherical K-Means refinement,
// extracts representative medoid indices and white-box explanations, and (if refModel != nil)
// automatically tags known CWE/ATT&CK clusters while highlighting novel attack/traffic clusters.
func ClusterAndTag(rawVecs []Vec64, refModel *Model, cfg ClusterConfig) ClusterReport {
	n := len(rawVecs)
	if n == 0 {
		return ClusterReport{}
	}
	if cfg.Space == 0 {
		cfg.Space = SpacePayload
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
		cfg.AutoTagMinConf = 0.68
	}

	units := make([]Vec64, n)
	for i := range rawVecs {
		units[i] = rawVecs[i].Unit()
	}

	// Stage 1: Online Canopy leader pass (O(N * K))
	var centers []Vec64
	assign := make([]int, n)
	for i := 0; i < n; i++ {
		bestC := -1
		bestSim := float32(-2.0)
		for c := range centers {
			sim := Dot(units[i], centers[c])
			if sim > bestSim {
				bestSim = sim
				bestC = c
			}
		}
		if bestC >= 0 && (bestSim >= cfg.SimilarityThreshold || len(centers) >= cfg.MaxClusters) {
			assign[i] = bestC
		} else {
			centers = append(centers, units[i])
			assign[i] = len(centers) - 1
		}
	}

	// Stage 2: Spherical K-Means refinement (8 iterations)
	k := len(centers)
	for iter := 0; iter < 8; iter++ {
		for c := 0; c < k; c++ {
			var sum Vec64
			cnt := 0
			for i := 0; i < n; i++ {
				if assign[i] == c {
					for d := 0; d < Dim; d++ {
						sum[d] += units[i][d]
					}
					cnt++
				}
			}
			if cnt > 0 {
				centers[c] = normalizeDirect(sum)
			}
		}
		changed := false
		for i := 0; i < n; i++ {
			bestC := 0
			bestSim := float32(-2.0)
			for c := 0; c < k; c++ {
				sim := Dot(units[i], centers[c])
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

	// Build Cluster summaries
	var report ClusterReport
	for c := 0; c < k; c++ {
		var members []int
		var sumRaw Vec64
		var sumSim float64
		for i := 0; i < n; i++ {
			if assign[i] == c {
				members = append(members, i)
				for d := 0; d < Dim; d++ {
					sumRaw[d] += rawVecs[i][d]
				}
				sumSim += float64(Dot(units[i], centers[c]))
			}
		}
		if len(members) < cfg.MinClusterSize {
			report.NoiseIndices = append(report.NoiseIndices, members...)
			continue
		}
		invM := float32(1.0 / float64(len(members)))
		for d := 0; d < Dim; d++ {
			sumRaw[d] *= invM
		}

		// Rank members by similarity to centroid to pick up to 3 Medoids
		ranked := make([]int, len(members))
		copy(ranked, members)
		sort.Slice(ranked, func(i, j int) bool {
			return Dot(units[ranked[i]], centers[c]) > Dot(units[ranked[j]], centers[c])
		})
		medN := 3
		if len(ranked) < medN {
			medN = len(ranked)
		}

		cl := Cluster{
			Size:          len(members),
			Cohesion:      float32(sumSim / float64(len(members))),
			CentroidUnit:  centers[c],
			CentroidRaw:   sumRaw,
			MemberIndices: members,
			MedoidIndices: ranked[:medN],
			TopFeatures:   sumRaw.ExplainWhiteBox(cfg.Space, 5),
			IsNovel:       true,
		}

		if refModel != nil {
			pred := refModel.Predict(sumRaw)
			cl.MatchConfidence = pred.Confidence
			if !pred.IsOOD && pred.Confidence >= cfg.AutoTagMinConf && pred.ProtoSimilarity >= 0.65 {
				cl.SuggestedLabel = pred.Label
				cl.SuggestedMeta = pred.Meta
				cl.IsNovel = false
			}
		}
		report.Clusters = append(report.Clusters, cl)
	}

	// Sort clusters largest-first and assign clean sequential IDs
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

// PromoteCluster teaches dstModel to recognize a discovered Cluster as a named class
// (with optional CWE & ATT&CK metadata) in one call.
func PromoteCluster(dstModel *Model, cl Cluster, allVecs []Vec64, meta ClassMeta) error {
	memberVecs := make([]Vec64, 0, len(cl.MemberIndices))
	for _, idx := range cl.MemberIndices {
		if idx >= 0 && idx < len(allVecs) {
			memberVecs = append(memberVecs, allVecs[idx])
		}
	}
	return dstModel.LearnIncremental(meta, memberVecs, 2)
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
