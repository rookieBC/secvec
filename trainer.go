package secvec

import (
	"errors"
	"math"
	"sort"
)

// Sample represents a labeled training vector for supervised learning.
type Sample struct {
	Vec   Vec64     `json:"vec"`
	Label string    `json:"label"`
	Meta  ClassMeta `json:"meta,omitempty"`
}

// NewPayloadSample embeds a raw payload string and wraps it as a labeled Sample.
func NewPayloadSample(label, payload string) Sample {
	return Sample{
		Vec:   EmbedPayloadString(payload),
		Label: label,
		Meta:  LookupClassMeta(label),
	}
}

// TrainConfig controls pure-Go supervised training of a secvec Model.
type TrainConfig struct {
	Space              SpaceKind
	HiddenDim          int     // MLP hidden units (0 = prototype-only fast mode; default 48)
	Epochs             int     // Mini-batch SGD/AdamW epochs (default 45)
	BatchSize          int     // Mini-batch size (default 32)
	LearningRate       float64 // Initial AdamW learning rate (default 0.015)
	WeightDecay        float64 // L2 weight decay (default 1e-4)
	LabelSmoothing     float64 // Cross-entropy label smoothing (default 0.02)
	PrototypesPerClass int     // Max sub-cluster prototypes per class (default 4)
	OODMinSim          float32 // Cosine similarity floor for OOD flag (default 0.50)
	Seed               uint64  // Deterministic PRNG seed (default 20261207)
}

// DefaultTrainConfig returns balanced defaults for rapid pure-Go CPU training.
func DefaultTrainConfig(space SpaceKind) TrainConfig {
	return TrainConfig{
		Space:              space,
		HiddenDim:          48,
		Epochs:             50,
		BatchSize:          32,
		LearningRate:       0.016,
		WeightDecay:        1e-4,
		LabelSmoothing:     0.02,
		PrototypesPerClass: 4,
		OODMinSim:          0.48,
		Seed:               20261207,
	}
}

// splitMix64 is a tiny deterministic PRNG so training is 100% reproducible.
type splitMix64 struct {
	state uint64
}

func (r *splitMix64) next() uint64 {
	r.state += 0x9e3779b97f4a7c15
	z := r.state
	z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9
	z = (z ^ (z >> 27)) * 0x94d049bb133111eb
	return z ^ (z >> 31)
}

func (r *splitMix64) float64() float64 {
	return float64(r.next()>>11) * (1.0 / (1 << 53))
}

func (r *splitMix64) normFloat64() float64 {
	u1 := r.float64()
	if u1 < 1e-12 {
		u1 = 1e-12
	}
	u2 := r.float64()
	return math.Sqrt(-2.0*math.Log(u1)) * math.Cos(2.0*math.Pi*u2)
}

func (r *splitMix64) shuffle(idx []int) {
	for i := len(idx) - 1; i > 0; i-- {
		j := int(r.next() % uint64(i+1))
		idx[i], idx[j] = idx[j], idx[i]
	}
}

// Train fits a hybrid Multi-Prototype + 2-Layer MLP Model on samples in pure Go CPU.
func Train(samples []Sample, cfg TrainConfig) (*Model, error) {
	if len(samples) == 0 {
		return nil, errors.New("secvec: cannot train on empty sample slice")
	}
	if cfg.Space == 0 {
		cfg.Space = SpacePayload
	}
	if cfg.Epochs <= 0 {
		cfg.Epochs = 45
	}
	if cfg.BatchSize <= 0 {
		cfg.BatchSize = 32
	}
	if cfg.LearningRate <= 0 {
		cfg.LearningRate = 0.015
	}
	if cfg.PrototypesPerClass <= 0 {
		cfg.PrototypesPerClass = 4
	}
	if cfg.OODMinSim <= 0 {
		cfg.OODMinSim = 0.48
	}
	if cfg.Seed == 0 {
		cfg.Seed = 20261207
	}

	// 1. Group samples by deterministic sorted class label
	byLabel := make(map[string][]Vec64)
	metaMap := make(map[string]ClassMeta)
	for _, s := range samples {
		if s.Label == "" {
			continue
		}
		byLabel[s.Label] = append(byLabel[s.Label], s.Vec)
		if _, exists := metaMap[s.Label]; !exists {
			if s.Meta.Name != "" {
				metaMap[s.Label] = s.Meta
			} else {
				metaMap[s.Label] = LookupClassMeta(s.Label)
			}
		}
	}
	if len(byLabel) < 2 {
		return nil, errors.New("secvec: training requires at least 2 distinct classes")
	}

	labels := make([]string, 0, len(byLabel))
	for l := range byLabel {
		labels = append(labels, l)
	}
	sort.Strings(labels)
	numC := len(labels)
	labelToID := make(map[string]int, numC)
	for i, l := range labels {
		labelToID[l] = i
	}

	// 2. Compute Fisher discriminative dimension weights across classes
	fw := computeFisherWeights(labels, byLabel)

	// 3. Extract multi-prototypes per class via Spherical K-Means++
	classes := make([]ClassEntry, numC)
	for ci, l := range labels {
		vecs := byLabel[l]
		k := cfg.PrototypesPerClass
		if len(vecs) < k*4 {
			k = len(vecs) / 4
			if k < 1 {
				k = 1
			}
		}
		protos := buildClassPrototypes(vecs, k, cfg.Seed+uint64(ci*97))
		classes[ci] = ClassEntry{
			Meta:       metaMap[l],
			Prototypes: protos,
			TrainedMLP: cfg.HiddenDim > 0,
		}
	}

	m := &Model{
		Version:        "1.0",
		Space:          cfg.Space,
		Classes:        classes,
		FeatureWeights: fw,
		OODMinSim:      cfg.OODMinSim,
		ProtoTemp:      0.11,
	}

	// 4. Train 2-layer MLP head via mini-batch AdamW + Cosine LR schedule
	if cfg.HiddenDim > 0 {
		m.MLP = trainMLPHead(samples, labelToID, numC, cfg)
	}
	return m, nil
}

func computeFisherWeights(labels []string, byLabel map[string][]Vec64) Vec64 {
	var globalMean [Dim]float64
	totalN := 0
	for _, l := range labels {
		for _, v := range byLabel[l] {
			u := v.Unit()
			for d := 0; d < Dim; d++ {
				globalMean[d] += float64(u[d])
			}
			totalN++
		}
	}
	if totalN == 0 {
		var ones Vec64
		for d := range ones {
			ones[d] = 1
		}
		return ones
	}
	for d := 0; d < Dim; d++ {
		globalMean[d] /= float64(totalN)
	}

	var between, within [Dim]float64
	for _, l := range labels {
		vecs := byLabel[l]
		if len(vecs) == 0 {
			continue
		}
		var cMean [Dim]float64
		units := make([]Vec64, len(vecs))
		for i, v := range vecs {
			units[i] = v.Unit()
			for d := 0; d < Dim; d++ {
				cMean[d] += float64(units[i][d])
			}
		}
		invC := 1.0 / float64(len(vecs))
		for d := 0; d < Dim; d++ {
			cMean[d] *= invC
			diff := cMean[d] - globalMean[d]
			between[d] += float64(len(vecs)) * diff * diff
		}
		for _, u := range units {
			for d := 0; d < Dim; d++ {
				diff := float64(u[d]) - cMean[d]
				within[d] += diff * diff
			}
		}
	}

	var rawW [Dim]float64
	var sumW float64
	for d := 0; d < Dim; d++ {
		ratio := (between[d] + 1e-3) / (within[d] + 0.05*float64(totalN))
		w := 0.55 + math.Sqrt(ratio)
		if w > 2.5 {
			w = 2.5
		}
		rawW[d] = w
		sumW += w
	}
	meanW := sumW / float64(Dim)
	var fw Vec64
	for d := 0; d < Dim; d++ {
		fw[d] = float32(rawW[d] / meanW)
	}
	return fw
}

func buildClassPrototypes(rawVecs []Vec64, k int, seed uint64) []Prototype {
	n := len(rawVecs)
	units := make([]Vec64, n)
	for i := range rawVecs {
		units[i] = rawVecs[i].Unit()
	}
	if k <= 1 || n <= 2 {
		return []Prototype{makeSinglePrototype(rawVecs, units)}
	}
	if k > n {
		k = n
	}

	rng := splitMix64{state: seed}
	centers := make([]Vec64, k)
	centers[0] = units[int(rng.next()%uint64(n))]

	// Spherical K-Means++ initialization
	minDist := make([]float64, n)
	for i := range minDist {
		minDist[i] = 2.0
	}
	for c := 1; c < k; c++ {
		var sumD float64
		for i := 0; i < n; i++ {
			d := 1.0 - float64(Dot(units[i], centers[c-1]))
			if d < 0 {
				d = 0
			}
			if d < minDist[i] {
				minDist[i] = d
			}
			sumD += minDist[i]
		}
		if sumD <= 1e-9 {
			centers[c] = units[c%n]
			continue
		}
		target := rng.float64() * sumD
		var acc float64
		chosen := n - 1
		for i := 0; i < n; i++ {
			acc += minDist[i]
			if acc >= target {
				chosen = i
				break
			}
		}
		centers[c] = units[chosen]
	}

	assign := make([]int, n)
	for iter := 0; iter < 14; iter++ {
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
		if !changed && iter > 0 {
			break
		}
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
	}

	protos := make([]Prototype, 0, k)
	for c := 0; c < k; c++ {
		var subRaw, subUnit []Vec64
		for i := 0; i < n; i++ {
			if assign[i] == c {
				subRaw = append(subRaw, rawVecs[i])
				subUnit = append(subUnit, units[i])
			}
		}
		if len(subRaw) == 0 {
			continue
		}
		protos = append(protos, makeSinglePrototype(subRaw, subUnit))
	}
	if len(protos) == 0 {
		return []Prototype{makeSinglePrototype(rawVecs, units)}
	}
	return protos
}

func makeSinglePrototype(rawVecs, unitVecs []Vec64) Prototype {
	n := len(rawVecs)
	var sumU, sumR Vec64
	for i := 0; i < n; i++ {
		for d := 0; d < Dim; d++ {
			sumU[d] += unitVecs[i][d]
			sumR[d] += rawVecs[i][d]
		}
	}
	center := normalizeDirect(sumU)
	invN := float32(1.0 / float64(n))
	for d := 0; d < Dim; d++ {
		sumR[d] *= invN
	}
	dists := make([]float32, n)
	for i := 0; i < n; i++ {
		d := 1.0 - Dot(unitVecs[i], center)
		if d < 0 {
			d = 0
		}
		dists[i] = d
	}
	sort.Slice(dists, func(i, j int) bool { return dists[i] < dists[j] })
	p95Idx := int(float64(n-1) * 0.95)
	rad := dists[p95Idx]
	if rad < 0.05 {
		rad = 0.05
	}
	return Prototype{
		UnitCenter: center,
		RawMean:    sumR,
		RadiusP95:  rad,
		Count:      n,
	}
}

func normalizeDirect(v Vec64) Vec64 {
	var sq float64
	for d := 0; d < Dim; d++ {
		sq += float64(v[d]) * float64(v[d])
	}
	if sq <= 1e-12 {
		return v
	}
	inv := float32(1.0 / math.Sqrt(sq))
	for d := 0; d < Dim; d++ {
		v[d] *= inv
	}
	return v
}

func trainMLPHead(samples []Sample, labelToID map[string]int, numC int, cfg TrainConfig) *mlpWeights {
	H := cfg.HiddenDim
	rng := splitMix64{state: cfg.Seed ^ 0x55aa55aa}

	// Precompute training features & inverse-sqrt class weights for imbalance resilience
	inputs := make([]Vec64, 0, len(samples))
	targets := make([]int, 0, len(samples))
	classCounts := make([]int, numC)
	for _, s := range samples {
		cid, ok := labelToID[s.Label]
		if !ok {
			continue
		}
		inputs = append(inputs, prepareMLPInput(s.Vec, s.Vec.Unit()))
		targets = append(targets, cid)
		classCounts[cid]++
	}
	N := len(inputs)

	classW := make([]float64, numC)
	var sumCW float64
	for c := 0; c < numC; c++ {
		if classCounts[c] > 0 {
			classW[c] = 1.0 / math.Sqrt(float64(classCounts[c]))
			sumCW += classW[c]
		}
	}
	meanCW := sumCW / float64(numC)
	for c := 0; c < numC; c++ {
		if meanCW > 0 {
			classW[c] /= meanCW
		} else {
			classW[c] = 1.0
		}
	}

	w1 := make([]float64, H*Dim)
	b1 := make([]float64, H)
	w2 := make([]float64, numC*H)
	b2 := make([]float64, numC)

	scale1 := math.Sqrt(2.0 / float64(Dim))
	for i := range w1 {
		w1[i] = rng.normFloat64() * scale1
	}
	scale2 := math.Sqrt(2.0 / float64(H))
	for i := range w2 {
		w2[i] = rng.normFloat64() * scale2
	}

	// AdamW moments
	mW1, vW1 := make([]float64, len(w1)), make([]float64, len(w1))
	mB1, vB1 := make([]float64, len(b1)), make([]float64, len(b1))
	mW2, vW2 := make([]float64, len(w2)), make([]float64, len(w2))
	mB2, vB2 := make([]float64, len(b2)), make([]float64, len(b2))

	gW1 := make([]float64, len(w1))
	gB1 := make([]float64, len(b1))
	gW2 := make([]float64, len(w2))
	gB2 := make([]float64, len(b2))

	order := make([]int, N)
	for i := range order {
		order[i] = i
	}

	const beta1, beta2, eps = 0.9, 0.999, 1e-8
	step := 0
	smooth := cfg.LabelSmoothing
	offSmooth := smooth / float64(numC)
	onSmooth := (1.0 - smooth) + offSmooth

	hidden := make([]float64, H)
	logits := make([]float64, numC)
	probs := make([]float64, numC)
	dLogits := make([]float64, numC)

	for ep := 0; ep < cfg.Epochs; ep++ {
		rng.shuffle(order)
		// Cosine learning rate decay
		cosFactor := 0.5 * (1.0 + math.Cos(math.Pi*float64(ep)/float64(cfg.Epochs)))
		lr := cfg.LearningRate * (0.05 + 0.95*cosFactor)

		for start := 0; start < N; start += cfg.BatchSize {
			end := start + cfg.BatchSize
			if end > N {
				end = N
			}
			bsz := float64(end - start)
			clear(gW1)
			clear(gB1)
			clear(gW2)
			clear(gB2)

			for bi := start; bi < end; bi++ {
				idx := order[bi]
				x := inputs[idx]
				y := targets[idx]
				cw := classW[y]

				// Forward
				for h := 0; h < H; h++ {
					s := b1[h]
					row := w1[h*Dim : (h+1)*Dim]
					for d := 0; d < Dim; d++ {
						s += row[d] * float64(x[d])
					}
					if s > 0 {
						hidden[h] = s
					} else {
						hidden[h] = 0
					}
				}
				maxL := -1e30
				for c := 0; c < numC; c++ {
					s := b2[c]
					row := w2[c*H : (c+1)*H]
					for h := 0; h < H; h++ {
						s += row[h] * hidden[h]
					}
					logits[c] = s
					if s > maxL {
						maxL = s
					}
				}
				var sumExp float64
				for c := 0; c < numC; c++ {
					e := math.Exp(logits[c] - maxL)
					probs[c] = e
					sumExp += e
				}
				for c := 0; c < numC; c++ {
					p := probs[c] / sumExp
					targetP := offSmooth
					if c == y {
						targetP = onSmooth
					}
					dLogits[c] = (p - targetP) * cw
				}

				// Backward W2, B2 & accumulate dHidden
				for c := 0; c < numC; c++ {
					dl := dLogits[c]
					gB2[c] += dl
					rowG := gW2[c*H : (c+1)*H]
					for h := 0; h < H; h++ {
						rowG[h] += dl * hidden[h]
					}
				}
				for h := 0; h < H; h++ {
					if hidden[h] <= 0 {
						continue
					}
					var dh float64
					for c := 0; c < numC; c++ {
						dh += dLogits[c] * w2[c*H+h]
					}
					gB1[h] += dh
					rowG := gW1[h*Dim : (h+1)*Dim]
					for d := 0; d < Dim; d++ {
						rowG[d] += dh * float64(x[d])
					}
				}
			}

			step++
			invB := 1.0 / bsz
			bc1 := 1.0 - math.Pow(beta1, float64(step))
			bc2 := 1.0 - math.Pow(beta2, float64(step))

			adamWUpdate(w1, gW1, mW1, vW1, invB, lr, cfg.WeightDecay, beta1, beta2, bc1, bc2, eps)
			adamWUpdate(b1, gB1, mB1, vB1, invB, lr, 0, beta1, beta2, bc1, bc2, eps)
			adamWUpdate(w2, gW2, mW2, vW2, invB, lr, cfg.WeightDecay, beta1, beta2, bc1, bc2, eps)
			adamWUpdate(b2, gB2, mB2, vB2, invB, lr, 0, beta1, beta2, bc1, bc2, eps)
		}
	}

	out := &mlpWeights{
		HiddenDim:  H,
		OutClasses: numC,
		W1:         make([]float32, len(w1)),
		B1:         make([]float32, len(b1)),
		W2:         make([]float32, len(w2)),
		B2:         make([]float32, len(b2)),
	}
	for i, v := range w1 {
		out.W1[i] = float32(v)
	}
	for i, v := range b1 {
		out.B1[i] = float32(v)
	}
	for i, v := range w2 {
		out.W2[i] = float32(v)
	}
	for i, v := range b2 {
		out.B2[i] = float32(v)
	}
	return out
}

func adamWUpdate(p, g, m, v []float64, invB, lr, wd, beta1, beta2, bc1, bc2, eps float64) {
	for i := range p {
		grad := g[i] * invB
		m[i] = beta1*m[i] + (1.0-beta1)*grad
		v[i] = beta2*v[i] + (1.0-beta2)*grad*grad
		mHat := m[i] / bc1
		vHat := v[i] / bc2
		p[i] = p[i]*(1.0-lr*wd) - lr*mHat/(math.Sqrt(vHat)+eps)
	}
}
