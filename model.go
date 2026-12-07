package secvec

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"sort"
)

var (
	modelMagic          = [4]byte{'S', 'V', 'E', 'C'}
	errInvalidModelFile = errors.New("secvec: invalid or corrupted .svmodel binary")
)

const (
	modelFormatVersionV1 uint16 = 1
	modelFormatVersionV2 uint16 = 2
)

// Prototype represents a learned sub-cluster centroid within a class of dimension InputDim (64/128/256).
type Prototype struct {
	UnitCenter []float32 `json:"unit_center"` // Tier-local normalized vector (len == Model.InputDim)
	RawMean    []float32 `json:"raw_mean"`    // Mean raw vector for white-box driver attribution
	RadiusP95  float32   `json:"radius_p95"`  // 95th-percentile cosine distance within sub-cluster
	Count      int       `json:"count"`       // Number of training samples assigned
}

// ClassEntry stores taxonomy metadata and learned prototypes for a single class.
type ClassEntry struct {
	Meta       ClassMeta   `json:"meta"`
	Prototypes []Prototype `json:"prototypes"`
	TrainedMLP bool        `json:"trained_mlp"` // True if covered by the MLP output layer
}

// mlpWeights stores the 2-layer neural head (InputDim -> HiddenDim -> OutClasses).
type mlpWeights struct {
	InputDim   int       `json:"input_dim"`
	HiddenDim  int       `json:"hidden_dim"`
	OutClasses int       `json:"out_classes"`
	W1         []float32 `json:"w1"` // [HiddenDim * InputDim]
	B1         []float32 `json:"b1"` // [HiddenDim]
	W2         []float32 `json:"w2"` // [OutClasses * HiddenDim]
	B2         []float32 `json:"b2"` // [OutClasses]
}

// Model is a dynamic-dimension (64 / 128 / 256), serializable security vector classifier combining:
//  1. Tier-local Fisher-weighted Multi-Prototype Centroids (supporting instant few-shot
//     incremental learning, active-subspace cross-tier matching, OOD rejection, and attribution),
//  2. A Matryoshka-regularized 2-layer MLP head (InputDim -> H -> C) that retains strong accuracy
//     even when truncated/downgraded to lower protocol tiers.
type Model struct {
	Version        string       `json:"version"`
	Space          SpaceKind    `json:"space"`
	InputDim       int          `json:"input_dim"` // 64, 128, or 256
	Classes        []ClassEntry `json:"classes"`
	FeatureWeights []float32    `json:"feature_weights"` // len == InputDim
	OODMinSim      float32      `json:"ood_min_sim"`
	ProtoTemp      float32      `json:"proto_temp"`
	MLPTemp        float32      `json:"mlp_temp"`
	MLP            *mlpWeights  `json:"mlp,omitempty"`
}

// ClassScore holds a candidate class probability and similarity score.
type ClassScore struct {
	Label      string    `json:"label"`
	Confidence float32   `json:"confidence"`
	ProtoSim   float32   `json:"proto_sim"`
	Meta       ClassMeta `json:"meta"`
}

// Prediction is the explainable verdict returned when judging a vector against a Model.
type Prediction struct {
	Label           string           `json:"label"`
	Meta            ClassMeta        `json:"meta"`
	Confidence      float32          `json:"confidence"`
	AttackProb      float32          `json:"attack_prob"` // Total probability mass on IsAttack classes
	ProtoSimilarity float32          `json:"proto_similarity"`
	EvaluatedDim    int              `json:"evaluated_dim"`
	IsAttack        bool             `json:"is_attack"`
	IsOOD           bool             `json:"is_ood"`
	TopK            []ClassScore     `json:"top_k"`
	TopDrivers      []DimExplanation `json:"top_drivers"`
}

// NewEmptyModel creates an empty 64d Model for incremental prototype learning (v1 compatible).
func NewEmptyModel(space SpaceKind) *Model {
	return NewEmptyModelWithDim(space, DimPVec)
}

// NewEmptyModelWithDim creates an empty Model of dimension inputDim (64, 128, or 256).
func NewEmptyModelWithDim(space SpaceKind, inputDim int) *Model {
	if !ValidInputDim(inputDim) {
		inputDim = DimPVec
	}
	fw := make([]float32, inputDim)
	for i := range fw {
		fw[i] = 1.0
	}
	return &Model{
		Version:        "2.0",
		Space:          space,
		InputDim:       inputDim,
		FeatureWeights: fw,
		OODMinSim:      0.50,
		ProtoTemp:      0.11,
		MLPTemp:        1.0,
	}
}

// Clone returns a copy of Model whose Classes slice can be safely mutated via LearnIncremental
// without affecting concurrent readers of the original Model.
func (m *Model) Clone() *Model {
	if m == nil {
		return nil
	}
	cp := *m
	if cp.InputDim == 0 {
		cp.InputDim = DimPVec
	}
	cp.FeatureWeights = append([]float32(nil), m.FeatureWeights...)
	cp.Classes = make([]ClassEntry, len(m.Classes))
	for i, c := range m.Classes {
		protos := make([]Prototype, len(c.Prototypes))
		for pi, p := range c.Prototypes {
			protos[pi] = Prototype{
				UnitCenter: append([]float32(nil), p.UnitCenter...),
				RawMean:    append([]float32(nil), p.RawMean...),
				RadiusP95:  p.RadiusP95,
				Count:      p.Count,
			}
		}
		cp.Classes[i] = ClassEntry{
			Meta:       c.Meta,
			Prototypes: protos,
			TrainedMLP: c.TrainedMLP,
		}
	}
	if m.MLP != nil {
		mlpCopy := *m.MLP
		mlpCopy.W1 = append([]float32(nil), m.MLP.W1...)
		mlpCopy.B1 = append([]float32(nil), m.MLP.B1...)
		mlpCopy.W2 = append([]float32(nil), m.MLP.W2...)
		mlpCopy.B2 = append([]float32(nil), m.MLP.B2...)
		cp.MLP = &mlpCopy
	}
	return &cp
}

// Downgrade produces a smaller lower-tier Model (targetDim in {64, 128} < m.InputDim)
// by slicing feature weights, prototypes, and the Matryoshka-trained MLP input columns.
func (m *Model) Downgrade(targetDim int) (*Model, error) {
	if m == nil {
		return nil, errors.New("secvec: nil model")
	}
	curDim := m.effectiveDim()
	if !ValidInputDim(targetDim) {
		return nil, fmt.Errorf("secvec: invalid downgrade targetDim %d (want 64, 128, or 256)", targetDim)
	}
	if targetDim > curDim {
		return nil, fmt.Errorf("secvec: cannot downgrade %dd model to %dd (use Upgrade)", curDim, targetDim)
	}
	if targetDim == curDim {
		return m.Clone(), nil
	}

	out := &Model{
		Version:        "2.0",
		Space:          m.Space,
		InputDim:       targetDim,
		FeatureWeights: append([]float32(nil), m.FeatureWeights[:targetDim]...),
		OODMinSim:      m.OODMinSim,
		ProtoTemp:      m.ProtoTemp,
		MLPTemp:        m.MLPTemp,
		Classes:        make([]ClassEntry, len(m.Classes)),
	}
	for ci, ce := range m.Classes {
		protos := make([]Prototype, len(ce.Prototypes))
		for pi, p := range ce.Prototypes {
			protos[pi] = Prototype{
				UnitCenter: append([]float32(nil), p.UnitCenter[:targetDim]...),
				RawMean:    append([]float32(nil), p.RawMean[:targetDim]...),
				RadiusP95:  p.RadiusP95,
				Count:      p.Count,
			}
		}
		out.Classes[ci] = ClassEntry{
			Meta:       ce.Meta,
			Prototypes: protos,
			TrainedMLP: ce.TrainedMLP,
		}
	}
	if m.MLP != nil && m.MLP.HiddenDim > 0 {
		H := m.MLP.HiddenDim
		w1 := make([]float32, H*targetDim)
		for h := 0; h < H; h++ {
			copy(w1[h*targetDim:(h+1)*targetDim], m.MLP.W1[h*curDim:h*curDim+targetDim])
		}
		out.MLP = &mlpWeights{
			InputDim:   targetDim,
			HiddenDim:  H,
			OutClasses: m.MLP.OutClasses,
			W1:         w1,
			B1:         append([]float32(nil), m.MLP.B1...),
			W2:         append([]float32(nil), m.MLP.W2...),
			B2:         append([]float32(nil), m.MLP.B2...),
		}
	}
	return out, nil
}

// Upgrade zero-pads a lower-tier Model to targetDim (128 or 256 >= m.InputDim), preserving
// exact predictions on existing features while opening higher protocol dimensions for
// incremental prototype learning or fine-tuning.
func (m *Model) Upgrade(targetDim int) (*Model, error) {
	if m == nil {
		return nil, errors.New("secvec: nil model")
	}
	curDim := m.effectiveDim()
	if !ValidInputDim(targetDim) {
		return nil, fmt.Errorf("secvec: invalid upgrade targetDim %d (want 64, 128, or 256)", targetDim)
	}
	if targetDim < curDim {
		return nil, fmt.Errorf("secvec: cannot upgrade %dd model to %dd (use Downgrade)", curDim, targetDim)
	}
	if targetDim == curDim {
		return m.Clone(), nil
	}

	fw := make([]float32, targetDim)
	copy(fw, m.FeatureWeights)
	for i := curDim; i < targetDim; i++ {
		fw[i] = 1.0
	}
	out := &Model{
		Version:        "2.0",
		Space:          m.Space,
		InputDim:       targetDim,
		FeatureWeights: fw,
		OODMinSim:      m.OODMinSim,
		ProtoTemp:      m.ProtoTemp,
		MLPTemp:        m.MLPTemp,
		Classes:        make([]ClassEntry, len(m.Classes)),
	}
	for ci, ce := range m.Classes {
		protos := make([]Prototype, len(ce.Prototypes))
		for pi, p := range ce.Prototypes {
			uc := make([]float32, targetDim)
			rm := make([]float32, targetDim)
			copy(uc, p.UnitCenter)
			copy(rm, p.RawMean)
			protos[pi] = Prototype{
				UnitCenter: uc,
				RawMean:    rm,
				RadiusP95:  p.RadiusP95,
				Count:      p.Count,
			}
		}
		out.Classes[ci] = ClassEntry{
			Meta:       ce.Meta,
			Prototypes: protos,
			TrainedMLP: ce.TrainedMLP,
		}
	}
	if m.MLP != nil && m.MLP.HiddenDim > 0 {
		H := m.MLP.HiddenDim
		w1 := make([]float32, H*targetDim)
		for h := 0; h < H; h++ {
			copy(w1[h*targetDim:h*targetDim+curDim], m.MLP.W1[h*curDim:(h+1)*curDim])
		}
		out.MLP = &mlpWeights{
			InputDim:   targetDim,
			HiddenDim:  H,
			OutClasses: m.MLP.OutClasses,
			W1:         w1,
			B1:         append([]float32(nil), m.MLP.B1...),
			W2:         append([]float32(nil), m.MLP.W2...),
			B2:         append([]float32(nil), m.MLP.B2...),
		}
	}
	return out, nil
}

func (m *Model) effectiveDim() int {
	if m.InputDim == DimPVec || m.InputDim == DimPVec2x || m.InputDim == DimPVec4x {
		return m.InputDim
	}
	if len(m.FeatureWeights) > 0 {
		return len(m.FeatureWeights)
	}
	return DimPVec
}

func prepareMLPInputInto(dst, raw, unit []float32, space SpaceKind) {
	n := len(raw)
	switch space {
	case SpaceFlow:
		for i := 0; i < n; i++ {
			switch {
			case i >= 88 && i <= 117:
				dst[i] = raw[i] * 1.40 // Prioritize white-box HTTP protocol & interaction dimensions
			case (i >= 24 && i <= 39) || (i >= 64 && i <= 79):
				dst[i] = raw[i] // Keep canonicalized payload security primitives & benign suppressors
			case i < 24:
				dst[i] = raw[i] * 0.40 // Damp raw parameter scalar morphology
			case i >= 118 && i <= 119:
				dst[i] = unit[i] * 0.45 // HTTP structural sequence rhythm
			default:
				dst[i] = unit[i] * 0.15 // Damp parameter/route hash sketches so unseen URLs generalize
			}
		}
	case SpaceWire:
		for i := 0; i < n; i++ {
			switch {
			case i >= 128 && i <= 175:
				dst[i] = raw[i] * 1.35 // Prioritize white-box L4/TLS/Session/RawProto metrics
			case allDimSpecs[i].Kind == InterpWhiteBox:
				dst[i] = raw[i] * 0.80
			case i >= 176 && i <= 191:
				dst[i] = unit[i] * 0.85 // Packet rhythm spectrum
			default:
				dst[i] = unit[i] * 0.25 // Damp opaque sketches for cross-host generalization
			}
		}
	default:
		for i := 0; i < n; i++ {
			if allDimSpecs[i].Kind == InterpWhiteBox {
				dst[i] = raw[i]
			} else {
				dst[i] = unit[i] * 1.4
			}
		}
	}
}

// Predict judges a 64d PVec against the Model (auto-upgrading if Model is 128d/256d).
func (m *Model) Predict(rawVec PVec) Prediction {
	return m.PredictSlice(rawVec[:])
}

// Predict2x judges a 128d PVec2x against the Model (auto-slicing if Model is 64d, or zero-padding if 256d).
func (m *Model) Predict2x(rawVec PVec2x) Prediction {
	return m.PredictSlice(rawVec[:])
}

// Predict4x judges a 256d PVec4x against the Model (auto-slicing if Model is 64d/128d).
func (m *Model) Predict4x(rawVec PVec4x) Prediction {
	return m.PredictSlice(rawVec[:])
}

// PredictSlice judges any 64d, 128d, or 256d vector slice against m with automatic
// prefix truncation (high-dim vec -> low-dim model) or zero-padded orthogonal upgrade
// (low-dim vec -> high-dim model), executing serially with minimal stack buffers.
func (m *Model) PredictSlice(rawIn []float32) Prediction {
	if m == nil || len(m.Classes) == 0 || len(rawIn) == 0 {
		return Prediction{IsOOD: true}
	}
	D := m.effectiveDim()
	var sRaw [DimPVec4x]float32
	var sUnit [DimPVec4x]float32
	var sX [DimPVec4x]float32

	raw := sRaw[:D]
	if len(rawIn) >= D {
		copy(raw, rawIn[:D])
	} else {
		copy(raw, rawIn)
	}
	u := sUnit[:D]
	TierUnitInto(u, raw)

	numC := len(m.Classes)
	var sProtoSim [64]float32
	var sBestIdx [64]int
	var sProtoProb [64]float64
	var sFinalScore [64]float64
	var sOrder [64]int

	var protoSim []float32
	var bestProtoIdx []int
	var protoProb []float64
	var finalScore []float64
	var order []int
	if numC <= 64 {
		protoSim = sProtoSim[:numC]
		bestProtoIdx = sBestIdx[:numC]
		protoProb = sProtoProb[:numC]
		finalScore = sFinalScore[:numC]
		order = sOrder[:numC]
	} else {
		protoSim = make([]float32, numC)
		bestProtoIdx = make([]int, numC)
		protoProb = make([]float64, numC)
		finalScore = make([]float64, numC)
		order = make([]int, numC)
	}

	maxSim := float32(-1.0)
	maxProtoClass := 0
	for c, ce := range m.Classes {
		best := float32(-1.0)
		bIdx := 0
		for pi, p := range ce.Prototypes {
			sim := WeightedActiveCosine(u, p.UnitCenter, m.FeatureWeights)
			if sim > best {
				best = sim
				bIdx = pi
			}
		}
		protoSim[c] = best
		bestProtoIdx[c] = bIdx
		if best > maxSim {
			maxSim = best
			maxProtoClass = c
		}
	}

	temp := float64(m.ProtoTemp)
	if temp <= 0.01 {
		temp = 0.11
	}
	if numC == 1 {
		protoProb[0] = math.Max(0, (float64(maxSim)-0.55)/0.45)
	} else {
		var sumProto float64
		for c := 0; c < numC; c++ {
			e := math.Exp((float64(protoSim[c]) - float64(maxSim)) / temp)
			protoProb[c] = e
			sumProto += e
		}
		if sumProto > 0 {
			for c := 0; c < numC; c++ {
				protoProb[c] /= sumProto
			}
		}
	}

	if m.MLP != nil && m.MLP.OutClasses > 0 && m.MLP.HiddenDim > 0 {
		mlpOut := m.MLP.OutClasses
		if mlpOut > numC {
			mlpOut = numC
		}
		mlpInDim := m.MLP.InputDim
		if mlpInDim <= 0 {
			mlpInDim = D
		}
		x := sX[:D]
		prepareMLPInputInto(x, raw, u, m.Space)
		H := m.MLP.HiddenDim
		var sHidden [192]float32
		var hidden []float32
		if H <= len(sHidden) {
			hidden = sHidden[:H]
		} else {
			hidden = make([]float32, H)
		}
		usableD := minInt(D, mlpInDim)
		for h := 0; h < H; h++ {
			sum := m.MLP.B1[h]
			row := m.MLP.W1[h*mlpInDim : h*mlpInDim+usableD]
			for d := 0; d < usableD; d++ {
				sum += row[d] * x[d]
			}
			if sum > 0 {
				hidden[h] = sum
			}
		}

		var sLogits [64]float64
		var sMLPProb [64]float64
		var logits, mlpProb []float64
		if mlpOut <= 64 {
			logits = sLogits[:mlpOut]
			mlpProb = sMLPProb[:mlpOut]
		} else {
			logits = make([]float64, mlpOut)
			mlpProb = make([]float64, mlpOut)
		}
		invMTemp := 1.0
		if m.MLPTemp > 0.05 {
			invMTemp = 1.0 / float64(m.MLPTemp)
		}
		maxLogit := -1e30
		for c := 0; c < mlpOut; c++ {
			sum := m.MLP.B2[c]
			row := m.MLP.W2[c*H : (c+1)*H]
			for h := 0; h < H; h++ {
				sum += row[h] * hidden[h]
			}
			sc := float64(sum) * invMTemp
			logits[c] = sc
			if sc > maxLogit {
				maxLogit = sc
			}
		}
		var sumExp float64
		for c := 0; c < mlpOut; c++ {
			e := math.Exp(logits[c] - maxLogit)
			mlpProb[c] = e
			sumExp += e
		}
		for c := 0; c < mlpOut; c++ {
			mlpProb[c] /= sumExp
		}

		var total float64
		for c := 0; c < numC; c++ {
			if c < mlpOut && m.Classes[c].TrainedMLP {
				finalScore[c] = 0.72*mlpProb[c] + 0.28*protoProb[c]
			} else {
				inc := protoProb[c]
				if c == maxProtoClass && protoSim[c] >= 0.78 {
					inc = math.Max(inc, float64(protoSim[c]))
				}
				finalScore[c] = inc
			}
			total += finalScore[c]
		}
		if total > 0 {
			for c := 0; c < numC; c++ {
				finalScore[c] /= total
			}
		}
	} else {
		copy(finalScore, protoProb)
	}

	var atkMass float64
	for c := 0; c < numC; c++ {
		order[c] = c
		if m.Classes[c].Meta.IsAttack {
			atkMass += finalScore[c]
		}
	}
	sort.Slice(order, func(i, j int) bool {
		return finalScore[order[i]] > finalScore[order[j]]
	})

	winIdx := order[0]
	winEntry := m.Classes[winIdx]
	winSim := protoSim[winIdx]

	conf := float32(finalScore[winIdx])
	oodFloor := m.OODMinSim
	if oodFloor <= 0 {
		oodFloor = 0.48
	}
	isOOD := maxSim < oodFloor
	if numC == 1 {
		if oodFloor < 0.88 {
			oodFloor = 0.88
		}
		p := winEntry.Prototypes[bestProtoIdx[winIdx]]
		var sketchDot, sA, sB float64
		for i := SketchDimStart; i < DimPVec && i < len(p.RawMean); i++ {
			a, b := float64(raw[i]), float64(p.RawMean[i])
			sketchDot += a * b
			sA += a * a
			sB += b * b
		}
		sketchSim := 0.0
		if sA > 1e-9 && sB > 1e-9 {
			sketchSim = sketchDot / math.Sqrt(sA*sB)
		}
		if maxSim < oodFloor || sketchSim < 0.45 {
			isOOD = true
		}
		conf = clamp01((float64(maxSim) - 0.70) / 0.30)
		if !isOOD && winEntry.Meta.IsAttack {
			atkMass = float64(conf)
		} else {
			atkMass = 0
		}
	}
	if isOOD {
		scale := clamp01(float64(maxSim) / float64(oodFloor))
		conf *= scale
		atkMass *= float64(scale)
	}

	topN := 3
	if numC < topN {
		topN = numC
	}
	topK := make([]ClassScore, topN)
	for i := 0; i < topN; i++ {
		ci := order[i]
		topK[i] = ClassScore{
			Label:      m.Classes[ci].Meta.Name,
			Confidence: float32(finalScore[ci]),
			ProtoSim:   protoSim[ci],
			Meta:       m.Classes[ci].Meta,
		}
	}

	var drivers []DimExplanation
	if len(winEntry.Prototypes) > 0 {
		p := winEntry.Prototypes[bestProtoIdx[winIdx]]
		drivers = explainDriversSlice(raw, p.RawMean, m.FeatureWeights, 5)
	}

	return Prediction{
		Label:           winEntry.Meta.Name,
		Meta:            winEntry.Meta,
		Confidence:      conf,
		AttackProb:      clamp01(atkMass),
		ProtoSimilarity: winSim,
		EvaluatedDim:    minInt(len(rawIn), D),
		IsAttack:        winEntry.Meta.IsAttack && !isOOD,
		IsOOD:           isOOD,
		TopK:            topK,
		TopDrivers:      drivers,
	}
}

func explainDriversSlice(rawVec, protoMean, fw []float32, topK int) []DimExplanation {
	n := minInt(len(rawVec), minInt(len(protoMean), minInt(len(fw), DimPVec4x)))
	out := make([]DimExplanation, 0, 16)
	for i := 0; i < n; i++ {
		sp := allDimSpecs[i]
		if sp.Kind != InterpWhiteBox || rawVec[i] < 0.05 {
			continue
		}
		align := 0.35 + 0.65*protoMean[i]
		contrib := rawVec[i] * align * fw[i]
		if contrib < 0.04 {
			continue
		}
		out = append(out, DimExplanation{
			Index:        i,
			Tier:         sp.Tier,
			Name:         sp.Name,
			CNName:       sp.CNName,
			Group:        sp.Group,
			Kind:         sp.Kind,
			Value:        rawVec[i],
			Contribution: contrib,
		})
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].Contribution > out[j].Contribution
	})
	if topK > 0 && len(out) > topK {
		out = out[:topK]
	}
	return out
}

// LearnIncremental adds a new class or appends prototypes using 64d PVecs (v1 compatible).
func (m *Model) LearnIncremental(meta ClassMeta, rawVecs []PVec, maxProtos int) error {
	slices := make([][]float32, len(rawVecs))
	for i := range rawVecs {
		v := rawVecs[i]
		slices[i] = append([]float32(nil), v[:]...)
	}
	return m.LearnIncrementalSlice(meta, slices, maxProtos)
}

// LearnIncrementalSlice adds a new class or appends prototypes using dynamic-dimension vectors
// (automatically adapting each sample to m.InputDim via prefix slice or zero-padding).
func (m *Model) LearnIncrementalSlice(meta ClassMeta, rawVecs [][]float32, maxProtos int) error {
	if len(rawVecs) == 0 {
		return errors.New("secvec: LearnIncremental requires at least 1 vector")
	}
	if meta.Name == "" {
		return errors.New("secvec: ClassMeta.Name must not be empty")
	}
	if meta.Category == "" {
		looked := LookupClassMeta(meta.Name)
		if looked.Category != "custom" {
			meta = looked
		} else if meta.IsAttack {
			meta.Category = "attack"
		} else {
			meta.Category = "custom"
		}
	}
	if maxProtos <= 0 {
		maxProtos = 3
	}
	D := m.effectiveDim()
	adapted := make([][]float32, len(rawVecs))
	for i, rv := range rawVecs {
		buf := make([]float32, D)
		if len(rv) >= D {
			copy(buf, rv[:D])
		} else {
			copy(buf, rv)
		}
		adapted[i] = buf
	}
	protos := buildClassPrototypesSlice(adapted, D, maxProtos, 42)
	for i := range m.Classes {
		if m.Classes[i].Meta.Name == meta.Name {
			m.Classes[i].Prototypes = append(m.Classes[i].Prototypes, protos...)
			return nil
		}
	}
	m.Classes = append(m.Classes, ClassEntry{
		Meta:       meta,
		Prototypes: protos,
		TrainedMLP: false,
	})
	return nil
}

// ==================== Binary (.svmodel v2 + v1 Back-Compat) & JSON ====================

// MarshalBinary encodes the Model into a compact v2 gzip-compressed, SHA-256 verified binary blob.
func (m *Model) MarshalBinary() ([]byte, error) {
	var payload bytes.Buffer
	gz, err := gzip.NewWriterLevel(&payload, gzip.BestCompression)
	if err != nil {
		return nil, err
	}
	if err := writeModelPayloadV2(gz, m); err != nil {
		_ = gz.Close()
		return nil, err
	}
	if err := gz.Close(); err != nil {
		return nil, err
	}
	compressed := payload.Bytes()
	sum := sha256.Sum256(compressed)

	var out bytes.Buffer
	out.Grow(4 + 2 + 32 + len(compressed))
	out.Write(modelMagic[:])
	_ = binary.Write(&out, binary.LittleEndian, modelFormatVersionV2)
	out.Write(sum[:])
	out.Write(compressed)
	return out.Bytes(), nil
}

// UnmarshalBinary decodes and verifies both v2 and legacy v1 .svmodel binary blobs.
func (m *Model) UnmarshalBinary(data []byte) error {
	if len(data) < 4+2+32 {
		return errInvalidModelFile
	}
	if !bytes.Equal(data[:4], modelMagic[:]) {
		return errInvalidModelFile
	}
	ver := binary.LittleEndian.Uint16(data[4:6])
	if ver != modelFormatVersionV1 && ver != modelFormatVersionV2 {
		return fmt.Errorf("secvec: unsupported model version %d", ver)
	}
	var expected [32]byte
	copy(expected[:], data[6:38])
	compressed := data[38:]
	actual := sha256.Sum256(compressed)
	if actual != expected {
		return errors.New("secvec: .svmodel SHA-256 checksum mismatch")
	}
	gz, err := gzip.NewReader(bytes.NewReader(compressed))
	if err != nil {
		return err
	}
	defer gz.Close()
	return readModelPayloadCompat(gz, m, ver)
}

// SaveFile writes the Model in compact .svmodel v2 binary format to path.
func (m *Model) SaveFile(path string) error {
	b, err := m.MarshalBinary()
	if err != nil {
		return err
	}
	return os.WriteFile(path, b, 0644)
}

// LoadModel loads a Model from a .svmodel (v1 or v2) or JSON file on disk.
func LoadModel(path string) (*Model, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return DecodeModel(b)
}

// DecodeModel decodes a Model from .svmodel bytes (v1/v2) or JSON bytes.
func DecodeModel(b []byte) (*Model, error) {
	var m Model
	trim := bytes.TrimSpace(b)
	if len(trim) > 0 && trim[0] == '{' {
		if err := json.Unmarshal(trim, &m); err != nil {
			return nil, err
		}
		if m.InputDim == 0 {
			m.InputDim = len(m.FeatureWeights)
			if m.InputDim == 0 {
				m.InputDim = DimPVec
			}
		}
		return &m, nil
	}
	if err := m.UnmarshalBinary(b); err != nil {
		return nil, err
	}
	return &m, nil
}

// SaveJSON writes the Model as human-inspectable indented JSON.
func (m *Model) SaveJSON(path string) error {
	b, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, b, 0644)
}

type modelHeaderJSON struct {
	Version    string      `json:"version"`
	Space      SpaceKind   `json:"space"`
	InputDim   int         `json:"input_dim"`
	OODMinSim  float32     `json:"ood_min_sim"`
	ProtoTemp  float32     `json:"proto_temp"`
	MLPTemp    float32     `json:"mlp_temp,omitempty"`
	HasMLP     bool        `json:"has_mlp"`
	HiddenDim  int         `json:"hidden_dim"`
	OutClasses int         `json:"out_classes"`
	Classes    []classWire `json:"classes"`
}

type classWire struct {
	Meta       ClassMeta `json:"meta"`
	TrainedMLP bool      `json:"trained_mlp"`
	NumProtos  int       `json:"num_protos"`
	Counts     []int     `json:"counts"`
	Radii      []float32 `json:"radii"`
}

func writeModelPayloadV2(w io.Writer, m *Model) error {
	D := m.effectiveDim()
	hdr := modelHeaderJSON{
		Version:   "2.0",
		Space:     m.Space,
		InputDim:  D,
		OODMinSim: m.OODMinSim,
		ProtoTemp: m.ProtoTemp,
		MLPTemp:   m.MLPTemp,
		Classes:   make([]classWire, len(m.Classes)),
	}
	if m.MLP != nil && len(m.MLP.W1) > 0 {
		hdr.HasMLP = true
		hdr.HiddenDim = m.MLP.HiddenDim
		hdr.OutClasses = m.MLP.OutClasses
	}
	for i, c := range m.Classes {
		cw := classWire{
			Meta:       c.Meta,
			TrainedMLP: c.TrainedMLP,
			NumProtos:  len(c.Prototypes),
			Counts:     make([]int, len(c.Prototypes)),
			Radii:      make([]float32, len(c.Prototypes)),
		}
		for pi, p := range c.Prototypes {
			cw.Counts[pi] = p.Count
			cw.Radii[pi] = p.RadiusP95
		}
		hdr.Classes[i] = cw
	}
	hb, err := json.Marshal(hdr)
	if err != nil {
		return err
	}
	if err := binary.Write(w, binary.LittleEndian, uint32(len(hb))); err != nil {
		return err
	}
	if _, err := w.Write(hb); err != nil {
		return err
	}

	fw := m.FeatureWeights
	if len(fw) < D {
		fwPad := make([]float32, D)
		copy(fwPad, fw)
		fw = fwPad
	}
	if err := binary.Write(w, binary.LittleEndian, fw[:D]); err != nil {
		return err
	}
	for _, c := range m.Classes {
		for _, p := range c.Prototypes {
			if err := binary.Write(w, binary.LittleEndian, p.UnitCenter[:D]); err != nil {
				return err
			}
			if err := binary.Write(w, binary.LittleEndian, p.RawMean[:D]); err != nil {
				return err
			}
		}
	}
	if hdr.HasMLP {
		if err := binary.Write(w, binary.LittleEndian, m.MLP.W1[:hdr.HiddenDim*D]); err != nil {
			return err
		}
		if err := binary.Write(w, binary.LittleEndian, m.MLP.B1[:hdr.HiddenDim]); err != nil {
			return err
		}
		if err := binary.Write(w, binary.LittleEndian, m.MLP.W2[:hdr.OutClasses*hdr.HiddenDim]); err != nil {
			return err
		}
		if err := binary.Write(w, binary.LittleEndian, m.MLP.B2[:hdr.OutClasses]); err != nil {
			return err
		}
	}
	return nil
}

func readModelPayloadCompat(r io.Reader, m *Model, ver uint16) error {
	var hLen uint32
	if err := binary.Read(r, binary.LittleEndian, &hLen); err != nil {
		return err
	}
	if hLen > 16*1024*1024 {
		return errInvalidModelFile
	}
	hb := make([]byte, hLen)
	if _, err := io.ReadFull(r, hb); err != nil {
		return err
	}
	var hdr modelHeaderJSON
	if err := json.Unmarshal(hb, &hdr); err != nil {
		return err
	}
	D := hdr.InputDim
	if ver == modelFormatVersionV1 || D == 0 {
		D = DimPVec
	}
	if !ValidInputDim(D) {
		return fmt.Errorf("secvec: invalid InputDim %d in model header", D)
	}

	m.Version = hdr.Version
	m.Space = hdr.Space
	m.InputDim = D
	m.OODMinSim = hdr.OODMinSim
	m.ProtoTemp = hdr.ProtoTemp
	m.MLPTemp = hdr.MLPTemp
	if m.MLPTemp <= 0 {
		m.MLPTemp = 1.0
	}

	m.FeatureWeights = make([]float32, D)
	if err := binary.Read(r, binary.LittleEndian, m.FeatureWeights); err != nil {
		return err
	}
	m.Classes = make([]ClassEntry, len(hdr.Classes))
	for i, cw := range hdr.Classes {
		ce := ClassEntry{
			Meta:       cw.Meta,
			TrainedMLP: cw.TrainedMLP,
			Prototypes: make([]Prototype, cw.NumProtos),
		}
		for pi := 0; pi < cw.NumProtos; pi++ {
			uc := make([]float32, D)
			rm := make([]float32, D)
			if err := binary.Read(r, binary.LittleEndian, uc); err != nil {
				return err
			}
			if err := binary.Read(r, binary.LittleEndian, rm); err != nil {
				return err
			}
			ce.Prototypes[pi] = Prototype{
				UnitCenter: uc,
				RawMean:    rm,
				Count:      cw.Counts[pi],
				RadiusP95:  cw.Radii[pi],
			}
		}
		m.Classes[i] = ce
	}
	if hdr.HasMLP {
		H, C := hdr.HiddenDim, hdr.OutClasses
		mlp := &mlpWeights{
			InputDim:   D,
			HiddenDim:  H,
			OutClasses: C,
			W1:         make([]float32, H*D),
			B1:         make([]float32, H),
			W2:         make([]float32, C*H),
			B2:         make([]float32, C),
		}
		if err := binary.Read(r, binary.LittleEndian, mlp.W1); err != nil {
			return err
		}
		if err := binary.Read(r, binary.LittleEndian, mlp.B1); err != nil {
			return err
		}
		if err := binary.Read(r, binary.LittleEndian, mlp.W2); err != nil {
			return err
		}
		if err := binary.Read(r, binary.LittleEndian, mlp.B2); err != nil {
			return err
		}
		m.MLP = mlp
	} else {
		m.MLP = nil
	}
	return nil
}
