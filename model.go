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

const modelFormatVersion uint16 = 1

// Prototype represents a learned sub-cluster centroid within a class.
type Prototype struct {
	UnitCenter Vec64   `json:"unit_center"` // Block-balanced unit vector for cosine matching
	RawMean    Vec64   `json:"raw_mean"`    // Mean raw vector for white-box driver attribution
	RadiusP95  float32 `json:"radius_p95"`  // 95th-percentile cosine distance within sub-cluster
	Count      int     `json:"count"`       // Number of training samples assigned
}

// ClassEntry stores taxonomy metadata and learned prototypes for a single class.
type ClassEntry struct {
	Meta       ClassMeta   `json:"meta"`
	Prototypes []Prototype `json:"prototypes"`
	TrainedMLP bool        `json:"trained_mlp"` // True if covered by the MLP output layer
}

// mlpWeights stores the 2-layer neural head (64 -> HiddenDim -> MLPClasses).
type mlpWeights struct {
	HiddenDim  int       `json:"hidden_dim"`
	OutClasses int       `json:"out_classes"`
	W1         []float32 `json:"w1"` // [HiddenDim * Dim]
	B1         []float32 `json:"b1"` // [HiddenDim]
	W2         []float32 `json:"w2"` // [OutClasses * HiddenDim]
	B2         []float32 `json:"b2"` // [OutClasses]
}

// Model is a self-contained, serializable security vector classifier combining:
//  1. Discriminative Fisher-weighted Multi-Prototype Centroids (supports instant
//     few-shot incremental learning, OOD detection, and white-box attribution), and
//  2. A pure-Go 2-layer MLP head (64 -> H -> C) for sharp non-linear boundaries.
type Model struct {
	Version        string       `json:"version"`
	Space          SpaceKind    `json:"space"`
	Classes        []ClassEntry `json:"classes"`
	FeatureWeights Vec64        `json:"feature_weights"`
	OODMinSim      float32      `json:"ood_min_sim"` // Cosine similarity floor below which IsOOD is flagged
	ProtoTemp      float32      `json:"proto_temp"`  // Temperature for prototype softmax calibration
	MLP            *mlpWeights  `json:"mlp,omitempty"`
}

// ClassScore holds a candidate class probability and similarity score.
type ClassScore struct {
	Label      string    `json:"label"`
	Confidence float32   `json:"confidence"`
	ProtoSim   float32   `json:"proto_sim"`
	Meta       ClassMeta `json:"meta"`
}

// Prediction is the explainable verdict returned when judging a Vec64 against a Model.
type Prediction struct {
	Label           string           `json:"label"`
	Meta            ClassMeta        `json:"meta"`
	Confidence      float32          `json:"confidence"`
	ProtoSimilarity float32          `json:"proto_similarity"`
	IsAttack        bool             `json:"is_attack"`
	IsOOD           bool             `json:"is_ood"` // True if vector is far from all known prototypes
	TopK            []ClassScore     `json:"top_k"`
	TopDrivers      []DimExplanation `json:"top_drivers"` // Top interpretable dimensions driving this match
}

// NewEmptyModel creates an empty Model for incremental prototype learning or custom training.
func NewEmptyModel(space SpaceKind) *Model {
	var fw Vec64
	for i := 0; i < Dim; i++ {
		fw[i] = 1.0
	}
	return &Model{
		Version:        "1.0",
		Space:          space,
		FeatureWeights: fw,
		OODMinSim:      0.52,
		ProtoTemp:      0.12,
	}
}

func prepareMLPInput(raw, unit Vec64) Vec64 {
	var x Vec64
	// Explicit dims [0..39] are already well-scaled in [0, 1];
	// transition & sketch dims [40..63] come from unit/raw scaled cleanly.
	for i := 0; i < ExplicitDimCount; i++ {
		x[i] = raw[i]
	}
	for i := ExplicitDimCount; i < Dim; i++ {
		x[i] = unit[i] * 1.5
	}
	return x
}

// Predict judges rawVec against the Model serially on the caller's goroutine,
// returning class taxonomy (CWE, ATT&CK), calibrated confidence, OOD flag, and top explainable drivers.
func (m *Model) Predict(rawVec Vec64) Prediction {
	if m == nil || len(m.Classes) == 0 {
		return Prediction{IsOOD: true}
	}
	u := rawVec.Unit()
	numC := len(m.Classes)

	// Stack buffers avoid heap allocations for up to 64 classes & 128 hidden units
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

	// 1. Prototype similarity per class
	maxSim := float32(-1.0)
	maxProtoClass := 0

	for c, ce := range m.Classes {
		best := float32(-1.0)
		bIdx := 0
		for pi, p := range ce.Prototypes {
			sim := WeightedCosine(u, p.UnitCenter, m.FeatureWeights)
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

	// Temperature-scaled prototype probabilities
	temp := float64(m.ProtoTemp)
	if temp <= 0.01 {
		temp = 0.12
	}
	if numC == 1 {
		// One-class model: softmax over 1 item is trivially 1.0, so calibrate directly from cosine similarity!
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

	// 2. MLP forward pass (if trained)
	if m.MLP != nil && m.MLP.OutClasses > 0 && m.MLP.HiddenDim > 0 {
		mlpOut := m.MLP.OutClasses
		if mlpOut > numC {
			mlpOut = numC
		}
		x := prepareMLPInput(rawVec, u)
		H := m.MLP.HiddenDim
		var sHidden [128]float32
		var hidden []float32
		if H <= 128 {
			hidden = sHidden[:H]
		} else {
			hidden = make([]float32, H)
		}
		for h := 0; h < H; h++ {
			sum := m.MLP.B1[h]
			row := m.MLP.W1[h*Dim : (h+1)*Dim]
			for d := 0; d < Dim; d++ {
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
		maxLogit := -1e30
		for c := 0; c < mlpOut; c++ {
			sum := m.MLP.B2[c]
			row := m.MLP.W2[c*H : (c+1)*H]
			for h := 0; h < H; h++ {
				sum += row[h] * hidden[h]
			}
			logits[c] = float64(sum)
			if logits[c] > maxLogit {
				maxLogit = logits[c]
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

		// Blend MLP probability + Prototype probability; support incremental classes (c >= mlpOut) seamlessly!
		var total float64
		for c := 0; c < numC; c++ {
			if c < mlpOut && m.Classes[c].TrainedMLP {
				finalScore[c] = 0.68*mlpProb[c] + 0.32*protoProb[c]
			} else {
				// Incremental prototype-only class: boost when prototype similarity is strong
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

	// Rank classes
	for i := range order {
		order[i] = i
	}
	sort.Slice(order, func(i, j int) bool {
		return finalScore[order[i]] > finalScore[order[j]]
	})

	winIdx := order[0]
	winEntry := m.Classes[winIdx]
	winSim := protoSim[winIdx]

	// Calibrate confidence downward if vector is far in OOD space
	conf := float32(finalScore[winIdx])
	oodFloor := m.OODMinSim
	if oodFloor <= 0 {
		oodFloor = 0.50
	}
	isOOD := maxSim < oodFloor
	if numC == 1 {
		// One-class custom signature model: require tight overall similarity (>=0.88)
		// AND local N-gram sketch agreement (>=0.45) so generic identifiers like "ping" never collide.
		if oodFloor < 0.88 {
			oodFloor = 0.88
		}
		p := winEntry.Prototypes[bestProtoIdx[winIdx]]
		var sketchDot, sA, sB float64
		for i := SketchDimStart; i < Dim; i++ {
			a, b := float64(rawVec[i]), float64(p.RawMean[i])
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
	}
	if isOOD {
		conf *= clamp01(float64(maxSim) / float64(oodFloor))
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
		drivers = explainDrivers(m.Space, rawVec, p.RawMean, m.FeatureWeights, 5)
	}

	return Prediction{
		Label:           winEntry.Meta.Name,
		Meta:            winEntry.Meta,
		Confidence:      conf,
		ProtoSimilarity: winSim,
		IsAttack:        winEntry.Meta.IsAttack && !isOOD,
		IsOOD:           isOOD,
		TopK:            topK,
		TopDrivers:      drivers,
	}
}

func explainDrivers(space SpaceKind, rawVec, protoMean, fw Vec64, topK int) []DimExplanation {
	specs := payloadDimSpecs
	if space == SpaceFlow {
		specs = flowDimSpecs
	}
	out := make([]DimExplanation, 0, ExplicitDimCount)
	for i := 0; i < ExplicitDimCount; i++ {
		if rawVec[i] < 0.05 {
			continue
		}
		// Driver score reflects both activation in sample and alignment with class prototype
		align := 0.35 + 0.65*protoMean[i]
		contrib := rawVec[i] * align * fw[i]
		if contrib < 0.04 {
			continue
		}
		sp := specs[i]
		out = append(out, DimExplanation{
			Index:        i,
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

// LearnIncremental adds a new class (or appends new prototypes to an existing class)
// in sub-millisecond time using Spherical K-Means++, immediately enabling detection
// of new attack payload families without full MLP retraining.
func (m *Model) LearnIncremental(meta ClassMeta, rawVecs []Vec64, maxProtos int) error {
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
	protos := buildClassPrototypes(rawVecs, maxProtos, 42)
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

// ==================== Binary (.svmodel) & JSON Serialization ====================

// MarshalBinary encodes the Model into a compact, gzip-compressed, SHA-256 verified binary blob.
func (m *Model) MarshalBinary() ([]byte, error) {
	var payload bytes.Buffer
	gz, err := gzip.NewWriterLevel(&payload, gzip.BestCompression)
	if err != nil {
		return nil, err
	}
	if err := writeModelPayload(gz, m); err != nil {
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
	_ = binary.Write(&out, binary.LittleEndian, modelFormatVersion)
	out.Write(sum[:])
	out.Write(compressed)
	return out.Bytes(), nil
}

// UnmarshalBinary decodes and verifies a .svmodel binary blob into m.
func (m *Model) UnmarshalBinary(data []byte) error {
	if len(data) < 4+2+32 {
		return errInvalidModelFile
	}
	if !bytes.Equal(data[:4], modelMagic[:]) {
		return errInvalidModelFile
	}
	ver := binary.LittleEndian.Uint16(data[4:6])
	if ver != modelFormatVersion {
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
	return readModelPayload(gz, m)
}

// SaveFile writes the Model in compact .svmodel binary format to path.
func (m *Model) SaveFile(path string) error {
	b, err := m.MarshalBinary()
	if err != nil {
		return err
	}
	return os.WriteFile(path, b, 0644)
}

// LoadModel loads a Model from a .svmodel binary file on disk.
func LoadModel(path string) (*Model, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return DecodeModel(b)
}

// DecodeModel decodes a Model from .svmodel bytes (or JSON if starting with '{').
func DecodeModel(b []byte) (*Model, error) {
	var m Model
	trim := bytes.TrimSpace(b)
	if len(trim) > 0 && trim[0] == '{' {
		if err := json.Unmarshal(trim, &m); err != nil {
			return nil, err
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
	Version    string       `json:"version"`
	Space      SpaceKind    `json:"space"`
	OODMinSim  float32      `json:"ood_min_sim"`
	ProtoTemp  float32      `json:"proto_temp"`
	HasMLP     bool         `json:"has_mlp"`
	HiddenDim  int          `json:"hidden_dim"`
	OutClasses int          `json:"out_classes"`
	Classes    []classWire  `json:"classes"`
}

type classWire struct {
	Meta       ClassMeta `json:"meta"`
	TrainedMLP bool      `json:"trained_mlp"`
	NumProtos  int       `json:"num_protos"`
	Counts     []int     `json:"counts"`
	Radii      []float32 `json:"radii"`
}

func writeModelPayload(w io.Writer, m *Model) error {
	hdr := modelHeaderJSON{
		Version:   m.Version,
		Space:     m.Space,
		OODMinSim: m.OODMinSim,
		ProtoTemp: m.ProtoTemp,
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
	// Write FeatureWeights + Prototypes + MLP weights as compact little-endian float32 arrays
	if err := binary.Write(w, binary.LittleEndian, m.FeatureWeights[:]); err != nil {
		return err
	}
	for _, c := range m.Classes {
		for _, p := range c.Prototypes {
			if err := binary.Write(w, binary.LittleEndian, p.UnitCenter[:]); err != nil {
				return err
			}
			if err := binary.Write(w, binary.LittleEndian, p.RawMean[:]); err != nil {
				return err
			}
		}
	}
	if hdr.HasMLP {
		if err := binary.Write(w, binary.LittleEndian, m.MLP.W1); err != nil {
			return err
		}
		if err := binary.Write(w, binary.LittleEndian, m.MLP.B1); err != nil {
			return err
		}
		if err := binary.Write(w, binary.LittleEndian, m.MLP.W2); err != nil {
			return err
		}
		if err := binary.Write(w, binary.LittleEndian, m.MLP.B2); err != nil {
			return err
		}
	}
	return nil
}

func readModelPayload(r io.Reader, m *Model) error {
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
	m.Version = hdr.Version
	m.Space = hdr.Space
	m.OODMinSim = hdr.OODMinSim
	m.ProtoTemp = hdr.ProtoTemp
	if err := binary.Read(r, binary.LittleEndian, m.FeatureWeights[:]); err != nil {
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
			if err := binary.Read(r, binary.LittleEndian, ce.Prototypes[pi].UnitCenter[:]); err != nil {
				return err
			}
			if err := binary.Read(r, binary.LittleEndian, ce.Prototypes[pi].RawMean[:]); err != nil {
				return err
			}
			ce.Prototypes[pi].Count = cw.Counts[pi]
			ce.Prototypes[pi].RadiusP95 = cw.Radii[pi]
		}
		m.Classes[i] = ce
	}
	if hdr.HasMLP {
		H, C := hdr.HiddenDim, hdr.OutClasses
		mlp := &mlpWeights{
			HiddenDim:  H,
			OutClasses: C,
			W1:         make([]float32, H*Dim),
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
