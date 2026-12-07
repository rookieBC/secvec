package secvec

import (
	"sort"
	"strings"
)

// ChainPolicy controls how stages in a serial Chain short-circuit or cascade across resolutions.
type ChainPolicy uint8

const (
	// PolicyStopOnAttack stops immediately when a stage reports a confident attack verdict.
	PolicyStopOnAttack ChainPolicy = iota
	// PolicyCascade (CascadeFunnel) short-circuits ultra-confident clean scalars or unmistakable
	// high-confidence attacks at 64d, while escalating gray-zone or context-sensitive vectors
	// (such as natural-prose fields carrying SQL/JS words) to 128d / 256d stages for disambiguation!
	PolicyCascade
	// PolicyRunAll executes every stage in series and selects the highest-resolution / highest-priority verdict.
	PolicyRunAll
)

// StageResult records one stage's judgment in a serial Chain.
type StageResult struct {
	StageName  string     `json:"stage_name"`
	Prediction Prediction `json:"prediction"`
}

// ChainVerdict is the combined result of running a vector through a serial Chain of stages.
type ChainVerdict struct {
	Final  Prediction    `json:"final"`
	Stages []StageResult `json:"stages"`
}

// Stage is a single synchronous processing step in a serial Chain (accepting 64d, 128d, or 256d slices).
type Stage interface {
	Name() string
	EvaluateSlice(rawVec []float32) (pred Prediction, stop bool)
}

// ModelStage wraps a dynamic-dimension *Model (64d, 128d, or 256d) as a serial Stage.
type ModelStage struct {
	StageLabel      string
	Model           *Model
	AttackThreshold float32 // Minimum confidence to treat attack verdict as authoritative (default 0.52)
	ShortCircuitAtk float32 // High-confidence threshold for immediate 64d short-circuit (default 0.90)
	ShortCircuitBen float32 // High-confidence threshold for immediate 64d benign exit (default 0.90)
}

func (s *ModelStage) Name() string {
	if s.StageLabel != "" {
		return s.StageLabel
	}
	return "model_stage"
}

func (s *ModelStage) EvaluateSlice(rawVec []float32) (Prediction, bool) {
	if s.Model == nil {
		return Prediction{IsOOD: true}, false
	}
	// If this is a higher-tier stage (e.g. 128d or 256d) and rawVec only has 64d, only run if appropriate
	mDim := s.Model.effectiveDim()
	pred := s.Model.PredictSlice(rawVec)

	scAtk := s.ShortCircuitAtk
	if scAtk <= 0 {
		scAtk = 0.90
	}
	scBen := s.ShortCircuitBen
	if scBen <= 0 {
		scBen = 0.90
	}

	// If input carries Tier-2 benign prose/doc/URI suppressors ([76..79]) and a 64d stage flagged an attack,
	// DO NOT short-circuit at 64d — let the 128d context-aware stage arbitrate and suppress false positives!
	hasTier2Suppressor := len(rawVec) >= DimPVec2x &&
		(rawVec[Dim2xSuppressProse] > 0.5 || rawVec[Dim2xSuppressCodeDoc] > 0.5 ||
			rawVec[Dim2xSuppressSafeURI] > 0.5 || rawVec[Dim2xSuppressCleanStruct] > 0.5)

	if mDim == DimPVec && hasTier2Suppressor && pred.IsAttack {
		return pred, false
	}
	if pred.IsAttack && pred.Confidence >= scAtk {
		return pred, true
	}
	if !pred.IsAttack && !pred.IsOOD && pred.Confidence >= scBen && pred.AttackProb < 0.12 {
		return pred, true
	}
	return pred, false
}

// FastScalarGate short-circuits strictly clean numeric scalars and standard UUIDs in < 0.1 µs.
type FastScalarGate struct{}

func (FastScalarGate) Name() string { return "fast_scalar_gate" }

func (FastScalarGate) EvaluateSlice(v []float32) (Prediction, bool) {
	if len(v) < DimPVec {
		return Prediction{IsOOD: true}, false
	}
	if v[DimNumericPurity] >= 0.99 && v[DimQuoteImbalance] == 0 && v[DimSymbolDensity] == 0 {
		meta := LookupClassMeta(ClassBenignNumeric)
		return Prediction{
			Label:           meta.Name,
			Meta:            meta,
			Confidence:      0.99,
			ProtoSimilarity: 1.0,
			EvaluatedDim:    DimPVec,
		}, true
	}
	if v[DimHashLike] >= 0.98 && v[DimSymbolRichness] <= 0.10 && v[DimQuoteImbalance] == 0 {
		meta := LookupClassMeta(ClassBenignHashUUID)
		return Prediction{
			Label:           meta.Name,
			Meta:            meta,
			Confidence:      0.98,
			ProtoSimilarity: 0.99,
			EvaluatedDim:    DimPVec,
		}, true
	}
	return Prediction{IsOOD: true}, false
}

// Chain executes multiple multi-resolution Stages strictly in series on a single goroutine.
type Chain struct {
	Policy ChainPolicy
	Stages []Stage
}

// NewChain constructs a serial classification Chain.
func NewChain(policy ChainPolicy, stages ...Stage) *Chain {
	return &Chain{Policy: policy, Stages: stages}
}

// Append adds another Stage to the end of the serial Chain.
func (c *Chain) Append(stage Stage) {
	c.Stages = append(c.Stages, stage)
}

// RunPayload executes lazy multi-resolution embedding & cascade evaluation:
// it computes only 64d PVec first so FastScalarGate and high-confidence 64d benign hits
// short-circuit immediately, upgrading to 128d PVec2x only when escalated to higher stages!
func (c *Chain) RunPayload(raw []byte) (PVec, ChainVerdict) {
	p1 := EmbedPayload(raw)
	if len(c.Stages) == 0 {
		return p1, ChainVerdict{}
	}
	// Fast-path check for FastScalarGate at head of chain
	if c.Policy == PolicyCascade {
		if _, isFast := c.Stages[0].(FastScalarGate); isFast {
			if pred, stop := c.Stages[0].EvaluateSlice(p1[:]); stop {
				return p1, ChainVerdict{
					Final:  pred,
					Stages: []StageResult{{StageName: c.Stages[0].Name(), Prediction: pred}},
				}
			}
		}
	}
	// Check if chain contains any >64d stage; if not, stay purely in 64d
	needs2x := false
	for _, st := range c.Stages {
		if ms, ok := st.(*ModelStage); ok && ms.Model != nil && ms.Model.InputDim > DimPVec {
			needs2x = true
			break
		}
	}
	if !needs2x {
		return p1, c.RunSlice(p1[:])
	}
	// Evaluate Stage 1 (64d) once: short-circuit clean benign immediately, or short-circuit
	// unmistakable 64d attack once Tier-2 benign suppressors ([76..79]) are verified absent!
	if c.Policy == PolicyCascade && len(c.Stages) >= 2 {
		if ms, ok := c.Stages[1].(*ModelStage); ok && ms.Model != nil && ms.Model.InputDim == DimPVec {
			pred1, stop1 := ms.EvaluateSlice(p1[:])
			if stop1 && !pred1.IsAttack {
				return p1, ChainVerdict{
					Final:  pred1,
					Stages: []StageResult{{StageName: ms.Name(), Prediction: pred1}},
				}
			}
			p2 := EmbedPayload2x(raw)
			hasSuppressor := p2[Dim2xSuppressProse] > 0.5 || p2[Dim2xSuppressCodeDoc] > 0.5 ||
				p2[Dim2xSuppressSafeURI] > 0.5 || p2[Dim2xSuppressCleanStruct] > 0.5
			if stop1 && pred1.IsAttack && !hasSuppressor {
				return p1, ChainVerdict{
					Final:  pred1,
					Stages: []StageResult{{StageName: ms.Name(), Prediction: pred1}},
				}
			}
			// Escalate directly to Stage 2+ without re-running Stage 0 & Stage 1
			tailChain := Chain{Policy: c.Policy, Stages: c.Stages[2:]}
			cv2 := tailChain.RunSlice(p2[:])
			stages := make([]StageResult, 0, 1+len(cv2.Stages))
			if pred1.Label != "" {
				stages = append(stages, StageResult{StageName: ms.Name(), Prediction: pred1})
			}
			stages = append(stages, cv2.Stages...)
			final := pred1
			if cv2.Final.Label != "" && (final.Label == "" || selectCascadeWinner(cv2.Final, final)) {
				final = cv2.Final
			}
			return p1, ChainVerdict{Final: final, Stages: stages}
		}
	}
	p2 := EmbedPayload2x(raw)
	return p1, c.RunSlice(p2[:])
}

// RunPayload2x embeds raw payload bytes into PVec2x and runs the serial Chain.
func (c *Chain) RunPayload2x(raw []byte) (PVec2x, ChainVerdict) {
	p2 := EmbedPayload2x(raw)
	return p2, c.RunSlice(p2[:])
}

// RunVec evaluates a 64d PVec serially across stages (v1 compatible).
func (c *Chain) RunVec(rawVec PVec) ChainVerdict {
	return c.RunSlice(rawVec[:])
}

// RunVec2x evaluates a 128d PVec2x serially across stages.
func (c *Chain) RunVec2x(rawVec PVec2x) ChainVerdict {
	return c.RunSlice(rawVec[:])
}

// RunVec4x evaluates a 256d PVec4x serially across stages.
func (c *Chain) RunVec4x(rawVec PVec4x) ChainVerdict {
	return c.RunSlice(rawVec[:])
}

// RunSlice evaluates any 64d/128d/256d vector slice across configured stages serially.
func (c *Chain) RunSlice(rawVec []float32) ChainVerdict {
	var out ChainVerdict
	if len(c.Stages) == 0 {
		return out
	}
	out.Stages = make([]StageResult, 0, len(c.Stages))
	var best Prediction
	hasBest := false

	for _, st := range c.Stages {
		pred, wantStop := st.EvaluateSlice(rawVec)
		if pred.Label != "" {
			out.Stages = append(out.Stages, StageResult{
				StageName:  st.Name(),
				Prediction: pred,
			})
			if !hasBest || selectCascadeWinner(pred, best) {
				best = pred
				hasBest = true
			}
		}
		switch c.Policy {
		case PolicyStopOnAttack:
			if pred.IsAttack && (wantStop || pred.Confidence >= 0.52) {
				out.Final = pred
				return out
			}
		case PolicyCascade:
			if wantStop {
				out.Final = pred
				return out
			}
		case PolicyRunAll:
			// Continue through all stages
		}
	}
	if hasBest {
		out.Final = best
	}
	return out
}

// selectCascadeWinner prefers custom non-OOD detections and higher-dimensional (128d/256d)
// context-aware refinements over coarse 64d guesses, allowing 128d to suppress 64d false positives!
func selectCascadeWinner(cand, cur Prediction) bool {
	if cand.IsOOD && !cur.IsOOD {
		return false
	}
	if !cand.IsOOD && cur.IsOOD {
		return true
	}
	// If candidate comes from a strictly higher-resolution model (e.g. 128d vs 64d) with solid confidence,
	// trust the higher-resolution stage (crucial for 128d context false-positive suppression!).
	if cand.EvaluatedDim > cur.EvaluatedDim && cand.Confidence >= 0.50 {
		return true
	}
	if cand.EvaluatedDim == cur.EvaluatedDim {
		if cand.IsAttack && !cur.IsAttack {
			return cand.Confidence >= 0.50
		}
		if !cand.IsAttack && cur.IsAttack {
			return false
		}
	}
	return cand.Confidence > cur.Confidence
}

// ParamHit pairs an HTTP parameter slot with its Payload classification verdict.
type ParamHit struct {
	Location ParamLocation `json:"location"`
	Name     string        `json:"name"`
	Value    string        `json:"value"`
	Verdict  Prediction    `json:"verdict"`
}

// FlowAnalysisReport is the complete multi-tier serial analysis of an HTTP + optional Wire transaction.
type FlowAnalysisReport struct {
	Dissection      FlowDissection `json:"dissection"`
	Vec4x           *PVec4x        `json:"vec_4x,omitempty"`           // Populated when WireInput is supplied
	ParamHits       []ParamHit     `json:"param_hits,omitempty"`       // Parameters flagged as attack
	TopPayload      Prediction     `json:"top_payload"`                // Highest-risk parameter or aggregated payload verdict
	RequestVerdict  Prediction     `json:"request_verdict,omitempty"`  // RequestClass verdict (128d)
	ResponseVerdict Prediction     `json:"response_verdict,omitempty"` // ResponseClass verdict (128d)
	TrafficVerdict  Prediction     `json:"traffic_verdict,omitempty"`  // Bidirectional TrafficClass verdict (128d)
	WireVerdict     Prediction     `json:"wire_verdict,omitempty"`     // L4/TLS/Session/RawProto WireClass verdict (256d)
}

// Engine bundles the multi-resolution CascadeFunnel payload chain (64d -> 128d)
// together with the 128d HTTP Request/Response/Traffic models and 256d Transport WireModel.
type Engine struct {
	PayloadChain  *Chain
	RequestModel  *Model
	ResponseModel *Model
	TrafficModel  *Model
	WireModel     *Model
}

// NewDefaultEngine initializes a ready-to-use multi-tier Engine backed by embedded prebuilt models:
//   - Stage 1: FastScalarGate + 64d Core Payload Model
//   - Stage 2: 128d Extended Payload + HTTP Context Model (context disambiguation & hard-neg suppression)
//   - HTTP Models: 128d RequestClass, ResponseClass, TrafficClass
//   - Stage 3: 256d Transport/TLS/Session/Raw-Proto WireClass Model
func NewDefaultEngine() (*Engine, error) {
	pm64, err := DefaultPayloadModel64()
	if err != nil {
		return nil, err
	}
	pm128, err := DefaultPayloadModel()
	if err != nil {
		return nil, err
	}
	reqM, err := DefaultRequestModel()
	if err != nil {
		return nil, err
	}
	respM, err := DefaultResponseModel()
	if err != nil {
		return nil, err
	}
	tfcM, err := DefaultTrafficModel()
	if err != nil {
		return nil, err
	}
	wireM, err := DefaultWireModel()
	if err != nil {
		return nil, err
	}

	chain := NewChain(
		PolicyCascade,
		FastScalarGate{},
		&ModelStage{
			StageLabel:      "stage1_pvec_64d",
			Model:           pm64,
			ShortCircuitAtk: 0.92,
			ShortCircuitBen: 0.92,
		},
		&ModelStage{
			StageLabel:      "stage2_pvec2x_128d",
			Model:           pm128,
			ShortCircuitAtk: 0.55,
			ShortCircuitBen: 0.60,
		},
	)
	return &Engine{
		PayloadChain:  chain,
		RequestModel:  reqM,
		ResponseModel: respM,
		TrafficModel:  tfcM,
		WireModel:     wireM,
	}, nil
}

// AnalyzePayload embeds and classifies a bare payload through the 64d -> 128d CascadeFunnel.
func (e *Engine) AnalyzePayload(raw []byte) (PVec, Prediction) {
	return e.AnalyzePayloadSlice(raw)
}

func (e *Engine) AnalyzePayloadSlice(raw []byte) (PVec, Prediction) {
	v, cv := e.PayloadChain.RunPayload(raw)
	return v, cv.Final
}

// AnalyzeHTTP performs single-pass HTTP dissection, serial 64d->128d parameter inspection
// (using each parameter's HTTP-enriched PVec2x), and Request/Response/Traffic classification.
func (e *Engine) AnalyzeHTTP(rawReq, rawResp []byte, meta FlowMeta) FlowAnalysisReport {
	return e.AnalyzeFullStack(rawReq, rawResp, meta, nil)
}

// AnalyzeFullStack runs the complete 3-tier CascadeFunnel across L7 Payload (64d),
// HTTP Application Context (128d PVec2x), and Transport/TLS/Session/Raw-Protocol (256d PVec4x).
func (e *Engine) AnalyzeFullStack(rawReq, rawResp []byte, meta FlowMeta, wire *WireInput) FlowAnalysisReport {
	fd := DissectHTTP(rawReq, rawResp, meta)
	rep := FlowAnalysisReport{Dissection: fd}

	if e.PayloadChain != nil {
		var bestAtk Prediction
		hasAtk := false
		for _, p := range fd.Params {
			if p.Location == LocHeader && p.Name == "user-agent" && !strings.ContainsAny(p.Value, "'\"${}<>;|`%\\") {
				continue
			}
			// Pass full 128d p.Vec2x so Stage 1 sees [0..63] and Stage 2 sees [0..127] (including HTTP context!)
			cv := e.PayloadChain.RunVec2x(p.Vec2x)
			verdict := cv.Final
			if verdict.IsAttack && verdict.Confidence >= 0.48 {
				rep.ParamHits = append(rep.ParamHits, ParamHit{
					Location: p.Location,
					Name:     p.Name,
					Value:    p.Value,
					Verdict:  verdict,
				})
				if !hasAtk || verdict.Confidence > bestAtk.Confidence {
					bestAtk = verdict
					hasAtk = true
				}
			}
		}
		if len(rep.ParamHits) > 1 {
			sort.SliceStable(rep.ParamHits, func(i, j int) bool {
				return rep.ParamHits[i].Verdict.Confidence > rep.ParamHits[j].Verdict.Confidence
			})
		}
		if hasAtk {
			rep.TopPayload = bestAtk
		} else if len(fd.Params) > 0 {
			rep.TopPayload = e.PayloadChain.RunVec2x(fd.Vec2x).Final
		} else if wire != nil && len(wire.RawPayload) > 0 {
			_, cv := e.PayloadChain.RunPayload(wire.RawPayload)
			rep.TopPayload = cv.Final
		}
	}

	if len(rawReq) > 0 && e.RequestModel != nil {
		rep.RequestVerdict = e.RequestModel.Predict2x(fd.Vec2x)
	}
	if len(rawResp) > 0 && e.ResponseModel != nil {
		rep.ResponseVerdict = e.ResponseModel.Predict2x(fd.Vec2x)
	}
	if e.TrafficModel != nil && (len(rawReq) > 0 || len(rawResp) > 0) {
		rep.TrafficVerdict = e.TrafficModel.Predict2x(fd.Vec2x)
	}

	if wire != nil {
		rawSeed := rawReq
		if len(rawSeed) == 0 {
			rawSeed = wire.RawPayload
		}
		var v4 PVec4x
		if len(rawReq) == 0 && len(rawResp) == 0 && len(wire.RawPayload) > 0 {
			v4 = EmbedWire4x(nil, nil, meta, wire)
		} else {
			v4 = Upgrade2xWithWire(fd.Vec2x, wire, rawSeed)
		}
		rep.Vec4x = &v4
		if e.WireModel != nil {
			rep.WireVerdict = e.WireModel.Predict4x(v4)
		}
	}

	return rep
}
