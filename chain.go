package secvec

// ChainPolicy controls how stages in a serial Chain short-circuit or merge verdicts.
type ChainPolicy uint8

const (
	// PolicyStopOnAttack stops immediately when a stage reports a confident attack verdict.
	PolicyStopOnAttack ChainPolicy = iota
	// PolicyCascade runs stages in order: fast benign gate can short-circuit clean scalars,
	// attack hit stops immediately, and uncertain/OOD vectors continue to downstream custom models.
	PolicyCascade
	// PolicyRunAll executes every stage in series and selects the highest-priority / highest-confidence verdict.
	PolicyRunAll
)

// StageResult records one stage's judgment in a serial Chain.
type StageResult struct {
	StageName  string     `json:"stage_name"`
	Prediction Prediction `json:"prediction"`
}

// ChainVerdict is the combined result of running a Vec64 through a serial Chain of stages.
type ChainVerdict struct {
	Final  Prediction    `json:"final"`
	Stages []StageResult `json:"stages"`
}

// Stage is a single synchronous processing step in a serial Chain.
type Stage interface {
	Name() string
	Evaluate(rawVec Vec64) (pred Prediction, stop bool)
}

// ModelStage wraps a *Model as a serial Stage.
type ModelStage struct {
	StageLabel      string
	Model           *Model
	AttackThreshold float32 // Minimum confidence to short-circuit on attack (default 0.55)
	BenignThreshold float32 // Minimum confidence to short-circuit on benign in Cascade mode (default 0.88)
}

func (s *ModelStage) Name() string {
	if s.StageLabel != "" {
		return s.StageLabel
	}
	return "model_stage"
}

func (s *ModelStage) Evaluate(rawVec Vec64) (Prediction, bool) {
	pred := s.Model.Predict(rawVec)
	atkT := s.AttackThreshold
	if atkT <= 0 {
		atkT = 0.55
	}
	if pred.IsAttack && pred.Confidence >= atkT {
		return pred, true
	}
	return pred, false
}

// FastScalarGate is an ultra-fast O(1) stage that short-circuits strictly clean
// numeric scalars and standard UUIDs (< 0.1 µs) before running heavier multi-model chains.
type FastScalarGate struct{}

func (FastScalarGate) Name() string { return "fast_scalar_gate" }

func (FastScalarGate) Evaluate(v Vec64) (Prediction, bool) {
	if v[DimNumericPurity] >= 0.99 && v[DimQuoteImbalance] == 0 && v[DimSymbolDensity] == 0 {
		meta := LookupClassMeta(ClassBenignNumeric)
		return Prediction{
			Label:           meta.Name,
			Meta:            meta,
			Confidence:      0.99,
			ProtoSimilarity: 1.0,
		}, true
	}
	if v[DimHashLike] >= 0.98 && v[DimSymbolRichness] <= 0.10 && v[DimQuoteImbalance] == 0 {
		meta := LookupClassMeta(ClassBenignHashUUID)
		return Prediction{
			Label:           meta.Name,
			Meta:            meta,
			Confidence:      0.98,
			ProtoSimilarity: 0.99,
		}, true
	}
	return Prediction{IsOOD: true}, false
}

// Chain executes multiple Stages strictly in series on a single goroutine (zero goroutine spawn).
type Chain struct {
	Policy ChainPolicy
	Stages []Stage
}

// NewChain constructs a serial classification Chain.
func NewChain(policy ChainPolicy, stages ...Stage) *Chain {
	return &Chain{Policy: policy, Stages: stages}
}

// Append adds another Stage (e.g. a newly learned custom Model) to the end of the serial Chain.
func (c *Chain) Append(stage Stage) {
	c.Stages = append(c.Stages, stage)
}

// RunPayload embeds raw payload bytes once and runs all stages serially.
func (c *Chain) RunPayload(raw []byte) (Vec64, ChainVerdict) {
	v := EmbedPayload(raw)
	return v, c.RunVec(v)
}

// RunVec evaluates an already-computed Vec64 serially across all configured stages.
func (c *Chain) RunVec(rawVec Vec64) ChainVerdict {
	var out ChainVerdict
	if len(c.Stages) == 0 {
		return out
	}
	out.Stages = make([]StageResult, 0, len(c.Stages))
	var best Prediction
	hasBest := false

	for _, st := range c.Stages {
		pred, wantStop := st.Evaluate(rawVec)
		if pred.Label != "" {
			out.Stages = append(out.Stages, StageResult{
				StageName:  st.Name(),
				Prediction: pred,
			})
			if !hasBest || isBetterVerdict(pred, best) {
				best = pred
				hasBest = true
			}
		}
		switch c.Policy {
		case PolicyStopOnAttack:
			if pred.IsAttack && wantStop {
				out.Final = pred
				return out
			}
		case PolicyCascade:
			if wantStop {
				out.Final = pred
				return out
			}
			if !pred.IsAttack && !pred.IsOOD && pred.Confidence >= 0.92 {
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

func isBetterVerdict(cand, cur Prediction) bool {
	if cand.IsAttack && !cur.IsAttack {
		return cand.Confidence >= 0.45
	}
	if !cand.IsAttack && cur.IsAttack {
		return false
	}
	return cand.Confidence > cur.Confidence
}

// ParamHit pairs an HTTP parameter slot with its PayloadVec classification verdict.
type ParamHit struct {
	Location ParamLocation `json:"location"`
	Name     string        `json:"name"`
	Value    string        `json:"value"`
	Verdict  Prediction    `json:"verdict"`
}

// FlowAnalysisReport is the complete serial analysis of an HTTP Request/Response transaction.
type FlowAnalysisReport struct {
	Dissection      FlowDissection `json:"dissection"`
	ParamHits       []ParamHit     `json:"param_hits,omitempty"`       // Parameters flagged as attack/anomalous
	TopPayload      Prediction     `json:"top_payload"`                // Highest-risk parameter or aggregated payload verdict
	RequestVerdict  Prediction     `json:"request_verdict,omitempty"`  // RequestClass verdict
	ResponseVerdict Prediction     `json:"response_verdict,omitempty"` // ResponseClass verdict
	TrafficVerdict  Prediction     `json:"traffic_verdict,omitempty"`  // Bidirectional TrafficClass verdict
}

// Engine bundles the payload classifier/chain and HTTP flow classifiers for one-call serial analysis.
type Engine struct {
	PayloadChain  *Chain
	RequestModel  *Model
	ResponseModel *Model
	TrafficModel  *Model
}

// NewDefaultEngine initializes a ready-to-use Engine backed by the embedded prebuilt
// CWE/ATT&CK payload classifier and HTTP Request/Response/Traffic classifiers.
func NewDefaultEngine() (*Engine, error) {
	pm, err := DefaultPayloadModel()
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
	chain := NewChain(
		PolicyCascade,
		FastScalarGate{},
		&ModelStage{StageLabel: "builtin_cwe_payload", Model: pm, AttackThreshold: 0.52},
	)
	return &Engine{
		PayloadChain:  chain,
		RequestModel:  reqM,
		ResponseModel: respM,
		TrafficModel:  tfcM,
	}, nil
}

// AnalyzePayload embeds and classifies a single payload string/bytes serially.
func (e *Engine) AnalyzePayload(raw []byte) (Vec64, Prediction) {
	v, cv := e.PayloadChain.RunPayload(raw)
	return v, cv.Final
}

// AnalyzeHTTP performs single-pass HTTP dissection, serial parameter payload inspection,
// and Request / Response / Bidirectional Traffic classification.
func (e *Engine) AnalyzeHTTP(rawReq, rawResp []byte, meta FlowMeta) FlowAnalysisReport {
	fd := DissectHTTP(rawReq, rawResp, meta)
	rep := FlowAnalysisReport{Dissection: fd}

	if e.PayloadChain != nil {
		var bestAtk Prediction
		hasAtk := false
		for _, p := range fd.Params {
			cv := e.PayloadChain.RunVec(p.Vec)
			verdict := cv.Final
			if verdict.IsAttack {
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
		if hasAtk {
			rep.TopPayload = bestAtk
		} else if len(fd.Params) > 0 {
			rep.TopPayload = e.PayloadChain.RunVec(fd.AggPayloadVec).Final
		}
	}

	if len(rawReq) > 0 && e.RequestModel != nil {
		rep.RequestVerdict = e.RequestModel.Predict(fd.FlowVec)
	}
	if len(rawResp) > 0 && e.ResponseModel != nil {
		rep.ResponseVerdict = e.ResponseModel.Predict(fd.FlowVec)
	}
	if e.TrafficModel != nil && (len(rawReq) > 0 || len(rawResp) > 0) {
		rep.TrafficVerdict = e.TrafficModel.Predict(fd.FlowVec)
	}
	return rep
}
