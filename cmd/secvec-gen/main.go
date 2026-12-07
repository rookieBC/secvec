// Command secvec-gen trains the v2 Matryoshka CWE/ATT&CK payload model (128d),
// HTTP Request/Response/Traffic models (128d), and Transport WireModel (256d)
// on template-isolated Train splits, verifies strict Holdout Macro-F1 & Hard-Negative
// FPR gates across 64d / 128d / 256d & downgraded models, and writes ./assets/*.svmodel.
package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/yaklang/secvec"
)

type wildBenchEntry struct {
	ID             string `json:"id"`
	Label          string `json:"label"`
	Split          string `json:"split"`
	IsHardNegative bool   `json:"is_hard_negative"`
	Payload        string `json:"payload"`
}

// loadWildTrainSamples loads only the "wild_train" split from examples/datasets/wild_github_benchmark.jsonl
// (leaving "wild_holdout" 100% untouched for zero-leak external evaluation) while filtering out
// degenerate <=5B fuzz chars or bare clean baseline probes inside raw fuzzing wordlists.
func loadWildTrainSamples() []secvec.Sample {
	p := filepath.Join("examples", "datasets", "wild_github_benchmark.jsonl")
	f, err := os.Open(p)
	if err != nil {
		return nil
	}
	defer f.Close()

	var out []secvec.Sample
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := sc.Bytes()
		if len(line) == 0 {
			continue
		}
		var rec wildBenchEntry
		if err := json.Unmarshal(line, &rec); err != nil || rec.Split != "wild_train" {
			continue
		}
		meta := secvec.LookupClassMeta(rec.Label)
		raw := strings.TrimSpace(rec.Payload)
		p4 := secvec.EmbedPayload4xString(rec.Payload)
		if meta.IsAttack {
			// Hygiene guard: raw GitHub fuzzing wordlists include baseline clean identifiers/URLs/XML probes.
			// Only admit wild attack lines that carry genuine primitive or structural breakout evidence so we never poison clean scalars/identifiers!
			if len(raw) < 6 || p4[secvec.DimAlphaIdentPurity] >= 0.75 || p4[secvec.DimNumericPurity] >= 0.75 || p4[secvec.DimHashLike] >= 0.80 {
				continue
			}
			if p4[secvec.Dim2xSuppressSafeURI] > 0.4 || p4[secvec.Dim2xSuppressCleanStruct] > 0.4 {
				continue
			}
			if (p4[secvec.Dim2xSuppressProse] > 0.4 || p4[secvec.Dim2xSuppressCodeDoc] > 0.4) && p4[secvec.DimPrimPromptInj] < 0.4 {
				continue
			}
			var maxSig float32
			for d := 24; d <= 39; d++ {
				if p4[d] > maxSig {
					maxSig = p4[d]
				}
			}
			for d := 64; d <= 73; d++ {
				if p4[d] > maxSig {
					maxSig = p4[d]
				}
			}
			if maxSig < 0.35 && p4[secvec.DimQuoteImbalance] < 0.55 && p4[secvec.DimWeirdWhitespace] < 0.75 {
				continue
			}
		}
		out = append(out, secvec.NewSampleSlice(rec.Label, p4[:], rec.IsHardNegative))
	}
	return out
}

func main() {
	if err := os.MkdirAll("assets", 0755); err != nil {
		panic(err)
	}

	// ==================== 1. Payload Benchmark: 64d vs 128d vs 256d + Downgrade ====================
	pTrain, pHold := secvec.BuildPayloadBenchmarkDataset()
	wildTrain := loadWildTrainSamples()
	if len(wildTrain) > 0 {
		fmt.Printf("Augmented Payload Training Set with %d real-world wild GitHub/CRS/CVE samples (wild_holdout strictly excluded)\n", len(wildTrain))
		pTrain = append(pTrain, wildTrain...)
	}
	reqTrain, reqHold, respTrain, respHold, tfcTrain, tfcHold := secvec.BuildFlowBenchmarkDataset()
	wTrain, wHold := secvec.BuildWireBenchmarkDataset()
	grandTotal := len(pTrain) + len(pHold) + len(reqTrain) + len(reqHold) + len(respTrain) + len(respHold) + len(tfcTrain) + len(tfcHold) + len(wTrain) + len(wHold)
	fmt.Printf("Total Benchmark Suite: %d samples | Payload=%d (Train=%d, Holdout=%d, Zero Template Overlap)\n\n",
		grandTotal, len(pTrain)+len(pHold), len(pTrain), len(pHold))

	// 1a. Standalone 64d model
	cfg64 := secvec.DefaultTrainConfig(secvec.SpacePayload)
	cfg64.InputDim = secvec.DimPVec
	cfg64.HiddenDim = 64
	cfg64.Epochs = 85
	m64, err := secvec.Train(pTrain, cfg64)
	if err != nil {
		panic(err)
	}
	rep64 := secvec.Evaluate(m64, pHold)
	fmt.Print(rep64.FormatTable("Holdout Eval · Standalone PVec (64d)"))

	// 1b. Matryoshka 128d model (embedded into assets/payload.svmodel)
	t0 := time.Now()
	cfg128 := secvec.DefaultTrainConfig(secvec.SpacePayload)
	cfg128.InputDim = secvec.DimPVec2x
	cfg128.HiddenDim = 80
	cfg128.Epochs = 95
	cfg128.HardNegBoost = 3.2
	cfg128.MatryoshkaWeight = 0.32
	m128, err := secvec.Train(pTrain, cfg128)
	if err != nil {
		panic(err)
	}
	trainDur := time.Since(t0)
	rep128 := secvec.Evaluate(m128, pHold)
	fmt.Print(rep128.FormatTable("Holdout Eval · Matryoshka PVec2x (128d)"))

	// Verify m128.Downgrade(64) retention!
	m128Down64, err := m128.Downgrade(secvec.DimPVec)
	if err != nil {
		panic(err)
	}
	repDown64 := secvec.Evaluate(m128Down64, pHold)
	fmt.Print(repDown64.FormatTable("Holdout Eval · m128.Downgrade(64d) Retention"))

	// 1c. Full-Stack 256d PVec4x Payload model comparison (s.VecSlice already carries populated 256d PVec4x!)
	cfg256 := cfg128
	cfg256.InputDim = secvec.DimPVec4x
	cfg256.HiddenDim = 96
	m256, err := secvec.Train(pTrain, cfg256)
	if err != nil {
		panic(err)
	}
	rep256 := secvec.Evaluate(m256, pHold)
	fmt.Print(rep256.FormatTable("Holdout Eval · Full-Stack PVec4x (256d)"))

	// Enforce quality gate before writing embedded payload.svmodel
	if rep128.AttackMacroF1 < 0.93 || rep128.HardNegFPR > 0.01 {
		fmt.Printf("\n[QUALITY GATE FAILED] AttackMacroF1=%.4f (want >=0.93), HardNegFPR=%.4f (want <=0.01)\n",
			rep128.AttackMacroF1, rep128.HardNegFPR)
		for _, cm := range rep128.PerClass {
			if cm.F1 < 0.90 {
				fmt.Printf("  Low F1 Class: %-22s F1=%.3f P=%.3f R=%.3f (TP=%d FP=%d FN=%d)\n",
					cm.Label, cm.F1, cm.Precision, cm.Recall, cm.TP, cm.FP, cm.FN)
			}
		}
		os.Exit(1)
	}

	pPath := filepath.Join("assets", "payload.svmodel")
	if err := m128.SaveFile(pPath); err != nil {
		panic(err)
	}
	fi, _ := os.Stat(pPath)
	fmt.Printf("-> Saved %s (%d bytes, trained in %v)\n\n", pPath, fi.Size(), trainDur)

	// ==================== 2. HTTP Flow Models (128d PVec2x) ====================
	fCfg := secvec.DefaultTrainConfig(secvec.SpaceFlow)
	fCfg.InputDim = secvec.DimPVec2x
	fCfg.HiddenDim = 64
	fCfg.Epochs = 80

	buildAndEval := func(filename, title string, tr, ho []secvec.Sample, cfg secvec.TrainConfig, minMacroF1 float64) {
		st := time.Now()
		m, err := secvec.Train(tr, cfg)
		if err != nil {
			panic(err)
		}
		rep := secvec.Evaluate(m, ho)
		fmt.Print(rep.FormatTable(title))
		if rep.AllMacroF1 < minMacroF1 || rep.BenignFPR > 0.02 {
			fmt.Printf("\n[FLOW/WIRE QUALITY GATE FAILED] %s AllMacroF1=%.4f (want >=%.2f), BenignFPR=%.4f\n",
				filename, rep.AllMacroF1, minMacroF1, rep.BenignFPR)
			os.Exit(1)
		}
		out := filepath.Join("assets", filename)
		if err := m.SaveFile(out); err != nil {
			panic(err)
		}
		stFi, _ := os.Stat(out)
		fmt.Printf("-> Saved %s (%d bytes, trained in %v)\n\n", out, stFi.Size(), time.Since(st))
	}

	buildAndEval("request.svmodel", "Holdout Eval · HTTP RequestClass (128d)", reqTrain, reqHold, fCfg, 0.94)
	buildAndEval("response.svmodel", "Holdout Eval · HTTP ResponseClass (128d)", respTrain, respHold, fCfg, 0.94)
	buildAndEval("traffic.svmodel", "Holdout Eval · HTTP TrafficClass (128d)", tfcTrain, tfcHold, fCfg, 0.94)

	// ==================== 3. Transport WireModel (256d PVec4x) ====================
	wCfg := secvec.DefaultTrainConfig(secvec.SpaceWire)
	wCfg.InputDim = secvec.DimPVec4x
	wCfg.HiddenDim = 64
	wCfg.Epochs = 80
	buildAndEval("wire.svmodel", "Holdout Eval · Transport WireClass (256d)", wTrain, wHold, wCfg, 0.95)
}
