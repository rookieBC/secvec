// Command secvec-gen trains the built-in CWE/ATT&CK payload model and HTTP
// Request/Response/Traffic models using secvec's pure-Go trainer and writes
// deterministic .svmodel binaries into ./assets/.
package main

import (
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/yaklang/secvec"
)

func evalAccuracy(m *secvec.Model, samples []secvec.Sample) float64 {
	correct := 0
	for _, s := range samples {
		pred := m.Predict(s.Vec)
		if pred.Label == s.Label {
			correct++
		}
	}
	return float64(correct) / float64(len(samples)) * 100.0
}

func main() {
	if err := os.MkdirAll("assets", 0755); err != nil {
		panic(err)
	}

	t0 := time.Now()
	pCorpus := secvec.BuildBuiltinPayloadCorpus()
	pCfg := secvec.DefaultTrainConfig(secvec.SpacePayload)
	pCfg.Epochs = 80
	pCfg.HiddenDim = 64
	pModel, err := secvec.Train(pCorpus, pCfg)
	if err != nil {
		panic(err)
	}
	pPath := filepath.Join("assets", "payload.svmodel")
	if err := pModel.SaveFile(pPath); err != nil {
		panic(err)
	}
	pStat, _ := os.Stat(pPath)
	fmt.Printf("[payload.svmodel] samples=%d classes=%d acc=%.2f%% size=%dB elapsed=%v\n",
		len(pCorpus), len(pModel.Classes), evalAccuracy(pModel, pCorpus), pStat.Size(), time.Since(t0))

	reqS, respS, tfcS := secvec.BuildBuiltinFlowCorpora()
	fCfg := secvec.DefaultTrainConfig(secvec.SpaceFlow)
	fCfg.Epochs = 70
	fCfg.HiddenDim = 48

	buildOne := func(name string, samples []secvec.Sample) {
		st := time.Now()
		m, err := secvec.Train(samples, fCfg)
		if err != nil {
			panic(err)
		}
		out := filepath.Join("assets", name)
		if err := m.SaveFile(out); err != nil {
			panic(err)
		}
		fi, _ := os.Stat(out)
		fmt.Printf("[%s] samples=%d classes=%d acc=%.2f%% size=%dB elapsed=%v\n",
			name, len(samples), len(m.Classes), evalAccuracy(m, samples), fi.Size(), time.Since(st))
	}

	buildOne("request.svmodel", reqS)
	buildOne("response.svmodel", respS)
	buildOne("traffic.svmodel", tfcS)
}
