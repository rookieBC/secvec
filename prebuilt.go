package secvec

import (
	_ "embed"
	"sync"
)

//go:generate go run ./cmd/secvec-gen

//go:embed assets/payload.svmodel
var embeddedPayloadModelBytes []byte

//go:embed assets/request.svmodel
var embeddedRequestModelBytes []byte

//go:embed assets/response.svmodel
var embeddedResponseModelBytes []byte

//go:embed assets/traffic.svmodel
var embeddedTrafficModelBytes []byte

//go:embed assets/wire.svmodel
var embeddedWireModelBytes []byte

var (
	prebuiltOnce     sync.Once
	prebuiltErr      error
	cachedPayload128 *Model
	cachedPayload64  *Model
	cachedRequestM   *Model
	cachedResponseM  *Model
	cachedTrafficM   *Model
	cachedWireM      *Model
)

func initPrebuilt() {
	prebuiltOnce.Do(func() {
		if len(embeddedPayloadModelBytes) > 0 {
			cachedPayload128, prebuiltErr = DecodeModel(embeddedPayloadModelBytes)
			if prebuiltErr != nil {
				return
			}
			// Derive fast 64d Stage-1 model directly via Matryoshka Downgrade(64)!
			cachedPayload64, prebuiltErr = cachedPayload128.Downgrade(DimPVec)
			if prebuiltErr != nil {
				return
			}
		}
		if len(embeddedRequestModelBytes) > 0 {
			cachedRequestM, prebuiltErr = DecodeModel(embeddedRequestModelBytes)
			if prebuiltErr != nil {
				return
			}
		}
		if len(embeddedResponseModelBytes) > 0 {
			cachedResponseM, prebuiltErr = DecodeModel(embeddedResponseModelBytes)
			if prebuiltErr != nil {
				return
			}
		}
		if len(embeddedTrafficModelBytes) > 0 {
			cachedTrafficM, prebuiltErr = DecodeModel(embeddedTrafficModelBytes)
			if prebuiltErr != nil {
				return
			}
		}
		if len(embeddedWireModelBytes) > 0 {
			cachedWireM, prebuiltErr = DecodeModel(embeddedWireModelBytes)
			if prebuiltErr != nil {
				return
			}
		}
	})
}

// DefaultPayloadModel returns the cloned 128d Matryoshka CWE & MITRE ATT&CK payload classifier
// (accepting 64d PVec, 128d PVec2x, or 256d PVec4x seamlessly).
func DefaultPayloadModel() (*Model, error) {
	initPrebuilt()
	if prebuiltErr != nil {
		return nil, prebuiltErr
	}
	if cachedPayload128 == nil {
		trainS, _ := BuildPayloadBenchmarkDataset()
		cfg := DefaultTrainConfig(SpacePayload)
		cfg.InputDim = DimPVec2x
		return Train(trainS, cfg)
	}
	return cachedPayload128.Clone(), nil
}

// DefaultPayloadModel64 returns the fast 64d PVec core payload classifier (Matryoshka-downgraded
// from the 128d model), used as Stage 1 in CascadeFunnel.
func DefaultPayloadModel64() (*Model, error) {
	initPrebuilt()
	if prebuiltErr != nil {
		return nil, prebuiltErr
	}
	if cachedPayload64 == nil {
		pm, err := DefaultPayloadModel()
		if err != nil {
			return nil, err
		}
		return pm.Downgrade(DimPVec)
	}
	return cachedPayload64.Clone(), nil
}

// DefaultRequestModel returns the cloned 128d HTTP RequestClass classifier.
func DefaultRequestModel() (*Model, error) {
	initPrebuilt()
	if prebuiltErr != nil {
		return nil, prebuiltErr
	}
	if cachedRequestM == nil {
		reqS, _, _, _, _, _ := BuildFlowBenchmarkDataset()
		return Train(reqS, DefaultTrainConfig(SpaceFlow))
	}
	return cachedRequestM.Clone(), nil
}

// DefaultResponseModel returns the cloned 128d HTTP ResponseClass classifier.
func DefaultResponseModel() (*Model, error) {
	initPrebuilt()
	if prebuiltErr != nil {
		return nil, prebuiltErr
	}
	if cachedResponseM == nil {
		_, _, respS, _, _, _ := BuildFlowBenchmarkDataset()
		return Train(respS, DefaultTrainConfig(SpaceFlow))
	}
	return cachedResponseM.Clone(), nil
}

// DefaultTrafficModel returns the cloned 128d bidirectional HTTP TrafficClass classifier.
func DefaultTrafficModel() (*Model, error) {
	initPrebuilt()
	if prebuiltErr != nil {
		return nil, prebuiltErr
	}
	if cachedTrafficM == nil {
		_, _, _, _, tfcS, _ := BuildFlowBenchmarkDataset()
		return Train(tfcS, DefaultTrainConfig(SpaceFlow))
	}
	return cachedTrafficM.Clone(), nil
}

// DefaultWireModel returns the cloned 256d L4/TLS/Session/Raw-Protocol WireClass classifier.
func DefaultWireModel() (*Model, error) {
	initPrebuilt()
	if prebuiltErr != nil {
		return nil, prebuiltErr
	}
	if cachedWireM == nil {
		wTrain, _ := BuildWireBenchmarkDataset()
		return Train(wTrain, DefaultTrainConfig(SpaceWire))
	}
	return cachedWireM.Clone(), nil
}
