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

var (
	prebuiltOnce    sync.Once
	prebuiltErr     error
	cachedPayloadM  *Model
	cachedRequestM  *Model
	cachedResponseM *Model
	cachedTrafficM  *Model
)

func initPrebuilt() {
	prebuiltOnce.Do(func() {
		if len(embeddedPayloadModelBytes) > 0 {
			cachedPayloadM, prebuiltErr = DecodeModel(embeddedPayloadModelBytes)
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
	})
}

// DefaultPayloadModel returns a cloned, ready-to-use CWE & MITRE ATT&CK payload classifier
// (16 attack vector classes + 8 benign anchor classes). Callers may safely invoke
// LearnIncremental on the returned *Model without affecting global state.
func DefaultPayloadModel() (*Model, error) {
	initPrebuilt()
	if prebuiltErr != nil {
		return nil, prebuiltErr
	}
	if cachedPayloadM == nil {
		m, err := Train(BuildBuiltinPayloadCorpus(), DefaultTrainConfig(SpacePayload))
		if err != nil {
			return nil, err
		}
		return m, nil
	}
	return cachedPayloadM.Clone(), nil
}

// DefaultRequestModel returns a cloned prebuilt HTTP RequestClass classifier.
func DefaultRequestModel() (*Model, error) {
	initPrebuilt()
	if prebuiltErr != nil {
		return nil, prebuiltErr
	}
	if cachedRequestM == nil {
		reqS, _, _ := BuildBuiltinFlowCorpora()
		return Train(reqS, DefaultTrainConfig(SpaceFlow))
	}
	return cachedRequestM.Clone(), nil
}

// DefaultResponseModel returns a cloned prebuilt HTTP ResponseClass classifier.
func DefaultResponseModel() (*Model, error) {
	initPrebuilt()
	if prebuiltErr != nil {
		return nil, prebuiltErr
	}
	if cachedResponseM == nil {
		_, respS, _ := BuildBuiltinFlowCorpora()
		return Train(respS, DefaultTrainConfig(SpaceFlow))
	}
	return cachedResponseM.Clone(), nil
}

// DefaultTrafficModel returns a cloned prebuilt bidirectional HTTP TrafficClass classifier.
func DefaultTrafficModel() (*Model, error) {
	initPrebuilt()
	if prebuiltErr != nil {
		return nil, prebuiltErr
	}
	if cachedTrafficM == nil {
		_, _, tfcS := BuildBuiltinFlowCorpora()
		return Train(tfcS, DefaultTrainConfig(SpaceFlow))
	}
	return cachedTrafficM.Clone(), nil
}
