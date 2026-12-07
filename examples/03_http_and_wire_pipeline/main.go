// Example 03 runs the full multi-resolution serial Engine (64d -> 128d -> 256d)
// over realistic HTTP Request/Response pairs and L4/TLS/DNS/Session WireInput flows
// loaded from examples/datasets/http_flows.jsonl, then performs unsupervised
// 128d flow clustering via ClusterAndTag2x.
package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"

	"github.com/yaklang/secvec"
)

type wireJSON struct {
	IsUDP      bool                `json:"is_udp"`
	DstPort    uint16              `json:"dst_port"`
	RawPayload string              `json:"raw_payload"`
	Packets    []secvec.WirePacket `json:"packets"`
	TLS        *secvec.TLSInfo     `json:"tls"`
	DNS        *secvec.DNSInfo     `json:"dns"`
	Session    *secvec.SessionInfo `json:"session"`
}

type flowRecord struct {
	ID              string    `json:"id"`
	Scenario        string    `json:"scenario"`
	ExpectedTraffic string    `json:"expected_traffic"`
	ExpectedWire    string    `json:"expected_wire"`
	LatencyMs       float64   `json:"latency_ms"`
	RawRequest      string    `json:"raw_request"`
	RawResponse     string    `json:"raw_response"`
	Wire            *wireJSON `json:"wire,omitempty"`
}

func locateDataset(rel string) string {
	for _, cand := range []string{
		filepath.Join("examples", "datasets", rel),
		filepath.Join("datasets", rel),
		filepath.Join("..", "datasets", rel),
	} {
		if _, err := os.Stat(cand); err == nil {
			return cand
		}
	}
	return filepath.Join("examples", "datasets", rel)
}

func main() {
	engine, err := secvec.NewDefaultEngine()
	if err != nil {
		panic(err)
	}

	dataPath := locateDataset("http_flows.jsonl")
	f, err := os.Open(dataPath)
	if err != nil {
		panic(err)
	}
	defer f.Close()

	fmt.Println("=== secvec 全栈串行漏斗引擎 (64d Payload -> 128d HTTP Context -> 256d Wire) ===")
	var flowVecs []secvec.PVec2x
	var flowIDs []string

	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := sc.Bytes()
		if len(line) == 0 {
			continue
		}
		var rec flowRecord
		if err := json.Unmarshal(line, &rec); err != nil {
			panic(err)
		}

		var wIn *secvec.WireInput
		if rec.Wire != nil {
			wIn = &secvec.WireInput{
				IsUDP:      rec.Wire.IsUDP,
				DstPort:    rec.Wire.DstPort,
				RawPayload: []byte(rec.Wire.RawPayload),
				Packets:    rec.Wire.Packets,
				TLS:        rec.Wire.TLS,
				DNS:        rec.Wire.DNS,
				Session:    rec.Wire.Session,
			}
		}

		rep := engine.AnalyzeFullStack(
			[]byte(rec.RawRequest),
			[]byte(rec.RawResponse),
			secvec.FlowMeta{LatencyMs: rec.LatencyMs},
			wIn,
		)

		fmt.Printf("\n[%s] %s\n", rec.ID, rec.Scenario)
		if len(rec.RawRequest) > 0 || len(rec.RawResponse) > 0 {
			fmt.Printf("  HTTP 128d -> Req=%-16s | Resp=%-20s | Traffic=%-19s (conf=%.2f)\n",
				rep.RequestVerdict.Label, rep.ResponseVerdict.Label, rep.TrafficVerdict.Label, rep.TrafficVerdict.Confidence)
			flowVecs = append(flowVecs, rep.Dissection.Vec2x)
			flowIDs = append(flowIDs, rec.ID)
		}
		if len(rep.ParamHits) > 0 {
			ph := rep.ParamHits[0]
			fmt.Printf("  Payload   -> 命中攻击参数 [%s:%s] => %s (%s / %s, conf=%.2f)\n",
				ph.Location, ph.Name, ph.Verdict.Label, ph.Verdict.Meta.CWE, ph.Verdict.Meta.AttackID, ph.Verdict.Confidence)
		} else if rep.TopPayload.IsAttack {
			fmt.Printf("  Payload   -> 命中原始流载荷 => %s (%s / %s, conf=%.2f)\n",
				rep.TopPayload.Label, rep.TopPayload.Meta.CWE, rep.TopPayload.Meta.AttackID, rep.TopPayload.Confidence)
		} else if rep.TopPayload.Label != "" {
			fmt.Printf("  Payload   -> 无攻击告警 (最高分归属正常锚点: %s, is_attack=%v)\n",
				rep.TopPayload.Label, rep.TopPayload.IsAttack)
		}
		if wIn != nil {
			fmt.Printf("  Wire 256d -> WireClass=%-19s (%s, conf=%.2f)\n",
				rep.WireVerdict.Label, rep.WireVerdict.Meta.Description, rep.WireVerdict.Confidence)
		}
		fmt.Printf("  Attacker  -> IsAttacker=%-5v | Role=%-18s | Score=%.2f | HighFreq=%v | ExploitOK=%v\n",
			rep.Attacker.IsAttacker, rep.Attacker.Role, rep.Attacker.Score, rep.Attacker.HighFrequency, rep.Attacker.ExploitSuccess)
	}
	if err := sc.Err(); err != nil {
		panic(err)
	}

	// 无监督 128d 流量自动聚类打标演示
	ccfg := secvec.DefaultClusterConfig(secvec.SpaceFlow)
	ccfg.SimilarityThreshold = 0.68
	ccfg.MinClusterSize = 1
	cRep := secvec.ClusterAndTag2x(flowVecs, engine.TrafficModel, ccfg)
	fmt.Printf("\n=== 无监督 128d HTTP 流量自动聚类打标 (共聚出 %d 个流量簇) ===\n", len(cRep.Clusters))
	for _, cl := range cRep.Clusters {
		var members []string
		for _, idx := range cl.MemberIndices {
			members = append(members, flowIDs[idx])
		}
		fmt.Printf("  Cluster #%d | size=%2d | suggested=%-19s (conf=%.2f) | members=%v\n",
			cl.ID, cl.Size, cl.SuggestedLabel, cl.MatchConfidence, members)
	}
}
