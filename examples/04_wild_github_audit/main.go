// Example 04 audits secvec's DefaultPayloadModel against a multi-repository
// wild GitHub & CVE benchmark (SecLists, PayloadsAllTheThings, Log4j WAF bypass,
// and nuclei-templates CVEs), reporting per-family Attack Detection Recall,
// Exact Family Accuracy, Benign FPR, and a detailed breakdown of missed samples
// (False Negatives) to expose real-world detection blind spots honestly.
package main

import (
	"bufio"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/yaklang/secvec"
)

type wildRecord struct {
	ID             string `json:"id"`
	Label          string `json:"label"`
	Split          string `json:"split"`
	IsHardNegative bool   `json:"is_hard_negative"`
	Source         string `json:"source"`
	Payload        string `json:"payload"`
}

type classAudit struct {
	Label      string
	Total      int
	Detected   int // Predicted IsAttack == true
	ExactClass int // Predicted Label == True Label
	Missed     []missedItem
}

type missedItem struct {
	ID       string
	Source   string
	PredCls  string
	PredConf float32
	Length   int
	Reason   string
	Preview  string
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

func sanitizePreview(s string) string {
	r := strings.NewReplacer("\r", "\\r", "\n", "\\n", "\t", "\\t")
	clean := r.Replace(s)
	if len(clean) > 56 {
		return clean[:28] + " ... " + clean[len(clean)-20:]
	}
	return clean
}

func classifyMissReason(trueLabel, payload string, vec secvec.PVec2x) string {
	p := strings.TrimSpace(payload)
	var maxPrim float32
	for d := 24; d < 40; d++ {
		if vec[d] > maxPrim {
			maxPrim = vec[d]
		}
	}
	for d := 64; d < 74; d++ {
		if vec[d] > maxPrim {
			maxPrim = vec[d]
		}
	}
	switch {
	case len(p) <= 7:
		return "极短单字符/微探针 (<=7B, 缺乏语义上下文)"
	case vec[secvec.Dim2xSuppressProse] > 0.5 || vec[secvec.Dim2xSuppressCodeDoc] > 0.5:
		return "自然语言/文档抑制器触发 (无代码逃逸符的散文式指令)"
	case vec[secvec.Dim2xSuppressSafeURI] > 0.5:
		return "外观等同标准公网 URL/路径 (无 ../、内网 IP 或 @ 欺骗符)"
	case vec[secvec.Dim2xSuppressCleanStruct] > 0.5:
		return "配平结构化 JSON/正则抑制器触发 (缺乏已知危险操作符)"
	case maxPrim < 0.10 && (vec[secvec.DimURIPathLike] > 0.65 || strings.HasPrefix(p, "/")):
		return "纯字典路径/文件名枚举 (无 ../ 穿越且非内置高敏文件锚点)"
	case maxPrim < 0.10:
		return "无已知原语命中 (非常规语法变形 / 罕见引擎函数 / 纯模糊字典词)"
	default:
		return "原语弱激活但在多类边界竞争中落入正常形态锚点"
	}
}

func main() {
	splitFlag := flag.String("split", "all", "Filter split: all | wild_train | wild_holdout")
	maxShow := flag.Int("show", 3, "Max missed examples to display per category")
	flag.Parse()

	pm, err := secvec.DefaultPayloadModel()
	if err != nil {
		panic(err)
	}

	dataPath := locateDataset("wild_github_benchmark.jsonl")
	f, err := os.Open(dataPath)
	if err != nil {
		panic(err)
	}
	defer f.Close()

	byClass := make(map[string]*classAudit)
	reasonCounts := make(map[string]int)
	totalAtk, detectedAtk, exactAtk := 0, 0, 0
	totalBen, fpBen := 0, 0

	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := sc.Bytes()
		if len(line) == 0 {
			continue
		}
		var rec wildRecord
		if err := json.Unmarshal(line, &rec); err != nil {
			panic(err)
		}
		if *splitFlag != "all" && rec.Split != *splitFlag {
			continue
		}

		p2 := secvec.EmbedPayload2xString(rec.Payload)
		pred := pm.Predict2x(p2)
		meta := secvec.LookupClassMeta(rec.Label)

		if !meta.IsAttack {
			totalBen++
			if pred.IsAttack {
				fpBen++
			}
			continue
		}

		ca, ok := byClass[rec.Label]
		if !ok {
			ca = &classAudit{Label: rec.Label}
			byClass[rec.Label] = ca
		}
		ca.Total++
		totalAtk++

		if pred.IsAttack {
			ca.Detected++
			detectedAtk++
			if pred.Label == rec.Label {
				ca.ExactClass++
				exactAtk++
			}
		} else {
			reason := classifyMissReason(rec.Label, rec.Payload, p2)
			reasonCounts[reason]++
			ca.Missed = append(ca.Missed, missedItem{
				ID:       rec.ID,
				Source:   rec.Source,
				PredCls:  pred.Label,
				PredConf: pred.Confidence,
				Length:   len(rec.Payload),
				Reason:   reason,
				Preview:  sanitizePreview(rec.Payload),
			})
		}
	}
	if err := sc.Err(); err != nil {
		panic(err)
	}

	labels := make([]string, 0, len(byClass))
	for k := range byClass {
		labels = append(labels, k)
	}
	sort.Strings(labels)

	detRate := 0.0
	exactRate := 0.0
	if totalAtk > 0 {
		detRate = float64(detectedAtk) * 100 / float64(totalAtk)
		exactRate = float64(exactAtk) * 100 / float64(totalAtk)
	}
	fpRate := 0.0
	if totalBen > 0 {
		fpRate = float64(fpBen) * 100 / float64(totalBen)
	}

	fmt.Printf("=== secvec Wild GitHub & CVE Corpus Audit (split=%s) ===\n", *splitFlag)
	fmt.Printf("Attack Vectors : %d | Detected(IsAttack)=%d (%.2f%%) | Missed(FN)=%d (%.2f%%) | Exact Family=%d (%.2f%%)\n",
		totalAtk, detectedAtk, detRate, totalAtk-detectedAtk, 100.0-detRate, exactAtk, exactRate)
	if totalBen > 0 {
		fmt.Printf("Wild Benign    : %d | False Positives=%d (%.2f%%)\n", totalBen, fpBen, fpRate)
	}

	fmt.Println("\n--- Per-Category Detection & Miss Breakdown ---")
	fmt.Printf("%-20s | %6s | %9s | %8s | %10s | %10s\n",
		"Attack Category", "Total", "Detected", "Missed", "ThreatRec%", "ExactFam%")
	fmt.Println(strings.Repeat("-", 78))
	for _, l := range labels {
		ca := byClass[l]
		recPct := float64(ca.Detected) * 100 / float64(ca.Total)
		exPct := float64(ca.ExactClass) * 100 / float64(ca.Total)
		fmt.Printf("%-20s | %6d | %9d | %8d | %9.2f%% | %9.2f%%\n",
			ca.Label, ca.Total, ca.Detected, len(ca.Missed), recPct, exPct)
	}

	fmt.Println("\n--- Root-Cause Distribution of Missed Payloads (False Negatives) ---")
	type rcPair struct {
		reason string
		count  int
	}
	var rcs []rcPair
	for r, c := range reasonCounts {
		rcs = append(rcs, rcPair{r, c})
	}
	sort.Slice(rcs, func(i, j int) bool { return rcs[i].count > rcs[j].count })
	for _, rc := range rcs {
		fmt.Printf("  [%3d 条漏报] %s\n", rc.count, rc.reason)
	}

	fmt.Println("\n--- Sample Missed Payloads by Category ---")
	for _, l := range labels {
		ca := byClass[l]
		if len(ca.Missed) == 0 {
			continue
		}
		fmt.Printf("\n[%s] 漏报 %d / %d 条:\n", ca.Label, len(ca.Missed), ca.Total)
		limit := *maxShow
		if len(ca.Missed) < limit {
			limit = len(ca.Missed)
		}
		for i := 0; i < limit; i++ {
			m := ca.Missed[i]
			fmt.Printf("  - (%s | len=%d | pred=%s@%.2f) [%s]\n    source=%s | preview=%q\n",
				m.ID, m.Length, m.PredCls, m.PredConf, m.Reason, m.Source, m.Preview)
		}
	}
}
