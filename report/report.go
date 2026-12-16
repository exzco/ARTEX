// Package report renders a deliverable Markdown report from the exploration
// graph and persisted finding/traffic evidence records (docs §15 P5).
package report

import (
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/Autumn-27/artex/db"
)

// TrafficEvidence holds one captured HTTP request/response pair bound to a finding.
type TrafficEvidence struct {
	Role     string
	Method   string
	URL      string
	Status   int
	Note     string
	Request  string
	Response string
}

// RichFinding carries structured vulnerability metadata and bound HTTP evidence
// for rendering the five report sections (name, assets, PoC, request, response).
type RichFinding struct {
	VulnClass string
	Name      string
	Severity  string
	Status    string
	Summary   string
	Assets    []string
	PoC       string
	Report    string
	Traffic   []TrafficEvidence
}

// Input bundles what the report needs.
type Input struct {
	Title        string
	Goal         string
	GeneratedAt  time.Time
	AssetCounts  map[string]int
	Findings     []*db.Node
	RichFindings []RichFinding
}

type findingView struct {
	VulnClass string
	Name      string
	Severity  string
	Summary   string
	PoC       string
}

func parseFinding(n *db.Node) findingView {
	var p struct {
		VulnClass string `json:"vulnclass"`
		Name      string `json:"name"`
		Severity  string `json:"severity"`
		Summary   string `json:"summary"`
		Evidence  struct {
			PoC string `json:"poc"`
		} `json:"evidence"`
	}
	_ = json.Unmarshal(n.Payload, &p)
	return findingView{p.VulnClass, p.Name, p.Severity, p.Summary, p.Evidence.PoC}
}

var sevRank = map[string]int{"critical": 0, "high": 1, "medium": 2, "low": 3, "": 4}

var reStepPrefix = regexp.MustCompile(`^(?:id=|page=|cmd=|ip=|(?:GET|POST|PUT|DELETE|PATCH|UNION)\s+|Cookie:|Response|[0-9]+[).]\s*)`)

// splitPoCSteps splits a single PoC line on fullwidth semicolons ("；") or on
// "; " when followed by a recognized request/step prefix.
func splitPoCSteps(line string) []string {
	var parts []string
	start := 0
	for i := 0; i < len(line); {
		r, size := utf8.DecodeRuneInString(line[i:])
		if r == '；' {
			if p := strings.TrimSpace(line[start:i]); p != "" {
				parts = append(parts, p)
			}
			j := i + size
			for j < len(line) {
				nr, ns := utf8.DecodeRuneInString(line[j:])
				if !unicode.IsSpace(nr) {
					break
				}
				j += ns
			}
			start = j
			i = j
			continue
		}
		if r == ';' {
			j := i + size
			for j < len(line) {
				nr, ns := utf8.DecodeRuneInString(line[j:])
				if !unicode.IsSpace(nr) {
					break
				}
				j += ns
			}
			if j > i+size && reStepPrefix.MatchString(line[j:]) {
				if p := strings.TrimSpace(line[start:i]); p != "" {
					parts = append(parts, p)
				}
				start = j
				i = j
				continue
			}
		}
		i += size
	}
	if p := strings.TrimSpace(line[start:]); p != "" {
		parts = append(parts, p)
	}
	return parts
}

func formatPoCMarkdown(poc string) string {
	poc = strings.TrimSpace(poc)
	if poc == "" {
		return "_暂无 PoC 验证记录_\n\n"
	}
	// Split dense single-line evidence cleanly by newlines or step separators.
	var steps []string
	for _, line := range strings.Split(strings.ReplaceAll(poc, "\r\n", "\n"), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		steps = append(steps, splitPoCSteps(line)...)
	}
	if len(steps) <= 1 {
		return fencedBlock("", poc)
	}
	var out strings.Builder
	for idx, s := range steps {
		fmt.Fprintf(&out, "%d. %s\n", idx+1, s)
	}
	out.WriteByte('\n')
	return out.String()
}
func fencedBlock(lang, body string) string {
	fence := "```"
	for strings.Contains(body, fence) {
		fence += "`"
	}
	return fmt.Sprintf("%s%s\n%s\n%s\n\n", fence, lang, strings.TrimRight(body, "\r\n"), fence)
}

// Markdown renders the report.
func Markdown(in Input) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# 渗透测试报告 — %s\n\n", nz(in.Title, "未命名任务"))
	fmt.Fprintf(&b, "- **任务目标**：%s\n", nz(in.Goal, "（未指定）"))
	fmt.Fprintf(&b, "- **生成时间**：%s\n\n", in.GeneratedAt.Format("2006-01-02 15:04:05"))

	findingCount := len(in.RichFindings)
	if findingCount == 0 {
		findingCount = len(in.Findings)
	}

	// summary
	fmt.Fprintf(&b, "## 摘要\n\n")
	fmt.Fprintf(&b, "- 确认发现：**%d** 个\n", findingCount)
	fmt.Fprintf(&b, "- 资产：")
	if len(in.AssetCounts) == 0 {
		b.WriteString("无")
	} else {
		var types []string
		for t := range in.AssetCounts {
			types = append(types, t)
		}
		sort.Strings(types)
		for i, t := range types {
			if i > 0 {
				b.WriteString("、")
			}
			fmt.Fprintf(&b, "%s %d", t, in.AssetCounts[t])
		}
	}
	b.WriteString("\n\n")

	// findings
	fmt.Fprintf(&b, "## 漏洞详情\n\n")
	if findingCount == 0 {
		b.WriteString("_本次未确认漏洞。_\n\n")
		return b.String()
	}

	if len(in.RichFindings) > 0 {
		items := append([]RichFinding(nil), in.RichFindings...)
		sort.SliceStable(items, func(i, j int) bool { return sevRank[items[i].Severity] < sevRank[items[j].Severity] })
		for i, f := range items {
			title := nz(f.Name, nz(f.VulnClass, "未分类"))
			fmt.Fprintf(&b, "### %d. [%s] %s\n\n", i+1, strings.ToUpper(nz(f.Severity, "info")), title)

			b.WriteString("#### 1. 漏洞名称\n\n")
			fmt.Fprintf(&b, "- **名称**：%s\n", title)
			if f.VulnClass != "" {
				fmt.Fprintf(&b, "- **漏洞类型**：%s\n", f.VulnClass)
			}
			fmt.Fprintf(&b, "- **严重等级**：%s\n", nz(f.Severity, "info"))
			if f.Status != "" {
				fmt.Fprintf(&b, "- **当前状态**：%s\n", f.Status)
			}
			if s := strings.TrimSpace(f.Summary); s != "" {
				fmt.Fprintf(&b, "- **漏洞简述**：%s\n", s)
			}
			b.WriteString("\n")

			b.WriteString("#### 2. 资产地址\n\n")
			if len(f.Assets) == 0 {
				b.WriteString("- 暂未关联资产地址\n\n")
			} else {
				for _, a := range f.Assets {
					fmt.Fprintf(&b, "- `%s`\n", a)
				}
				b.WriteString("\n")
			}

			b.WriteString("#### 3. PoC 验证\n\n")
			b.WriteString(formatPoCMarkdown(f.PoC))
			if rep := strings.TrimSpace(f.Report); rep != "" {
				b.WriteString("**详细分析：**\n\n")
				b.WriteString(rep)
				b.WriteString("\n\n")
			}

			b.WriteString("#### 4. 真实请求\n\n")
			if len(f.Traffic) == 0 {
				b.WriteString("_暂未关联抓包请求报文_\n\n")
			} else {
				for idx, tr := range f.Traffic {
					fmt.Fprintf(&b, "- **证据 #%d**（%s）：`%s %s`\n\n", idx+1, nz(tr.Role, "supporting"), nz(tr.Method, "HTTP"), tr.URL)
					if tr.Note != "" {
						fmt.Fprintf(&b, "  说明：%s\n\n", tr.Note)
					}
					b.WriteString(fencedBlock("http", nz(tr.Request, "（无请求报文）")))
				}
			}

			b.WriteString("#### 5. 响应\n\n")
			if len(f.Traffic) == 0 {
				b.WriteString("_暂未关联抓包响应报文_\n\n")
			} else {
				for idx, tr := range f.Traffic {
					fmt.Fprintf(&b, "- **证据 #%d 响应**（状态码 `%d`）：\n\n", idx+1, tr.Status)
					b.WriteString(fencedBlock("http", nz(tr.Response, "（无响应报文）")))
				}
			}
			b.WriteString("---\n\n")
		}
		return b.String()
	}

	fs := make([]findingView, 0, len(in.Findings))
	for _, n := range in.Findings {
		fs = append(fs, parseFinding(n))
	}
	sort.SliceStable(fs, func(i, j int) bool { return sevRank[fs[i].Severity] < sevRank[fs[j].Severity] })
	for i, f := range fs {
		title := nz(f.Name, nz(f.VulnClass, "未分类"))
		fmt.Fprintf(&b, "### %d. [%s] %s\n\n", i+1, strings.ToUpper(nz(f.Severity, "info")), title)
		b.WriteString("#### 1. 漏洞名称\n\n")
		fmt.Fprintf(&b, "- **名称**：%s\n", title)
		if s := strings.TrimSpace(f.Summary); s != "" {
			fmt.Fprintf(&b, "- **漏洞简述**：%s\n", s)
		}
		b.WriteString("\n#### 2. 资产地址\n\n- 暂未关联资产地址\n\n")
		b.WriteString("#### 3. PoC 验证\n\n")
		b.WriteString(formatPoCMarkdown(f.PoC))
		b.WriteString("#### 4. 真实请求\n\n_暂未关联抓包请求报文_\n\n")
		b.WriteString("#### 5. 响应\n\n_暂未关联抓包响应报文_\n\n")
	}

	return b.String()
}

func nz(s, d string) string {
	if strings.TrimSpace(s) == "" {
		return d
	}
	return s
}
