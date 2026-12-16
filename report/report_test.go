package report

import (
	"strings"
	"testing"
	"time"
)

func TestMarkdownRendersFiveStructuredSections(t *testing.T) {
	md := Markdown(Input{
		Title:       "DVWA 渗透测试",
		Goal:        "验证 SQL 注入漏洞",
		GeneratedAt: time.Date(2026, 12, 15, 21, 0, 0, 0, time.Local),
		AssetCounts: map[string]int{"endpoint": 2},
		RichFindings: []RichFinding{
			{
				Name:      "DVWA SQL 注入",
				VulnClass: "SQL Injection",
				Severity:  "high",
				Status:    "confirmed",
				Summary:   "id 参数未过滤直接拼接进 SQL 查询",
				Assets:    []string{"GET http://dvwa/vulnerabilities/sqli/?id=1&Submit=Submit"},
				PoC:       "GET /vulnerabilities/sqli/?id=1' -> error; id=1' UNION SELECT 1,2-- - -> admin",
				Traffic: []TrafficEvidence{
					{
						Role:     "proof",
						Method:   "GET",
						URL:      "http://dvwa/vulnerabilities/sqli/?id=1%27+OR+%271%27%3D%271&Submit=Submit",
						Status:   200,
						Request:  "GET /vulnerabilities/sqli/?id=1%27+OR+%271%27%3D%271 HTTP/1.1\nHost: dvwa\n\n",
						Response: "HTTP/1.1 200 OK\nContent-Type: text/html\n\n<pre>First name: admin```</pre>",
					},
				},
			},
		},
	})

	for _, want := range []string{
		"#### 1. 漏洞名称",
		"#### 2. 资产地址",
		"#### 3. PoC 验证",
		"#### 4. 真实请求",
		"#### 5. 响应",
		"DVWA SQL 注入",
		"1. GET /vulnerabilities/sqli/?id=1' -> error",
		"2. id=1' UNION SELECT 1,2-- - -> admin",
		"GET http://dvwa/vulnerabilities/sqli/",
		"GET /vulnerabilities/sqli/",
		"HTTP/1.1 200 OK",
		"````http",
	} {
		if !strings.Contains(md, want) {
			t.Fatalf("markdown missing %q:\n%s", want, md)
		}
	}
}

func TestFormatPoCMarkdownSplitsStepsWithoutLookaheadPanic(t *testing.T) {
	got := formatPoCMarkdown("POST /vulnerabilities/exec/ ip=127.0.0.1;id；Response: www-data; 2) GET /next?x=1")
	for _, want := range []string{
		"1. POST /vulnerabilities/exec/ ip=127.0.0.1;id",
		"2. Response: www-data",
		"3. 2) GET /next?x=1",
	} {
		if !strings.Contains(got, want) {
			t.Fatalf("unexpected PoC markdown %q:\n%s", want, got)
		}
	}
}
