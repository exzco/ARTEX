package traffic

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
)

func TestMatchForFindingSeparatesEndpointsAndPayloads(t *testing.T) {
	tr, err := Open(filepath.Join(t.TempDir(), "traffic"), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = tr.Close() })

	seed := func(id string, intent int64, method, rawURL, reqHead, reqBody, respHead, respBody string, status int) {
		t.Helper()
		_, err := tr.db.Exec(`INSERT INTO exchanges(id,ts,host,method,url_template,url,status,content_type,req_len,resp_len,path,task_id,intent_id,agent_role,conv_id,policy_action,note)
VALUES(?,?,?,?,?,?,?,?,?,?,'',?,?,?,?,?,?)`,
			id, 1700000000, "dvwa", method, "/", rawURL, status, "text/html", len(reqBody), len(respBody),
			"4", intent, "worker", 0, "recorded", "")
		if err != nil {
			t.Fatal(err)
		}
		_, err = tr.db.Exec(`INSERT INTO exchange_bodies(id,req_head,req_body,req_blob,resp_head,resp_body,resp_blob)
VALUES(?,?,?,NULL,?,?,NULL)`,
			id, reqHead, []byte(reqBody), respHead, []byte(respBody))
		if err != nil {
			t.Fatal(err)
		}
	}

	seed("ex-sqli", 13, "GET", "http://dvwa/vulnerabilities/sqli/?id=1%27+UNION+SELECT+user%2Cpassword+FROM+users--+-",
		"GET /vulnerabilities/sqli/?id=1%27+UNION+SELECT+user%2Cpassword+FROM+users--+- HTTP/1.1\nHost: dvwa\n", "",
		"HTTP/1.1 200 OK\nContent-Type: text/html\n", "First name: admin / Surname: 5f4dcc3b5aa765d61d8327deb882cf99", 200)
	seed("ex-blind", 13, "GET", "http://dvwa/vulnerabilities/sqli_blind/?id=1%27+AND+SLEEP%283%29--+-",
		"GET /vulnerabilities/sqli_blind/?id=1%27+AND+SLEEP%283%29--+- HTTP/1.1\nHost: dvwa\n", "",
		"HTTP/1.1 404 Not Found\nContent-Type: text/html\n", "User ID is MISSING from the database.", 404)
	seed("ex-lfi", 15, "GET", "http://dvwa/vulnerabilities/fi/?page=../../../../../etc/passwd",
		"GET /vulnerabilities/fi/?page=../../../../../etc/passwd HTTP/1.1\nHost: dvwa\n", "",
		"HTTP/1.1 200 OK\nContent-Type: text/html\n", "root:x:0:0:root:/root:/bin/bash", 200)
	seed("ex-rfi", 15, "GET", "http://dvwa/vulnerabilities/fi/?page=data://text/plain;base64,PD9waHAgZWNobyAiUkZJX09LIjsgPz4=",
		"GET /vulnerabilities/fi/?page=data://text/plain;base64,PD9waHAgZWNobyAiUkZJX09LIjsgPz4= HTTP/1.1\nHost: dvwa\n", "",
		"HTTP/1.1 200 OK\nContent-Type: text/html\n", "RFI_OK", 200)
	seed("ex-exec-ping", 14, "POST", "http://dvwa/vulnerabilities/exec/",
		"POST /vulnerabilities/exec/ HTTP/1.1\nHost: dvwa\n", "ip=127.0.0.1&Submit=Submit",
		"HTTP/1.1 200 OK\nContent-Type: text/html\n", "64 bytes from 127.0.0.1", 200)
	seed("ex-exec-id", 14, "POST", "http://dvwa/vulnerabilities/exec/",
		"POST /vulnerabilities/exec/ HTTP/1.1\nHost: dvwa\n", "ip=127.0.0.1%3Bid&Submit=Submit",
		"HTTP/1.1 200 OK\nContent-Type: text/html\n", "uid=33(www-data) gid=33(www-data)", 200)

	ctx := context.Background()

	// 1. sqli vs sqli_blind boundary check
	sqliMatches, err := tr.MatchForFinding(ctx, FindingMatchQuery{
		TaskID:    "4",
		IntentID:  13,
		AssetURLs: []string{"http://dvwa/vulnerabilities/sqli/"},
		Evidence:  "GET http://dvwa/vulnerabilities/sqli/?id=1%27+UNION+SELECT+user%2Cpassword+FROM+users--+-",
		Limit:     3,
	})
	if err != nil || len(sqliMatches) == 0 || sqliMatches[0].ID != "ex-sqli" {
		t.Fatalf("expected ex-sqli top match, got %+v (err=%v)", sqliMatches, err)
	}

	// 2. RFI vs LFI on same /vulnerabilities/fi/ path and intent
	rfiMatches, err := tr.MatchForFinding(ctx, FindingMatchQuery{
		TaskID:    "4",
		IntentID:  15,
		AssetURLs: []string{"http://dvwa/vulnerabilities/fi/"},
		Evidence:  "GET http://dvwa/vulnerabilities/fi/?page=data://text/plain;base64,PD9waHAgZWNobyAiUkZJX09LIjsgPz4= -> RFI_OK",
		Limit:     3,
	})
	if err != nil || len(rfiMatches) == 0 || rfiMatches[0].ID != "ex-rfi" {
		t.Fatalf("expected ex-rfi top match, got %+v (err=%v)", rfiMatches, err)
	}

	// 3. POST body + response proof scoring picks ex-exec-id over plain ping
	execMatches, err := tr.MatchForFinding(ctx, FindingMatchQuery{
		TaskID:    "4",
		IntentID:  14,
		AssetURLs: []string{"http://dvwa/vulnerabilities/exec/"},
		Evidence:  "POST /vulnerabilities/exec/ body: ip=127.0.0.1%3Bid&Submit=Submit -> uid=33(www-data)",
		Limit:     3,
	})
	if err != nil || len(execMatches) == 0 || execMatches[0].ID != "ex-exec-id" {
		t.Fatalf("expected ex-exec-id top match, got %+v (err=%v)", execMatches, err)
	}
	if !strings.Contains(execMatches[0].RespBody, "uid=33(www-data)") {
		t.Fatalf("expected resp body preview, got %q", execMatches[0].RespBody)
	}

	// 4. Literal '%' in HTML response must not break URL-decoding of encoded POST request body.
	seed("ex-exec-pct", 14, "POST", "http://dvwa/vulnerabilities/exec/",
		"POST /vulnerabilities/exec/ HTTP/1.1\nHost: dvwa\n", "ip=127.0.0.1%3Bwhoami&Submit=Submit",
		"HTTP/1.1 200 OK\nContent-Type: text/html\n", `<div style="width:100%">out</div>`, 200)
	pctMatches, err := tr.MatchForFinding(ctx, FindingMatchQuery{
		TaskID:    "4",
		IntentID:  14,
		AssetURLs: []string{"http://dvwa/vulnerabilities/exec/"},
		Evidence:  "POST /vulnerabilities/exec/ body: ip=127.0.0.1%3Bwhoami&Submit=Submit",
		Limit:     3,
	})
	if err != nil || len(pctMatches) == 0 || pctMatches[0].ID != "ex-exec-pct" {
		t.Fatalf("expected ex-exec-pct top match even with literal %% in response, got %+v (err=%v)", pctMatches, err)
	}
}
