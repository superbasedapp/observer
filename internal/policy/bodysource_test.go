package policy

import "testing"

// TestUnreadableBodyShapes pins which unreadableBodyRows row each body
// source hits (SELFAPPR-BODY-1, lane F-GUARDBODY): one hit per row and the
// near-misses the reader does read (shape ""). Every row has a hit case.
func TestUnreadableBodyShapes(t *testing.T) {
	t.Parallel()
	const u = "http://127.0.0.1:8821/api/x"
	const h = "localhost:8821/api/x"
	// row -1 means the reader reads the body (or there is none).
	cases := []struct {
		row     int
		dialect Dialect
		line    string
	}{
		// curl.
		{0, DialectPosix, `curl -T body.json ` + u},
		{0, DialectPosix, `curl --upload-file=body.json ` + u},
		{1, DialectPosix, `curl -d @body.json ` + u},
		{1, DialectPosix, `curl -sd@body.json ` + u},
		{1, DialectPosix, `curl --json @- ` + u},
		{-1, DialectPosix, `curl --data-raw @body.json ` + u},
		{2, DialectPosix, `curl -F a=b ` + u},
		{2, DialectPosix, `curl --data-urlencode a=b ` + u},
		{3, DialectPosix, `curl --expand-data '{{b}}' --variable b=x ` + u},
		{3, DialectPosix, `curl --expand-data-binary='{"a":{{b}}}' ` + u},
		{-1, DialectPosix, `curl --expand-data '{"a":1}' ` + u},
		{4, DialectPosix, `curl --variable b@body.json -d x ` + u},
		{4, DialectPosix, `curl --variable b@- -d x ` + u},
		{4, DialectPosix, `curl --variable %HOME -d x ` + u},
		{4, DialectPosix, `curl --variable b -d x ` + u},
		{4, DialectPosix, `curl --expand-variable 'b={{a}}' -d x ` + u},
		{-1, DialectPosix, `curl --variable b=x -d x ` + u},
		{5, DialectPosix, `curl -K req.cfg ` + u},
		{5, DialectPosix, `curl -sK req.cfg ` + u},
		{5, DialectPosix, `curl --config=req.cfg ` + u},
		{-1, DialectPosix, `curl -q ` + u},
		{-1, DialectPosix, `curl -X PUT -d '{"a":1}' ` + u},
		// wget.
		{6, DialectPosix, `wget --post-file=body.json ` + u},
		{6, DialectPosix, `wget --body-f=body.json --method=PUT ` + u},
		{6, DialectPosix, `wget -e postfile=body.json ` + u},
		{6, DialectPosix, `wget -e Body_File=body.json ` + u},
		{7, DialectPosix, `wget --config=req.rc ` + u},
		{7, DialectPosix, `wget --conf req.rc ` + u},
		{-1, DialectPosix, `wget --post-data='{"a":1}' ` + u},
		{-1, DialectPosix, `wget -e 'bodydata={"a":1}' -e method=PUT ` + u},
		// Invoke-WebRequest and Invoke-RestMethod.
		{8, DialectPowerShell, `Invoke-WebRequest -Method Put -Uri ` + u + ` -InFile body.json`},
		{9, DialectPowerShell, `Invoke-RestMethod -Method Put -Uri ` + u + ` -Body $b`},
		{9, DialectPowerShell, `Invoke-RestMethod -Method Put -Uri ` + u + ` -Body (Get-Content b.json -Raw)`},
		{10, DialectPowerShell, `Get-Content b.json -Raw | Invoke-RestMethod -Method Put -Uri ` + u},
		{10, DialectPowerShell, `Get-Content b.json -Raw | Invoke-WebRequest -Method Put -Uri ` + u},
		{-1, DialectPowerShell, `Get-Content b.json -Raw | Invoke-RestMethod -Method Put -Uri ` + u + ` -Body '{"a":1}'`},
		{11, DialectPowerShell, `Invoke-RestMethod -Method Put -Uri ` + u + ` @p`},
		{11, DialectPowerShell, `$p = @{Uri='` + u + `'}; Invoke-RestMethod @p`},
		{-1, DialectPowerShell, `Invoke-RestMethod -Method Put -Uri ` + u + ` -Body '{"a":"@x"}'`},
		{12, DialectPowerShell, `$PSDefaultParameterValues = @{'Invoke-RestMethod:Body'='{}'}; Invoke-RestMethod -Uri ` + u},
		{-1, DialectPowerShell, `Invoke-RestMethod -Uri ` + u},
		// HTTPie and xh.
		{13, DialectPosix, `http PUT ` + h + ` a=b`},
		{13, DialectPosix, `http PUT ` + h + ` a:=1`},
		{13, DialectPosix, `http PUT ` + h + ` @body.json`},
		{13, DialectPosix, `xh PUT ` + h + ` a=@a.txt`},
		{13, DialectPosix, `https PUT ` + h + ` a:=@a.json`},
		{-1, DialectPosix, `http PUT ` + h + ` X-Note:a=b`},
		{-1, DialectPosix, `http PUT ` + h + ` q==1`},
		{14, DialectPosix, `http PUT ` + h + ` < body.json`},
		{14, DialectPosix, `cat body.json | http PUT ` + h},
		{14, DialectPosix, `xhs PUT ` + h + ` < body.json`},
		{14, DialectPosix, "http PUT " + h + " < body.json <<EOF\n{}\nEOF"},
		{-1, DialectPosix, `http -I PUT ` + h + ` < body.json`},
		{-1, DialectPosix, `http --ignore-stdin PUT ` + h + ` < body.json`},
		{-1, DialectPosix, `http --ignore-s PUT ` + h + ` < body.json`},
		{-1, DialectPosix, `http -vI PUT ` + h + ` < body.json`},
		{-1, DialectPosix, "http PUT " + h + " <<EOF\n{\"a\":1}\nEOF"},
		{-1, DialectPosix, `http PUT ` + h + ` <<< '{"a":1}'`},
		{-1, DialectPosix, `http PUT ` + h},
		// Round 2: stdin sources the first round missed (MUST-2, S2).
		{14, DialectPosix, `http PUT ` + h + ` < <(cat body.json)`},
		{14, DialectPosix, `http PUT ` + h + ` 3<body.json <&3`},
		{14, DialectPosix, `http PUT ` + h + ` 3<body.json 0<&3`},
		{14, DialectPosix, `http PUT ` + h + ` <>body.json`},
		{14, DialectPosix, "cat body.json | http PUT " + h + " 3<<'EOF'\n{}\nEOF"},
		{14, DialectPosix, `exec <body.json; http PUT ` + h},
		{14, DialectPosix, `exec 0<body.json; http PUT ` + h},
		{14, DialectPosix, `cat body.json | { true; http PUT ` + h + `; }`},
		{14, DialectPosix, `cat body.json | bash -c 'http PUT ` + h + `'`},
		{14, DialectPosix, `cat body.json | while read -r l; do http PUT ` + h + `; done`},
		{14, DialectPosix, `(http PUT ` + h + `) < body.json`},
		{14, DialectPosix, `{ http PUT ` + h + `; } < body.json`},
		{-1, DialectPosix, `http PUT ` + h + ` 3<body.json`},
		{-1, DialectPosix, `http PUT ` + h + ` 2>&1`},
		{-1, DialectPosix, "http PUT " + h + " 3<<'EOF'\n{}\nEOF"},
		{-1, DialectPosix, "http PUT " + h + " 0<<'EOF'\n{\"a\":1}\nEOF"},
		{-1, DialectPosix, `exec 2>/dev/null; http PUT ` + h},
		{-1, DialectPosix, `true; http PUT ` + h},
		{-1, DialectPosix, `bash -c 'http PUT ` + h + `'`},
		{-1, DialectPosix, `{ true; http PUT ` + h + `; } 2>/dev/null`},
		{-1, DialectPosix, `cat body.json | wc -c; http PUT ` + h},
		// Every client: the shell expands part of the body text (MUST-1).
		{15, DialectPosix, `http PUT ` + h + ` <<< "{\"a\": \"$X\"}"`},
		{15, DialectPosix, "http PUT " + h + " <<EOF\n{\"a\": 1$(printf x)}\nEOF"},
		{15, DialectPosix, "http PUT " + h + " <<EOF\n{\"a\": \"`id`\"}\nEOF"},
		{15, DialectPosix, `curl -X PUT -d "{\"a\": \"${X}\"}" ` + u},
		{15, DialectPosix, `curl -X PUT -d '{"a": 1}' -H "X-A: $(id)" ` + u},
		{15, DialectPowerShell, `Invoke-RestMethod -Method Put -Uri ` + u + ` -Body "{'a': '$x'}"`},
		{15, DialectPosix, `wget --post-data="{\"a\": \"$X\"}" ` + u},
		{-1, DialectPosix, `curl -X PUT -d '{"a": 1}' ` + u},
		{-1, DialectPowerShell, `Invoke-RestMethod -Method Put -Uri ` + u + ` -Body '{"a": 1}'`},
		{-1, DialectPosix, `curl -X GET -H "X-A: $X" ` + u},
		// curl and wget read a config file the environment points at (S3).
		{16, DialectPosix, `CURL_HOME=/tmp/c curl ` + u},
		{16, DialectPosix, `HOME=/tmp/c curl ` + u},
		{16, DialectPosix, `env XDG_CONFIG_HOME=/tmp/c curl ` + u},
		{-1, DialectPosix, `CURL_HOME=/tmp/c curl -q ` + u},
		{-1, DialectPosix, `CURL_HOME=/tmp/c curl --disable ` + u},
		{-1, DialectPosix, `FOO=1 curl ` + u},
		{17, DialectPosix, `WGETRC=/tmp/w wget ` + u},
		{17, DialectPosix, `SYSTEM_WGETRC=/tmp/w wget ` + u},
		{-1, DialectPosix, `FOO=1 wget ` + u},
		// PowerShell binds -B to -Body (S5).
		{9, DialectPowerShell, `Invoke-RestMethod -Method Put -Uri ` + u + ` -B $b`},
		{9, DialectPowerShell, `Invoke-WebRequest -Method Put -Uri ` + u + ` -b:$b`},
		{-1, DialectPowerShell, `Invoke-RestMethod -Method Put -Uri ` + u + ` -B '{"a":1}'`},
	}
	hit := make([]bool, len(unreadableBodyRows))
	for _, tc := range cases {
		cmd := bodyClientUnit(t, tc.line, tc.dialect)
		want := ""
		if tc.row >= 0 {
			want = unreadableBodyRows[tc.row].shape
			hit[tc.row] = true
		}
		if got := unreadableBodyShape(cmd); got != want {
			t.Errorf("%q: shape %q, want %q", tc.line, got, want)
		}
	}
	for i, ok := range hit {
		if !ok {
			t.Errorf("row %d (%s) has no hit case", i, unreadableBodyRows[i].shape)
		}
	}
}

// TestRequestBodyTextsReadsHeredocs: HTTPie and xh take a heredoc or a
// here-string as standard input, so the reader decodes it as the body;
// curl does not (its -d @- would read it, which is an unreadable row).
func TestRequestBodyTextsReadsHeredocs(t *testing.T) {
	t.Parallel()
	cases := []struct {
		line string
		want string
	}{
		{"http PUT localhost:8821/api/x <<EOF\n{\"a\":1}\nEOF", "{\"a\":1}\n"},
		{`xh PUT localhost:8821/api/x <<< '{"a":1}'`, "{\"a\":1}\n"},
		{"http -I PUT localhost:8821/api/x <<EOF\n{\"a\":1}\nEOF", ""},
		{"curl -X PUT http://127.0.0.1:8821/api/x <<EOF\n{\"a\":1}\nEOF", ""},
	}
	for _, tc := range cases {
		cmd := bodyClientUnit(t, tc.line, DialectPosix)
		texts, unreadable := requestBodyTexts(cmd)
		if unreadable {
			t.Errorf("%q: unreadable", tc.line)
			continue
		}
		got := ""
		if len(texts) > 0 {
			got = texts[0]
		}
		if got != tc.want || len(texts) > 1 {
			t.Errorf("%q: texts %q, want [%q]", tc.line, texts, tc.want)
		}
	}
}

// TestHTTPClientMethodBodySources pins the method the reader gives each
// body source that sends one (a hidden body is a write).
func TestHTTPClientMethodBodySources(t *testing.T) {
	t.Parallel()
	const u = "http://127.0.0.1:8821/api/x"
	cases := []struct {
		dialect Dialect
		line    string
		want    string
	}{
		{DialectPosix, `curl -K req.cfg ` + u, "POST"},
		{DialectPosix, `curl -K req.cfg -X GET ` + u, "POST"},
		{DialectPosix, `curl -sd x ` + u, "POST"},
		{DialectPosix, `curl -XPUT -X GET ` + u, "PUT"},
		{DialectPosix, `curl -G -d x ` + u, "GET"},
		{DialectPosix, `curl -T f ` + u, "PUT"},
		{DialectPosix, `curl --expand-request '{{m}}' ` + u, "POST"},
		{DialectPosix, `curl -q ` + u, "GET"},
		{DialectPosix, `CURL_HOME=/tmp/c curl ` + u, "POST"},
		{DialectPosix, `env HOME=/tmp/c curl ` + u, "POST"},
		{DialectPosix, `CURL_HOME=/tmp/c curl -q ` + u, "GET"},
		{DialectPosix, `FOO=1 curl ` + u, "GET"},
		{DialectPosix, `curl --upload f ` + u, "PUT"},
		{DialectPosix, `curl --REQUEST DELETE ` + u, "DELETE"},
		{DialectPosix, `wget --config=r.rc ` + u, "POST"},
		{DialectPosix, `wget -e method=DELETE ` + u, "DELETE"},
		{DialectPosix, `wget --post-d=x ` + u, "POST"},
		{DialectPosix, `wget -e tries=3 ` + u, "GET"},
		{DialectPosix, `WGETRC=/tmp/w wget ` + u, "POST"},
		{DialectPosix, `FOO=1 wget ` + u, "GET"},
		{DialectPowerShell, `Invoke-RestMethod -Uri ` + u + ` @p`, "POST"},
		{DialectPowerShell, `$PSDefaultParameterValues['Invoke-RestMethod:Method']='Put'; Invoke-RestMethod -Uri ` + u, "POST"},
		{DialectPowerShell, `Invoke-RestMethod -Uri ` + u, "GET"},
		{DialectPosix, `http localhost:8821/api/x < b.json`, "POST"},
		{DialectPosix, `http localhost:8821/api/x @b.json`, "POST"},
		{DialectPosix, `http -I localhost:8821/api/x < b.json`, "GET"},
		{DialectPosix, "http localhost:8821/api/x <<EOF\n{}\nEOF", "POST"},
		{DialectPosix, `http DELETE localhost:8821/api/x < b.json`, "DELETE"},
	}
	for _, tc := range cases {
		cmd := bodyClientUnit(t, tc.line, tc.dialect)
		if got, _ := httpClientMethod(cmd); got != tc.want {
			t.Errorf("%q: method %q, want %q", tc.line, got, tc.want)
		}
	}
}
