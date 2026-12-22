package apispec

import (
	"net/http"
	"strings"
	"testing"
)

// The check is only worth something if it fails where it should.
func TestCheck(t *testing.T) {
	spec, err := Load("../../openapi.yaml")
	if err != nil {
		t.Fatal(err)
	}
	const (
		id    = "/api/v1/secrets/AAAAAAAAAAAAAAAAAAAAAA"
		token = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
	)
	session := `{"session_token":"` + token + `","blob_size":1,"burn_after_read":true,"expires_at":"2026-12-22T12:00:00Z"}`
	json := http.Header{"Content-Type": {"application/json; charset=UTF-8"}}
	retry := http.Header{"Content-Type": {"application/json"}, "Retry-After": {"60"}}
	tests := []struct {
		name, method, path string
		status             int
		header             http.Header
		body               string
		wrong              string // part of the complaint, empty when there is none
	}{
		{"a session", "POST", id + "/retrieval-session", 201, json, session, ""},
		{"a missing field", "POST", id + "/retrieval-session", 201, json, strings.Replace(session, `"blob_size":1,`, "", 1), "has no blob_size"},
		{"an unknown field", "POST", id + "/retrieval-session", 201, json, strings.Replace(session, `{`, `{"new":1,`, 1), "new is not described"},
		{"a wrong type", "POST", id + "/retrieval-session", 201, json, strings.Replace(session, `true`, `"yes"`, 1), "not a boolean"},
		{"a wrong token", "POST", id + "/retrieval-session", 201, json, strings.Replace(session, token, "short", 1), "does not match"},
		{"a wrong time", "POST", id + "/retrieval-session", 201, json, strings.Replace(session, "2026-12-22T12:00:00Z", "noon", 1), "cannot parse"},
		{"an unknown status", "POST", id + "/retrieval-session", 202, json, session, "status 202 is not described"},
		{"a refusal", "GET", id + "/meta", 429, retry, `{"error":"rate limit exceeded","code":"rate_limited"}`, ""},
		{"a refusal without Retry-After", "GET", id + "/meta", 429, json, `{"error":"rate limit exceeded","code":"rate_limited"}`, "without Retry-After"},
		{"an unknown code", "GET", id + "/meta", 404, json, `{"error":"gone","code":"vanished"}`, "is not one of"},
		{"an error without a code", "GET", id + "/meta", 404, json, `{"error":"gone"}`, "has no code"},
		{"an empty answer", "DELETE", id, 204, nil, "", ""},
		{"a body where there is none", "DELETE", id, 204, nil, "{}", "has a body"},
		{"a path outside the API", "GET", "/nowhere", 404, json, `{"error":"Not Found","code":"not_found"}`, ""},
		{"the path without parameters first", "POST", "/api/v1/transfers/claim", 200, json, `{}`, "has no transfer_id"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := spec.Check(tt.method, tt.path, tt.status, tt.header, []byte(tt.body))
			switch {
			case tt.wrong == "" && err != nil:
				t.Errorf("Check() = %v, want nil", err)
			case tt.wrong != "" && (err == nil || !strings.Contains(err.Error(), tt.wrong)):
				t.Errorf("Check() = %v, want it to say %q", err, tt.wrong)
			}
		})
	}
}
