package github

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestClientOperations(t *testing.T) {
	var gotReview ReviewRequest
	var gotSARIF map[string]string
	var gotIssue map[string]string
	var authHeader string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		authHeader = r.Header.Get("Authorization")
		if r.Header.Get("User-Agent") != "souqguard" {
			t.Errorf("unexpected user agent %q", r.Header.Get("User-Agent"))
		}
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/repos/acme/app/pulls/5/reviews":
			if err := json.NewDecoder(r.Body).Decode(&gotReview); err != nil {
				t.Errorf("decode review: %v", err)
			}
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"id":1}`))
		case r.Method == http.MethodGet && r.URL.Path == "/repos/acme/app/pulls/5/comments":
			_, _ = w.Write([]byte(`[{"path":"a.go","line":2,"body":"<!-- souqguard:fp:abc -->"}]`))
		case r.Method == http.MethodGet && r.URL.Path == "/repos/acme/app/pulls/5/reviews":
			_, _ = w.Write([]byte(`[{"body":"summary <!-- souqguard:summary:sha1 -->"}]`))
		case r.Method == http.MethodPost && r.URL.Path == "/repos/acme/app/code-scanning/sarifs":
			if err := json.NewDecoder(r.Body).Decode(&gotSARIF); err != nil {
				t.Errorf("decode sarif: %v", err)
			}
			w.WriteHeader(http.StatusAccepted)
			_, _ = w.Write([]byte(`{"id":"upload-1","url":"https://example.test/upload"}`))
		case r.Method == http.MethodPost && r.URL.Path == "/repos/acme/app/issues":
			if err := json.NewDecoder(r.Body).Decode(&gotIssue); err != nil {
				t.Errorf("decode issue: %v", err)
			}
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"number":42}`))
		case r.Method == http.MethodGet && r.URL.Path == "/repos/acme/app/issues":
			_, _ = w.Write([]byte(`[{"number":1,"title":"Existing","body":"<!-- souqguard:issue:fp1 -->","state":"open"}]`))
		default:
			t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer server.Close()

	ctx := context.Background()
	c := NewClient("secret-token", server.URL)

	err := c.CreateReview(ctx, "acme", "app", 5, ReviewRequest{
		CommitID: "sha1",
		Event:    "COMMENT",
		Body:     "summary",
		Comments: []ReviewComment{{Path: "src/a.ts", Line: 12, Body: "finding"}},
	})
	if err != nil {
		t.Fatalf("CreateReview: %v", err)
	}
	if gotReview.Event != "COMMENT" || len(gotReview.Comments) != 1 || gotReview.Comments[0].Side != "RIGHT" || gotReview.Comments[0].Line != 12 {
		t.Fatalf("unexpected review payload: %+v", gotReview)
	}

	comments, err := c.ListReviewComments(ctx, "acme", "app", 5)
	if err != nil || len(comments) != 1 || comments[0].Body != "<!-- souqguard:fp:abc -->" {
		t.Fatalf("ListReviewComments: %+v, %v", comments, err)
	}
	reviews, err := c.ListReviews(ctx, "acme", "app", 5)
	if err != nil || len(reviews) != 1 || !strings.Contains(reviews[0].Body, "summary:sha1") {
		t.Fatalf("ListReviews: %+v, %v", reviews, err)
	}

	sarif := []byte(`{"version":"2.1.0","runs":[]}`)
	resp, err := c.UploadSARIF(ctx, "acme", "app", "sha1", "refs/pull/5/merge", sarif)
	if err != nil {
		t.Fatalf("UploadSARIF: %v", err)
	}
	if resp.ID != "upload-1" {
		t.Fatalf("unexpected upload response: %+v", resp)
	}
	if gotSARIF["commit_sha"] != "sha1" || gotSARIF["ref"] != "refs/pull/5/merge" || gotSARIF["tool_name"] != "Souq Guard" {
		t.Fatalf("unexpected SARIF metadata: %+v", gotSARIF)
	}
	raw, err := base64.StdEncoding.DecodeString(gotSARIF["sarif"])
	if err != nil {
		t.Fatalf("decode sarif: %v", err)
	}
	zr, err := gzip.NewReader(bytes.NewReader(raw))
	if err != nil {
		t.Fatalf("gzip reader: %v", err)
	}
	unzipped, _ := io.ReadAll(zr)
	if string(unzipped) != string(sarif) {
		t.Fatalf("unexpected SARIF body %q", string(unzipped))
	}

	number, err := c.CreateIssue(ctx, "acme", "app", "title", "body")
	if err != nil || number != 42 {
		t.Fatalf("CreateIssue: %d, %v", number, err)
	}
	if gotIssue["title"] != "title" || gotIssue["body"] != "body" {
		t.Fatalf("unexpected issue payload: %+v", gotIssue)
	}
	issues, err := c.ListOpenIssues(ctx, "acme", "app")
	if err != nil || len(issues) != 1 || issues[0].Number != 1 {
		t.Fatalf("ListOpenIssues: %+v, %v", issues, err)
	}
	if authHeader != "Bearer secret-token" {
		t.Fatalf("unexpected auth header %q", authHeader)
	}
}

func TestClientAPIError(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnprocessableEntity)
		_, _ = w.Write([]byte(`{"message":"line is not part of the diff"}`))
	}))
	defer server.Close()
	c := NewClient("token", server.URL)
	err := c.CreateReview(context.Background(), "acme", "app", 5, ReviewRequest{Event: "COMMENT", Body: "x"})
	apiErr, ok := err.(*APIError)
	if !ok {
		t.Fatalf("expected APIError, got %T: %v", err, err)
	}
	if apiErr.StatusCode != 422 || !strings.Contains(apiErr.Message, "not part of the diff") {
		t.Fatalf("unexpected APIError: %+v", apiErr)
	}
}

func TestSplitRepoAndEvent(t *testing.T) {
	owner, repo, ok := SplitRepo("acme/app")
	if !ok || owner != "acme" || repo != "app" {
		t.Fatalf("unexpected split: %q %q %v", owner, repo, ok)
	}
	if _, _, ok := SplitRepo("bad"); ok {
		t.Error("expected invalid slug")
	}
	ev, err := ReadEvent("")
	if err != nil || ev != nil {
		t.Fatalf("empty event path should return nil: %v, %v", ev, err)
	}
}
