package github

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// Client is a small GitHub REST API client for pull request comments, issues
// and code scanning SARIF uploads.
type Client struct {
	BaseURL string
	Token   string
	HTTP    *http.Client
}

// NewClient creates a client. An empty baseURL defaults to api.github.com.
func NewClient(token, baseURL string) *Client {
	if strings.TrimSpace(baseURL) == "" {
		baseURL = "https://api.github.com"
	}
	return &Client{
		BaseURL: strings.TrimRight(strings.TrimSpace(baseURL), "/"),
		Token:   strings.TrimSpace(token),
		HTTP:    &http.Client{Timeout: 30 * time.Second},
	}
}

// APIError is a non-2xx response from the GitHub API.
type APIError struct {
	StatusCode int
	Message    string
}

func (e *APIError) Error() string {
	return fmt.Sprintf("GitHub API %d: %s", e.StatusCode, e.Message)
}

type ReviewComment struct {
	Path string `json:"path"`
	Line int    `json:"line"`
	Side string `json:"side,omitempty"`
	Body string `json:"body"`
}

type ReviewRequest struct {
	CommitID string          `json:"commit_id,omitempty"`
	Event    string          `json:"event"`
	Body     string          `json:"body,omitempty"`
	Comments []ReviewComment `json:"comments,omitempty"`
}

type ExistingComment struct {
	Path string `json:"path"`
	Line int    `json:"line"`
	Body string `json:"body"`
}

type Review struct {
	Body string `json:"body"`
}

type Issue struct {
	Number int    `json:"number"`
	Title  string `json:"title"`
	Body   string `json:"body"`
	State  string `json:"state"`
}

type SARIFUploadResponse struct {
	ID  string `json:"id"`
	URL string `json:"url"`
}

// CreateReview posts a pull request review with optional inline comments.
func (c *Client) CreateReview(ctx context.Context, owner, repo string, number int, req ReviewRequest) error {
	if req.Event == "" {
		req.Event = "COMMENT"
	}
	for i := range req.Comments {
		if req.Comments[i].Side == "" {
			req.Comments[i].Side = "RIGHT"
		}
	}
	path := fmt.Sprintf("/repos/%s/%s/pulls/%d/reviews", url.PathEscape(owner), url.PathEscape(repo), number)
	if c.Token == "" {
		return fmt.Errorf("GitHub token is required to post review comments")
	}
	_, _, err := c.do(ctx, http.MethodPost, path, req)
	return err
}

// ListReviewComments returns existing review comments for a pull request.
func (c *Client) ListReviewComments(ctx context.Context, owner, repo string, number int) ([]ExistingComment, error) {
	out := []ExistingComment{}
	for page := 1; page <= 10; page++ {
		path := fmt.Sprintf("/repos/%s/%s/pulls/%d/comments?per_page=100&page=%d",
			url.PathEscape(owner), url.PathEscape(repo), number, page)
		body, _, err := c.do(ctx, http.MethodGet, path, nil)
		if err != nil {
			return nil, err
		}
		var batch []ExistingComment
		if err := json.Unmarshal(body, &batch); err != nil {
			return nil, fmt.Errorf("parse review comments: %w", err)
		}
		out = append(out, batch...)
		if len(batch) < 100 {
			break
		}
	}
	return out, nil
}

// ListReviews returns reviews and their summary bodies for a pull request.
func (c *Client) ListReviews(ctx context.Context, owner, repo string, number int) ([]Review, error) {
	out := []Review{}
	for page := 1; page <= 10; page++ {
		path := fmt.Sprintf("/repos/%s/%s/pulls/%d/reviews?per_page=100&page=%d",
			url.PathEscape(owner), url.PathEscape(repo), number, page)
		body, _, err := c.do(ctx, http.MethodGet, path, nil)
		if err != nil {
			return nil, err
		}
		var batch []Review
		if err := json.Unmarshal(body, &batch); err != nil {
			return nil, fmt.Errorf("parse reviews: %w", err)
		}
		out = append(out, batch...)
		if len(batch) < 100 {
			break
		}
	}
	return out, nil
}

// CreateIssue opens an issue and returns its number.
func (c *Client) CreateIssue(ctx context.Context, owner, repo, title, body string) (int, error) {
	path := fmt.Sprintf("/repos/%s/%s/issues", url.PathEscape(owner), url.PathEscape(repo))
	resp, _, err := c.do(ctx, http.MethodPost, path, map[string]string{"title": title, "body": body})
	if err != nil {
		return 0, err
	}
	var issue Issue
	if err := json.Unmarshal(resp, &issue); err != nil {
		return 0, fmt.Errorf("parse issue response: %w", err)
	}
	return issue.Number, nil
}

// ListOpenIssues returns open issues for a repository (pull requests excluded
// by the caller when inspecting bodies).
func (c *Client) ListOpenIssues(ctx context.Context, owner, repo string) ([]Issue, error) {
	out := []Issue{}
	for page := 1; page <= 5; page++ {
		path := fmt.Sprintf("/repos/%s/%s/issues?state=open&per_page=100&page=%d",
			url.PathEscape(owner), url.PathEscape(repo), page)
		body, _, err := c.do(ctx, http.MethodGet, path, nil)
		if err != nil {
			return nil, err
		}
		var batch []Issue
		if err := json.Unmarshal(body, &batch); err != nil {
			return nil, fmt.Errorf("parse issues: %w", err)
		}
		out = append(out, batch...)
		if len(batch) < 100 {
			break
		}
	}
	return out, nil
}

// UploadSARIF uploads a SARIF file to GitHub code scanning. The SARIF payload
// is gzip-compressed and base64-encoded as the API requires.
func (c *Client) UploadSARIF(ctx context.Context, owner, repo, commitSHA, ref string, sarif []byte) (SARIFUploadResponse, error) {
	var gz bytes.Buffer
	zw := gzip.NewWriter(&gz)
	if _, err := zw.Write(sarif); err != nil {
		return SARIFUploadResponse{}, fmt.Errorf("compress SARIF: %w", err)
	}
	if err := zw.Close(); err != nil {
		return SARIFUploadResponse{}, fmt.Errorf("compress SARIF: %w", err)
	}
	if c.Token == "" {
		return SARIFUploadResponse{}, fmt.Errorf("GitHub token is required to upload SARIF")
	}
	payload := map[string]string{
		"commit_sha": commitSHA,
		"sarif":      base64.StdEncoding.EncodeToString(gz.Bytes()),
		"tool_name":  "Souq Guard",
	}
	if ref != "" {
		payload["ref"] = ref
	}
	path := fmt.Sprintf("/repos/%s/%s/code-scanning/sarifs", url.PathEscape(owner), url.PathEscape(repo))
	body, _, err := c.do(ctx, http.MethodPost, path, payload)
	if err != nil {
		return SARIFUploadResponse{}, err
	}
	var resp SARIFUploadResponse
	if err := json.Unmarshal(body, &resp); err != nil {
		return SARIFUploadResponse{}, fmt.Errorf("parse SARIF upload response: %w", err)
	}
	return resp, nil
}

// GitCommit is the subset of a git commit needed to build a new tree.
type GitCommit struct {
	SHA  string `json:"sha"`
	Tree struct {
		SHA string `json:"sha"`
	} `json:"tree"`
}

// TreeEntry is one entry in a git tree update.
type TreeEntry struct {
	Path string `json:"path"`
	Mode string `json:"mode"`
	Type string `json:"type"`
	SHA  string `json:"sha"`
}

type treeRequest struct {
	BaseTree string      `json:"base_tree,omitempty"`
	Tree     []TreeEntry `json:"tree"`
}

type refUpdate struct {
	SHA   string `json:"sha"`
	Force bool   `json:"force"`
}

// GetCommit returns the tree SHA of a commit.
func (c *Client) GetCommit(ctx context.Context, owner, repo, sha string) (GitCommit, error) {
	var out GitCommit
	path := fmt.Sprintf("/repos/%s/%s/git/commits/%s", url.PathEscape(owner), url.PathEscape(repo), url.PathEscape(sha))
	body, _, err := c.do(ctx, http.MethodGet, path, nil)
	if err != nil {
		return out, err
	}
	if err := json.Unmarshal(body, &out); err != nil {
		return out, fmt.Errorf("parse commit: %w", err)
	}
	return out, nil
}

// CreateBlob stores file content and returns its blob SHA.
func (c *Client) CreateBlob(ctx context.Context, owner, repo string, content []byte) (string, error) {
	path := fmt.Sprintf("/repos/%s/%s/git/blobs", url.PathEscape(owner), url.PathEscape(repo))
	payload := map[string]string{
		"content":  base64.StdEncoding.EncodeToString(content),
		"encoding": "base64",
	}
	body, _, err := c.do(ctx, http.MethodPost, path, payload)
	if err != nil {
		return "", err
	}
	var out struct {
		SHA string `json:"sha"`
	}
	if err := json.Unmarshal(body, &out); err != nil {
		return "", fmt.Errorf("parse blob: %w", err)
	}
	return out.SHA, nil
}

// CreateTree creates a tree on top of baseTree and returns its SHA.
func (c *Client) CreateTree(ctx context.Context, owner, repo, baseTree string, entries []TreeEntry) (string, error) {
	path := fmt.Sprintf("/repos/%s/%s/git/trees", url.PathEscape(owner), url.PathEscape(repo))
	body, _, err := c.do(ctx, http.MethodPost, path, treeRequest{BaseTree: baseTree, Tree: entries})
	if err != nil {
		return "", err
	}
	var out struct {
		SHA string `json:"sha"`
	}
	if err := json.Unmarshal(body, &out); err != nil {
		return "", fmt.Errorf("parse tree: %w", err)
	}
	return out.SHA, nil
}

// CreateCommit creates a commit and returns its SHA.
func (c *Client) CreateCommit(ctx context.Context, owner, repo, message, tree string, parents []string) (string, error) {
	path := fmt.Sprintf("/repos/%s/%s/git/commits", url.PathEscape(owner), url.PathEscape(repo))
	payload := map[string]any{"message": message, "tree": tree, "parents": parents}
	body, _, err := c.do(ctx, http.MethodPost, path, payload)
	if err != nil {
		return "", err
	}
	var out struct {
		SHA string `json:"sha"`
	}
	if err := json.Unmarshal(body, &out); err != nil {
		return "", fmt.Errorf("parse commit: %w", err)
	}
	return out.SHA, nil
}

// UpdateRef moves a branch ref to a new commit without forcing.
func (c *Client) UpdateRef(ctx context.Context, owner, repo, branch, sha string) error {
	segments := strings.Split(strings.Trim(branch, "/"), "/")
	escaped := make([]string, 0, len(segments))
	for _, segment := range segments {
		escaped = append(escaped, url.PathEscape(segment))
	}
	path := fmt.Sprintf("/repos/%s/%s/git/refs/heads/%s", url.PathEscape(owner), url.PathEscape(repo), strings.Join(escaped, "/"))
	_, _, err := c.do(ctx, http.MethodPatch, path, refUpdate{SHA: sha, Force: false})
	return err
}

func (c *Client) do(ctx context.Context, method, path string, payload any) ([]byte, http.Header, error) {
	var reader io.Reader
	if payload != nil {
		data, err := json.Marshal(payload)
		if err != nil {
			return nil, nil, err
		}
		reader = bytes.NewReader(data)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.BaseURL+path, reader)
	if err != nil {
		return nil, nil, err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	req.Header.Set("User-Agent", "souqguard")
	if payload != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if c.Token != "" {
		req.Header.Set("Authorization", "Bearer "+c.Token)
	}
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return nil, nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return nil, nil, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		msg := strings.TrimSpace(string(body))
		var parsed struct {
			Message string `json:"message"`
		}
		if json.Unmarshal(body, &parsed) == nil && parsed.Message != "" {
			msg = parsed.Message
		}
		if len(msg) > 300 {
			msg = msg[:300] + "..."
		}
		return nil, resp.Header, &APIError{StatusCode: resp.StatusCode, Message: msg}
	}
	return body, resp.Header, nil
}
