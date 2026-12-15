// Command ctf is a command-line client for the nc3ctf.dk CTFd instance.
//
// Usage:
//
//	ctf whoami
//	ctf scoreboard
//	ctf challenges
//	ctf challenge <id>
//	ctf files [<id>]       # download attachments to challenges/<name>/raw/
//	ctf instance <id> [create|extend|terminate]
//	ctf hints <id>
//	ctf submit <id> <flag>
//	ctf api <path>          # raw GET against /api/v1
//
// Credentials come from the environment or a .env file in the working
// directory (CTF_BASE_URL, CTF_SESSION).
package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"unicode"
)

type client struct {
	base   string
	cookie *http.Cookie
	http   *http.Client
}

// loadEnv reads KEY=VALUE pairs from .env into the environment without
// overriding values already set, so shell exports still win.
func loadEnv(path string) {
	f, err := os.Open(path)
	if err != nil {
		return
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		k, v = strings.TrimSpace(k), strings.Trim(strings.TrimSpace(v), `"'`)
		if _, set := os.LookupEnv(k); !set {
			os.Setenv(k, v)
		}
	}
}

func newClient() *client {
	loadEnv(".env")
	base := os.Getenv("CTF_BASE_URL")
	if base == "" {
		base = "https://nc3ctf.dk"
	}
	return &client{
		base:   strings.TrimRight(base, "/"),
		cookie: &http.Cookie{Name: "session", Value: os.Getenv("CTF_SESSION"), Path: "/"},
		http:   http.DefaultClient,
	}
}

func (c *client) do(method, path string, body io.Reader, contentType string) (*http.Response, error) {
	req, err := http.NewRequest(method, c.base+path, body)
	if err != nil {
		return nil, err
	}
	req.AddCookie(c.cookie)
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	req.Header.Set("Accept", "application/json")
	return c.http.Do(req)
}

// getJSON fetches an API path and decodes the "data" field.
func (c *client) getJSON(path string) (json.RawMessage, error) {
	resp, err := c.do("GET", path, nil, "")
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	if resp.StatusCode >= 300 {
		return nil, fmt.Errorf("%s -> %s: %s", path, resp.Status, truncate(raw))
	}
	var envelope struct {
		Success bool            `json:"success"`
		Data    json.RawMessage `json:"data"`
		Errs    json.RawMessage `json:"errors"`
	}
	if err := json.Unmarshal(raw, &envelope); err != nil {
		return nil, fmt.Errorf("%s: decode: %w: %s", path, err, truncate(raw))
	}
	if len(envelope.Errs) > 0 && !envelope.Success {
		return nil, fmt.Errorf("%s: %s", path, envelope.Errs)
	}
	return envelope.Data, nil
}

// csrfNonce scrapes the nonce CTFd expects on the CSRF-Token header.
func (c *client) csrfNonce() (string, error) {
	resp, err := c.do("GET", "/", nil, "")
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	m := regexp.MustCompile(`csrfNonce['"]?\s*[:=]\s*['"]([0-9a-f]+)`).FindSubmatch(raw)
	if m == nil {
		return "", fmt.Errorf("csrf nonce not found in /")
	}
	return string(m[1]), nil
}

func truncate(b []byte) string {
	s := strings.TrimSpace(string(b))
	if len(s) > 300 {
		return s[:300] + "..."
	}
	return s
}

// dump prints raw API JSON with indentation, falling back to the literal
// text when the payload is not valid JSON.
func dump(raw json.RawMessage) {
	var buf bytes.Buffer
	if err := json.Indent(&buf, raw, "", "  "); err != nil {
		os.Stdout.Write(raw)
		os.Stdout.WriteString("\n")
		return
	}
	buf.WriteString("\n")
	os.Stdout.Write(buf.Bytes())
}

func argID(args []string) (string, error) {
	if len(args) < 1 {
		return "", fmt.Errorf("missing challenge id")
	}
	return args[0], nil
}

// safeName turns a challenge name into a usable directory name.
func safeName(name string) string {
	var b strings.Builder
	prevDash := false
	for _, r := range strings.TrimSpace(name) {
		switch {
		case unicode.IsLetter(r) || unicode.IsDigit(r):
			b.WriteRune(r)
			prevDash = false
		case r == ' ' || r == '-' || r == '_' || r == '.':
			if !prevDash && b.Len() > 0 {
				b.WriteRune('_')
				prevDash = true
			}
		}
	}
	if b.Len() == 0 {
		return "challenge"
	}
	return b.String()
}

// challengeFile is one attachment. CTFd returns either an object with a type
// and a url, or a bare URL string, depending on how the file was added.
type challengeFile struct {
	Type string
	URL  string
}

func (f *challengeFile) UnmarshalJSON(b []byte) error {
	var s string
	if err := json.Unmarshal(b, &s); err == nil {
		f.Type = "file"
		f.URL = s
		return nil
	}
	var obj struct {
		Type string `json:"type"`
		URL  string `json:"url"`
	}
	if err := json.Unmarshal(b, &obj); err != nil {
		return err
	}
	f.Type = obj.Type
	f.URL = obj.URL
	return nil
}

// files downloads a challenge's attachment files into challenges/<name>/raw/
// and keeps the raw API JSON alongside them for offline reference.
func (c *client) files(id string) error {
	data, err := c.getJSON("/api/v1/challenges/" + id)
	if err != nil {
		return err
	}
	var ch struct {
		ID    int             `json:"id"`
		Name  string          `json:"name"`
		Files []challengeFile `json:"files"`
	}
	if err := json.Unmarshal(data, &ch); err != nil {
		return err
	}
	dir := filepath.Join("challenges", safeName(ch.Name))
	raw := filepath.Join(dir, "raw")
	if err := os.MkdirAll(raw, 0o755); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(dir, "challenge.json"), data, 0o644); err != nil {
		return err
	}
	if len(ch.Files) == 0 {
		fmt.Printf("%s: no files\n", ch.Name)
		return nil
	}
	for _, f := range ch.Files {
		// Challenge files are served from /files/; attachment URLs may be
		// absolute or relative to the instance root.
		target := f.URL
		if !strings.HasPrefix(target, "http") {
			target = c.base + "/" + strings.TrimPrefix(target, "/")
		}
		u, err := url.Parse(target)
		if err != nil {
			return err
		}
		resp, err := c.do("GET", u.Path, nil, "")
		if err != nil {
			return err
		}
		name := filepath.Base(u.Path)
		if name == "." || name == "/" || name == "" {
			name = "download"
		}
		out := filepath.Join(raw, name)
		fh, err := os.Create(out)
		if err != nil {
			resp.Body.Close()
			return err
		}
		n, _ := io.Copy(fh, resp.Body)
		fh.Close()
		resp.Body.Close()
		fmt.Printf("%s -> %s (%d bytes)\n", f.Type, out, n)
	}
	return nil
}

// allFiles downloads files for every challenge in the current list.
func (c *client) allFiles() error {
	data, err := c.getJSON("/api/v1/challenges")
	if err != nil {
		return err
	}
	var list []struct {
		ID   int    `json:"id"`
		Name string `json:"name"`
	}
	if err := json.Unmarshal(data, &list); err != nil {
		return err
	}
	for _, ch := range list {
		fmt.Printf("== %d %s\n", ch.ID, ch.Name)
		if err := c.files(strconv.Itoa(ch.ID)); err != nil {
			fmt.Fprintf(os.Stderr, "warning: %s: %v\n", ch.Name, err)
		}
	}
	return nil
}

func (c *client) submit(id, flag string) error {
	nonce, err := c.csrfNonce()
	if err != nil {
		return err
	}
	chID, err := strconv.Atoi(id)
	if err != nil {
		return fmt.Errorf("challenge id must be numeric: %w", err)
	}
	payload, _ := json.Marshal(map[string]any{"challenge_id": chID, "submission": flag})
	// CTFd 3.x scores attempts through this endpoint; POST /api/v1/submissions
	// answers 403 there.
	req, err := http.NewRequest("POST", c.base+"/api/v1/challenges/attempt", strings.NewReader(string(payload)))
	if err != nil {
		return err
	}
	req.AddCookie(c.cookie)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("CSRF-Token", nonce)
	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	fmt.Printf("status %d\n%s\n", resp.StatusCode, truncate(raw))
	return nil
}

// flightPlan reads the challenge's Flight Ops plan name, which is the key the
// instance API is addressed by.
func (c *client) flightPlan(id string) (string, error) {
	d, err := c.getJSON("/api/v1/challenges/" + id)
	if err != nil {
		return "", err
	}
	var ch struct {
		TemplateName string `json:"template_name"`
		Name         string `json:"name"`
	}
	if err := json.Unmarshal(d, &ch); err != nil {
		return "", err
	}
	if ch.TemplateName == "" {
		return "", fmt.Errorf("challenge %s (%s) has no Flight Ops plan", id, ch.Name)
	}
	return ch.TemplateName, nil
}

// instance drives the Flight Ops plugin, which owns per-team challenge
// instances: GET reads status and connection strings, POST starts, extends or
// terminates the team's instance.
func (c *client) instance(id, action string) error {
	plan, err := c.flightPlan(id)
	if err != nil {
		return err
	}
	path := "/api/flight_ops/" + url.PathEscape(plan)
	method := "GET"
	var body io.Reader
	if action != "" {
		method = "POST"
		payload, _ := json.Marshal(map[string]string{"action": action})
		body = strings.NewReader(string(payload))
	}
	resp, err := c.do(method, path, body, "application/json")
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	fmt.Printf("status %d\n%s\n", resp.StatusCode, truncate(raw))
	return nil
}

// solveEntry is one row of /api/v1/challenges/<id>/solves, oldest first.
type solveEntry struct {
	AccountID  int    `json:"account_id"`
	Name       string `json:"name"`
	Date       string `json:"date"`
	AccountURL string `json:"account_url"`
}

// ourPlace is where we landed on one challenge.
type ourPlace struct {
	ID       int
	Name     string
	Category string
	Place    int
	Of       int
	Date     string
}

// bloods fetches the solve order of every challenge and reports which ones we
// took first. The order is the only place CTFd exposes a first blood: the
// challenge record itself carries no ordering.
func (c *client) bloods() error {
	d, err := c.getJSON("/api/v1/challenges")
	if err != nil {
		return err
	}
	var list []struct {
		ID       int    `json:"id"`
		Name     string `json:"name"`
		Category string `json:"category"`
		Value    int    `json:"value"`
		Solved   bool   `json:"solved_by_me"`
	}
	if err := json.Unmarshal(d, &list); err != nil {
		return err
	}

	team := teamID(c)
	var firsts []ourPlace
	var rest []ourPlace
	total := 0
	for _, ch := range list {
		id := strconv.Itoa(ch.ID)
		raw, err := c.getJSON("/api/v1/challenges/" + id + "/solves")
		if err != nil {
			return fmt.Errorf("challenge %s: %w", id, err)
		}
		var order []solveEntry
		if err := json.Unmarshal(raw, &order); err != nil {
			return fmt.Errorf("challenge %s: %w", id, err)
		}
		total += len(order)
		for i, s := range order {
			if s.AccountID != team {
				continue
			}
			p := ourPlace{ID: ch.ID, Name: ch.Name, Category: ch.Category,
				Place: i + 1, Of: len(order), Date: s.Date}
			if i == 0 {
				firsts = append(firsts, p)
			} else {
				rest = append(rest, p)
			}
			break
		}
	}

	fmt.Printf("first bloods: %d of %d challenges, %d solves across the field\n\n",
		len(firsts), len(list), total)
	for _, p := range firsts {
		fmt.Printf("  #%d %-44s %-18s %s (%d teams solved it)\n",
			p.ID, p.Name, p.Category, p.Date[:16]+"Z", p.Of)
	}
	fmt.Printf("\nother solves, with our place on each:\n")
	for _, p := range rest {
		fmt.Printf("  #%d %-44s place %d of %d  %s\n",
			p.ID, p.Name, p.Place, p.Of, p.Date[:16]+"Z")
	}
	return nil
}

// teamID resolves our team once per run, since every challenge solve list is
// matched against it.
func teamID(c *client) int {
	d, err := c.getJSON("/api/v1/users/me")
	if err != nil {
		return 0
	}
	var me struct {
		TeamID *int `json:"team_id"`
	}
	if err := json.Unmarshal(d, &me); err != nil || me.TeamID == nil {
		return 0
	}
	return *me.TeamID
}

func run() error {
	c := newClient()
	args := os.Args[1:]
	if len(args) == 0 {
		return fmt.Errorf("usage: ctf <whoami|scoreboard|challenges|challenge|files|hints|submit|bloods|api>")
	}
	cmd, rest := args[0], args[1:]
	switch cmd {
	case "whoami":
		d, err := c.getJSON("/api/v1/users/me")
		if err != nil {
			return err
		}
		dump(d)
		return nil
	case "scoreboard":
		d, err := c.getJSON("/api/v1/scoreboard")
		if err != nil {
			return err
		}
		dump(d)
		return nil
	case "challenges":
		d, err := c.getJSON("/api/v1/challenges")
		if err != nil {
			return err
		}
		var list []struct {
			ID       int    `json:"id"`
			Name     string `json:"name"`
			Value    int    `json:"value"`
			Category string `json:"category"`
			Type     string `json:"type"`
			Solved   bool   `json:"solved"`
			Tags     []struct {
				Value string `json:"value"`
			} `json:"tags"`
		}
		if err := json.Unmarshal(d, &list); err != nil {
			return err
		}
		for _, ch := range list {
			tags := make([]string, 0, len(ch.Tags))
			for _, t := range ch.Tags {
				tags = append(tags, t.Value)
			}
			mark := " "
			if ch.Solved {
				mark = "*"
			}
			fmt.Printf("%s %4d  %6d  %-18s %-28s %s\n", mark, ch.ID, ch.Value, ch.Category, ch.Name, strings.Join(tags, ","))
		}
		return nil
	case "challenge":
		id, err := argID(rest)
		if err != nil {
			return err
		}
		d, err := c.getJSON("/api/v1/challenges/" + id)
		if err != nil {
			return err
		}
		dump(d)
		return nil
	case "files":
		if len(rest) < 1 {
			return c.allFiles()
		}
		return c.files(rest[0])
	case "instance":
		if len(rest) < 1 {
			return fmt.Errorf("usage: ctf instance <id> [create|extend|terminate]")
		}
		action := ""
		if len(rest) > 1 {
			action = rest[1]
		}
		return c.instance(rest[0], action)
	case "hints":
		id, err := argID(rest)
		if err != nil {
			return err
		}
		d, err := c.getJSON("/api/v1/hints?challenge_id=" + id)
		if err != nil {
			return err
		}
		dump(d)
		return nil
	case "submit":
		if len(rest) < 2 {
			return fmt.Errorf("usage: ctf submit <id> <flag>")
		}
		return c.submit(rest[0], rest[1])
	case "bloods":
		return c.bloods()
	case "api":
		if len(rest) < 1 {
			return fmt.Errorf("usage: ctf api <path>")
		}
		d, err := c.getJSON(rest[0])
		if err != nil {
			return err
		}
		dump(d)
		return nil
	default:
		return fmt.Errorf("unknown command %q", cmd)
	}
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}
