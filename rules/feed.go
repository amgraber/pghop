package rules

import (
	"context"
	"crypto/ed25519"
	_ "embed"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
)

// FeedURL is where the latest published rules live. The path carries the format version,
// so a format change gets a new path and never breaks an installed pghop.
const FeedURL = "https://raw.githubusercontent.com/amgraber/pghop/feed/v1/rules.json"

// feedKey is the public key that published rules must be signed with. It is empty until
// the maintainer sets up publishing.
//
//go:embed feed.pub
var feedKey string

const maxFeed = 10 << 20

// Bundle is every rules file in one signed document.
type Bundle struct {
	Format    int               `json:"format"`
	Published time.Time         `json:"published"`
	Files     map[string]string `json:"files"`
}

// Sign packs files into a bundle and returns it with its base64 signature.
func Sign(files map[string][]byte, now time.Time, key ed25519.PrivateKey) (body []byte, sig string, err error) {
	b := Bundle{Format: 1, Published: now.UTC().Truncate(time.Second), Files: map[string]string{}}
	for name, f := range files {
		if !strings.HasPrefix(name, "_") {
			b.Files[name] = string(f)
		}
	}
	if body, err = json.Marshal(b); err != nil {
		return nil, "", err
	}
	return body, base64.StdEncoding.EncodeToString(ed25519.Sign(key, body)), nil
}

// Verify checks the signature and unpacks the files.
func Verify(body []byte, sig, publicKey string) (map[string][]byte, error) {
	key, err := base64.StdEncoding.DecodeString(strings.TrimSpace(publicKey))
	if err != nil || len(key) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("the rules public key is not valid")
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(sig))
	if err != nil || !ed25519.Verify(key, body, raw) {
		return nil, fmt.Errorf("the rules signature does not match; refusing to use them")
	}
	var b Bundle
	if err := json.Unmarshal(body, &b); err != nil {
		return nil, err
	}
	if b.Format != 1 {
		return nil, fmt.Errorf("the rules need a newer pghop")
	}
	out := map[string][]byte{}
	for name, f := range b.Files {
		out[name] = []byte(f)
	}
	return out, nil
}

type feed struct {
	url, key string
	client   *http.Client
}

func openFeed(raw string) (Store, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("bad rules URL")
	}
	if ip := net.ParseIP(u.Hostname()); u.Scheme != "https" && (ip == nil || !ip.IsLoopback()) {
		return nil, fmt.Errorf("rules must be fetched over https")
	}
	key := os.Getenv("PGHOP_RULES_KEY")
	if key == "" {
		key = strings.TrimSpace(feedKey)
	}
	if key == "" {
		return nil, fmt.Errorf("this pghop has no key to verify published rules; set PGHOP_RULES_KEY or use the built-in rules")
	}
	return &feed{url: raw, key: key, client: &http.Client{Timeout: 30 * time.Second}}, nil
}

func (f *feed) Load(ctx context.Context) (map[string][]byte, error) {
	body, err := f.get(ctx, f.url)
	if err != nil {
		return nil, err
	}
	sig, err := f.get(ctx, f.url+".sig")
	if err != nil {
		return nil, err
	}
	return Verify(body, string(sig), f.key)
}

func (f *feed) get(ctx context.Context, u string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	res, err := f.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("fetch rules: %w", err)
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("fetch rules: %s returned %s", u, res.Status)
	}
	b, err := io.ReadAll(io.LimitReader(res.Body, maxFeed+1))
	if err == nil && len(b) > maxFeed {
		err = fmt.Errorf("fetch rules: response is too large")
	}
	return b, err
}

func (*feed) Save(context.Context, map[string][]byte) error {
	return fmt.Errorf("published rules are read-only")
}
func (*feed) Close() error { return nil }
