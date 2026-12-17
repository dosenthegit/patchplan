// Patchplan TUF client and offline repository tools.
package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/theupdateframework/go-tuf/v2/metadata"
	"github.com/theupdateframework/go-tuf/v2/metadata/config"
	"github.com/theupdateframework/go-tuf/v2/metadata/updater"
)

const maxPacket = 48 * 1024 * 1024

var profileRE = regexp.MustCompile("^[A-Za-z0-9_-]{1,48}$")
var versionRE = regexp.MustCompile("^[0-9]{1,6}(\\.[0-9]{1,6}){2}$")
var nameRE = regexp.MustCompile("^[A-Za-z0-9][A-Za-z0-9._-]{0,100}$")
var hashRE = regexp.MustCompile("^[a-f0-9]{64}$")

func targetOK(t string) bool { return t == "linux-amd64" || t == "linux-arm64" || t == "windows-amd64" }
func digest(b []byte) string { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }
func readLimit(p string, n int64) ([]byte, error) {
	f, e := os.Open(p)
	if e != nil {
		return nil, e
	}
	defer f.Close()
	i, e := f.Stat()
	if e != nil || !i.Mode().IsRegular() || i.Size() > n {
		return nil, errors.New("invalid or oversized file")
	}
	b, e := io.ReadAll(io.LimitReader(f, n+1))
	if int64(len(b)) > n {
		return nil, errors.New("oversized file")
	}
	return b, e
}
func readJSON(p string, v any, n int64) error {
	b, e := readLimit(p, n)
	if e != nil {
		return e
	}
	return json.Unmarshal(b, v)
}
func fail(e error) { fmt.Fprintln(os.Stderr, "Patchplan TUF:", e); os.Exit(1) }
func atomic(path string, b []byte, mode os.FileMode) error {
	f, e := os.CreateTemp(filepath.Dir(path), ".tuf-")
	if e != nil {
		return e
	}
	name := f.Name()
	defer os.Remove(name)
	if e = f.Chmod(mode); e == nil {
		_, e = f.Write(b)
	}
	if e == nil {
		e = f.Sync()
	}
	ce := f.Close()
	if e == nil {
		e = ce
	}
	if e != nil {
		return e
	}
	return replaceFile(name, path)
}

type Descriptor struct {
	Schema  string            `json:"schema"`
	Profile string            `json:"profile"`
	Target  string            `json:"target"`
	Version string            `json:"version"`
	Files   map[string]string `json:"files"`
}

func (d Descriptor) valid() bool {
	if d.Schema != "patchplan-tuf-release-v1" || !profileRE.MatchString(d.Profile) || !targetOK(d.Target) || !versionRE.MatchString(d.Version) || len(d.Files) == 0 || len(d.Files) > 40 {
		return false
	}
	seen := map[string]bool{}
	for n, h := range d.Files {
		lower := strings.ToLower(n)
		base := strings.SplitN(lower, ".", 2)[0]
		if seen[lower] || strings.HasSuffix(n, ".") || regexp.MustCompile(`^(con|prn|aux|nul|com[0-9]|lpt[0-9])$`).MatchString(base) {
			return false
		}
		seen[lower] = true
		if !nameRE.MatchString(n) || !hashRE.MatchString(h) || strings.Contains(n, "..") {
			return false
		}
	}
	return true
}

type Packet struct {
	Manifest  string            `json:"manifest"`
	Signature string            `json:"signature"`
	Files     map[string][]byte `json:"files"`
}

func packetDescriptor(p Packet) (Descriptor, error) {
	var d Descriptor
	if e := json.Unmarshal([]byte(p.Manifest), &d); e != nil {
		return d, e
	}
	if d.Schema != "patchplan-release-v1" {
		return d, errors.New("unexpected manifest")
	}
	d.Schema = "patchplan-tuf-release-v1"
	if !d.valid() || len(p.Files) != len(d.Files) {
		return d, errors.New("invalid packet")
	}
	for n, h := range d.Files {
		if b, ok := p.Files[n]; !ok || len(b) == 0 || digest(b) != h {
			return d, errors.New("packet digest mismatch")
		}
	}
	return d, nil
}

type Policy struct {
	Profile, Target, URL, Root, State string
	Strict                            bool
}

func checkPolicy(p Policy) error {
	if !profileRE.MatchString(p.Profile) || !targetOK(p.Target) || !filepath.IsAbs(p.Root) || !filepath.IsAbs(p.State) {
		return errors.New("invalid local trust configuration")
	}
	u, e := url.Parse(p.URL)
	if e != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return errors.New("TUF HTTPS URL required")
	}
	if e = protectedTrust(p.Root); e != nil {
		return e
	}
	return nil
}
func rootRules(r *metadata.Metadata[metadata.RootType], strict bool) error {
	if !r.Signed.ConsistentSnapshot {
		return errors.New("consistent snapshots required")
	}
	seen := map[string]bool{}
	for _, role := range []string{"root", "targets", "snapshot", "timestamp"} {
		x := r.Signed.Roles[role]
		if x == nil || x.Threshold < 1 || int(x.Threshold) > len(x.KeyIDs) {
			return errors.New("invalid threshold")
		}
		if strict && (role == "root" || role == "targets") && x.Threshold < 2 {
			return errors.New("strict requires two root and targets keys")
		}
		for _, k := range x.KeyIDs {
			if seen[k] || r.Signed.Keys[k] == nil {
				return errors.New("TUF keys must be separate by role")
			}
			seen[k] = true
		}
	}
	return nil
}
func fetchDescriptor(p Policy, ctx context.Context) (Descriptor, error) {
	var d Descriptor
	if e := checkPolicy(p); e != nil {
		return d, e
	}
	if e := adjustState(&p); e != nil {
		return d, e
	}
	if e := stateDir(p.State); e != nil {
		return d, e
	}
	release, e := lock(p.State)
	if e != nil {
		return d, e
	}
	defer release()
	root, e := readLimit(p.Root, 512000)
	if e != nil {
		return d, e
	}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.Proxy = nil
	client := &http.Client{Transport: transport, Timeout: 45 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return errors.New("TUF redirects prohibited") }}
	return refreshDescriptor(p, ctx, root, client, protected)
}
func refreshDescriptor(p Policy, ctx context.Context, root []byte, client *http.Client, check func(string, bool) error) (Descriptor, error) {
	var d Descriptor
	original, e := metadata.Root().FromBytes(root)
	if e != nil {
		return d, e
	}
	if e = rootRules(original, p.Strict); e != nil {
		return d, e
	}
	if e = original.VerifyDelegate("root", original); e != nil {
		return d, e
	}
	cfg, e := config.New(strings.TrimRight(p.URL, "/")+"/metadata", root)
	if e != nil {
		return d, e
	}
	cfg.RemoteTargetsURL = strings.TrimRight(p.URL, "/") + "/targets"
	cfg.LocalMetadataDir = filepath.Join(p.State, "metadata")
	cfg.LocalTargetsDir = filepath.Join(p.State, "targets")
	cfg.MetadataStore = metadataStore{dir: cfg.LocalMetadataDir, strict: p.Strict, check: check}
	// The upstream updater retains accepted metadata versions on disk.
	// An existing state directory cannot be redirected to another profile.
	binding := []byte(p.Profile + "\n" + p.Target + "\n" + p.URL + "\n" + digest(root))
	bindPath := filepath.Join(p.State, "binding")
	old, e := readLimit(bindPath, 4096)
	if errors.Is(e, os.ErrNotExist) {
		if _, e = os.Stat(cfg.LocalMetadataDir); !errors.Is(e, os.ErrNotExist) {
			return d, errors.New("unbound existing metadata cache")
		}
		if e = atomic(bindPath, binding, 0600); e != nil {
			return d, e
		}
	} else if e != nil || string(old) != string(binding) {
		return d, errors.New("TUF trust changed; preserve state and use signed root rotation")
	}
	if e = os.MkdirAll(cfg.LocalMetadataDir, 0700); e != nil {
		return d, e
	}
	if e = check(cfg.LocalMetadataDir, true); e != nil {
		return d, e
	}
	if e = cfg.SetDefaultFetcherHTTPClient(client); e != nil {
		return d, e
	}
	u, e := updater.NewContext(ctx, cfg)
	if e != nil {
		return d, e
	}
	if e = u.RefreshContext(ctx); e != nil {
		return d, e
	}
	accepted, e := metadata.Root().FromFile(filepath.Join(cfg.LocalMetadataDir, "root.json"))
	if e != nil {
		return d, e
	}
	if e = rootRules(accepted, p.Strict); e != nil {
		return d, e
	}
	info, e := u.GetTargetInfoContext(ctx, p.Target+".json")
	if e != nil {
		return d, e
	}
	if info.Length <= 0 || info.Length > 32768 || len(info.Hashes["sha256"]) != 32 {
		return d, errors.New("invalid target descriptor length or SHA-256")
	}
	_, raw, e := u.DownloadTargetContext(ctx, info, filepath.Join(cfg.LocalTargetsDir, "verified.json"), "")
	if e != nil {
		return d, e
	}
	if e = json.Unmarshal(raw, &d); e != nil {
		return d, e
	}
	if !d.valid() || d.Profile != p.Profile || d.Target != p.Target {
		return d, errors.New("wrong TUF release scope")
	}
	return d, nil
}
func matches(d Descriptor, version string, files map[string]string, all bool) error {
	if d.Version != version || len(files) == 0 || all && len(files) != len(d.Files) {
		return errors.New("release version or file set not authorized")
	}
	for n, h := range files {
		if !hashRE.MatchString(h) || d.Files[n] != h {
			return fmt.Errorf("TUF rejected artifact %s", n)
		}
	}
	return nil
}
func loadPolicy(path string) (Policy, error) {
	var p Policy
	if e := protectedTrust(path); e != nil {
		return p, e
	}
	e := readJSON(path, &p, 16384)
	return p, e
}
func clientCommand(args []string) error {
	if len(args) < 2 {
		return errors.New("use verify POLICY VERSION NAME=SHA256... or unpack POLICY PACKET NEW_DIRECTORY")
	}
	op := args[0]
	p, e := loadPolicy(args[1])
	if e != nil {
		return e
	}
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	d, e := fetchDescriptor(p, ctx)
	if e != nil {
		return e
	}
	if op == "status" {
		fmt.Printf("%s %s %s\n", d.Profile, d.Target, d.Version)
		return nil
	}
	if op == "verify" && len(args) >= 4 {
		files := map[string]string{}
		for _, s := range args[3:] {
			n, h, ok := strings.Cut(s, "=")
			if !ok || files[n] != "" {
				return errors.New("invalid file digest")
			}
			files[n] = strings.ToLower(h)
		}
		return matches(d, args[2], files, false)
	}
	if (op == "stage" && len(args)==5) || (op == "unpack" && len(args)==4) {
		var pkt Packet
		if e = readJSON(args[2], &pkt, maxPacket); e != nil {
			return e
		}
		candidate, e := packetDescriptor(pkt)
		if e != nil {
			return e
		}
		if candidate.Profile != p.Profile || candidate.Target != p.Target {
			return errors.New("bundle scope mismatch")
		}
		if e = matches(d, candidate.Version, candidate.Files, true); e != nil {
			return e
		}
		if op=="stage" {return stage(p,pkt,candidate,args[3],args[4])}
        if e = os.Mkdir(args[3], 0700); e != nil {
			return e
		}
		for n, b := range pkt.Files {
			if e = os.WriteFile(filepath.Join(args[3], n), b, 0600); e != nil {
				return e
			}
		}
		return nil
	}
	return errors.New("invalid client action")
}
func main() {
	if len(os.Args) < 2 {
		fail(errors.New("verify, unpack, status or repo"))
	}
	var e error
	if os.Args[1]=="official" { e=officialCommand(os.Args[2:]) } else if os.Args[1]=="refresh" { e=refresh(os.Args[2:]) } else if os.Args[1] == "repo" {
		e = repoCommand(os.Args[2:])
	} else {
		e = clientCommand(os.Args[1:])
	}
	if e != nil {
		fail(e)
	}
}

type metadataStore struct {
	dir    string
	strict bool
	check  func(string, bool) error
}

func (s metadataStore) path(role string) (string, error) {
	switch role {
	case "root", "targets", "snapshot", "timestamp":
		return filepath.Join(s.dir, role+".json"), nil
	}
	return "", errors.New("only top-level TUF roles supported")
}
func (s metadataStore) Load(ctx context.Context, role string) ([]byte, error) {
	p, e := s.path(role)
	if e != nil {
		return nil, e
	}
	if e = s.check(p, false); e != nil {
		return nil, e
	}
	return readLimit(p, 2<<20)
}
func (s metadataStore) Persist(ctx context.Context, role string, data []byte) error {
	p, e := s.path(role)
	if e != nil {
		return e
	}
	if role == "root" {
		r, e := metadata.Root().FromBytes(data)
		if e != nil {
			return e
		}
		if e = rootRules(r, s.strict); e != nil {
			return e
		}
	}
	return atomic(p, data, 0600)
}
