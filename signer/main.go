// Patchplan Signer is an outbound-only supervisor. Only local configuration
// can select executable paths, trust material and reference files.
package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"time"
)

type Config struct {
	Root, Node, Profile, Policy, Sign, Attest, PowerShell, Provider, Thumbprint, Timestamp string
	TUFVerifier, TUFOutbox                                                                 string
	References                                                                             map[string]string
	Interval                                                                               int
}
type Request struct {
	ID, Profile, Version, Target, Commit, ImageDigest string
	Issued, Expires                                   int64
	Files                                             map[string]string
}

var hex64 = regexp.MustCompile("^[0-9a-f]{64}$")

func valid(c Config, r, ref Request, now int64) bool {
	if !hex64.MatchString(r.ID) || r.Profile != c.Profile || r.Profile != ref.Profile || r.Version != ref.Version || r.Target != ref.Target || r.Commit == "" || r.Commit != ref.Commit || !hex64.MatchString(r.ImageDigest) || r.ImageDigest != ref.ImageDigest || r.Expires <= now || r.Issued > now+300 || r.Expires-r.Issued != 3600 || len(r.Files) == 0 || len(r.Files) != len(ref.Files) {
		return false
	}
	for k, h := range r.Files {
		if !hex64.MatchString(h) || ref.Files[k] != h {
			return false
		}
	}
	return true
}
func (c Config) check() error {
	if c.Interval < 60 || len(c.References) == 0 || c.Profile == "" || c.Profile != os.Getenv("SIGNING_PROFILE") {
		return errors.New("profile, interval >=60 and references required")
	}
	paths := []string{c.Root, c.Node, c.Policy, c.Sign}
	if (c.TUFVerifier == "") != (c.TUFOutbox == "") {
		return errors.New("configure both TUFVerifier and TUFOutbox")
	}
	if c.TUFVerifier != "" {
		paths = append(paths, c.TUFVerifier, c.TUFOutbox)
		info, e := os.Lstat(c.TUFOutbox)
		if e != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
			return errors.New("TUF outbox must be an existing dedicated directory")
		}
	}
	if c.Attest != "" {
		paths = append(paths, c.Attest)
	}
	for t, f := range c.References {
		switch t {
		case "linux-amd64", "linux-arm64":
		case "windows-amd64":
			if (c.Provider != "Store" && c.Provider != "Vault") || c.Thumbprint == "" || c.Timestamp == "" {
				return errors.New("missing Windows signing configuration")
			}
			paths = append(paths, c.PowerShell)
		default:
			return errors.New("unexpected platform")
		}
		paths = append(paths, f)
	}
	for _, p := range paths {
		if !filepath.IsAbs(p) {
			return errors.New("use absolute local paths")
		}
		if _, e := os.Stat(p); e != nil {
			return e
		}
	}
	return nil
}
func read(p string, v any) error {
	b, e := os.ReadFile(p)
	if e != nil {
		return e
	}
	return json.Unmarshal(b, v)
}
func (c Config) tool(ctx context.Context, output, exe string, args ...string) error {
	cmd := exec.CommandContext(ctx, exe, args...)
	cmd.Dir = c.Root
	if output != "" {
		f, e := os.OpenFile(output, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if e != nil {
			return e
		}
		defer f.Close()
		cmd.Stdout = f
	}
	if e := cmd.Run(); e != nil {
		return fmt.Errorf("local tool %s failed: %w", filepath.Base(exe), e)
	}
	return nil
}
func (c Config) process(ctx context.Context, r Request, dry bool) error {
	refPath, ok := c.References[r.Target]
	if !ok {
		return nil
	}
	var ref Request
	if read(refPath, &ref) != nil || !valid(c, r, ref, time.Now().Unix()) {
		return errors.New("request does not match local approved reference")
	}
	d, e := os.MkdirTemp("", "patchplan-release-")
	if e != nil {
		return e
	}
	defer os.RemoveAll(d)
	path := func(name string) string { return filepath.Join(d, name) }
	node := func(file, script string, args ...string) error {
		return c.tool(ctx, file, c.Node, append([]string{filepath.Join(c.Root, "scripts", script+".mjs")}, args...)...)
	}
	exp, dir, raw, draft, sig, pkt, env := path("export"), path("review"), path("manifest"), path("draft"), path("signature"), path("packet"), path("envelope")
	if e = node(exp, "release-api", "export", r.ID); e != nil {
		return e
	}
	var result struct{ Request Request }
	if read(exp, &result) != nil || result.Request.ID != r.ID || !valid(c, result.Request, ref, time.Now().Unix()) {
		return errors.New("export mismatch")
	}
	if e = node("", "release-evidence", "review", exp, refPath); e != nil {
		return e
	}
	if r.Target == "windows-amd64" {
		e = c.tool(ctx, "", c.PowerShell, "-NoProfile", "-NonInteractive", "-File", filepath.Join(c.Root, "deployment", "signing", "Sign-Windows.ps1"), "-ExportFile", exp, "-Reference", refPath, "-Directory", dir, "-Provider", c.Provider, "-Thumbprint", c.Thumbprint, "-Timestamp", c.Timestamp)
	} else {
		e = node("", "sign-release", "extract", exp, dir)
	}
	if e != nil {
		return e
	}
	if e = node(draft, "sign-release", "prepare", exp, dir, raw); e != nil {
		return e
	}
	if e = c.tool(ctx, "", c.Sign, raw, sig); e != nil {
		return e
	}
	if e = node(pkt, "sign-release", "attach", draft, sig, c.Policy); e != nil {
		return e
	}
	if !dry && c.TUFVerifier != "" {
		var packet struct{ Manifest string }
		if e = read(pkt, &packet); e != nil {
			return e
		}
		id := sha256.Sum256([]byte(packet.Manifest))
		destination := filepath.Join(c.TUFOutbox, r.Target+"-"+hex.EncodeToString(id[:])+".json")
		if e = c.tool(ctx, "", c.TUFVerifier, "repo", "descriptor", pkt, destination); e != nil {
			return e
		}
	}
	if c.Attest != "" {
		challenge, proof := path("challenge"), path("proof")
		if e = node(challenge, "release-evidence", "challenge", exp, refPath, pkt); e != nil {
			return e
		}
		if e = c.tool(ctx, "", c.Attest, challenge, pkt, proof); e != nil {
			return e
		}
		if e = node(env, "release-evidence", "assemble", exp, refPath, pkt, proof); e != nil {
			return e
		}
	} else {
		b, e := os.ReadFile(pkt)
		if e != nil {
			return e
		}
		b, e = json.Marshal(map[string]any{"packet": json.RawMessage(b), "requestId": r.ID})
		if e != nil {
			return e
		}
		if e = os.WriteFile(env, b, 0600); e != nil {
			return e
		}
	}
	op := "import"
	if dry {
		op = "validate"
	}
	if e = node(path("response"), "release-api", op, env); e != nil {
		return e
	}
	var packet struct{ Manifest string }
	var reply struct{ ID string }
	if read(pkt, &packet) != nil || read(path("response"), &reply) != nil {
		return errors.New("invalid result")
	}
	id := sha256.Sum256([]byte(packet.Manifest))
	if reply.ID != hex.EncodeToString(id[:]) {
		return errors.New("manifest mismatch")
	}
	log.Printf("%s %s %s", op, r.Target, reply.ID)
	return nil
}
func (c Config) poll(parent context.Context, dry bool) error {
	ctx, cancel := context.WithTimeout(parent, 15*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, c.Node, filepath.Join(c.Root, "scripts", "release-api.mjs"), "status")
	b, e := cmd.Output()
	if e != nil {
		return errors.New("gateway or signing status unavailable")
	}
	var s struct {
		Profile  string
		Paused   bool
		Requests []Request
	}
	if json.Unmarshal(b, &s) != nil || s.Profile != c.Profile {
		return errors.New("wrong signing profile")
	}
	if s.Paused {
		if dry {
			return errors.New("profile paused")
		}
		return nil
	}
	count := 0
	var failures []error
	for _, r := range s.Requests {
		if _, ok := c.References[r.Target]; ok {
			count++
		}
		if e = c.process(ctx, r, dry); e != nil {
			failures = append(failures, e)
		}
	}
	if dry && count == 0 {
		return errors.New("no matching requests to validate")
	}
	return errors.Join(failures...)
}
func main() {
	f := flag.String("config", "", "local signer JSON")
	once := flag.Bool("once", false, "one poll")
	dry := flag.Bool("validate", false, "test a real signature without import")
	flag.Parse()
	var c Config
	if e := read(*f, &c); e != nil {
		log.Fatal(e)
	}
	if e := c.check(); e != nil {
		log.Fatal(e)
	}
	if !*once && !*dry && service(c) {
		return
	}
	for {
		if e := c.poll(context.Background(), *dry); e != nil {
			if *once || *dry {
				log.Fatal(e)
			}
			log.Print(e)
		}
		if *once || *dry {
			return
		}
		time.Sleep(time.Duration(c.Interval) * time.Second)
	}
}
