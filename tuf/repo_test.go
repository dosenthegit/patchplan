package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/theupdateframework/go-tuf/v2/metadata"
)

func must(t *testing.T, e error) {
	t.Helper()
	if e != nil {
		t.Fatal(e)
	}
}
func TestTUFReleaseLifecycle(t *testing.T) {
	base := t.TempDir()
	repo := filepath.Join(base, "corp")
	drafts := filepath.Join(base, "drafts")
	source := filepath.Join(base, "descriptors")
	must(t, os.MkdirAll(drafts, 0700))
	must(t, os.MkdirAll(source, 0700))
	keys := map[string][]string{}
	spec := rootSpec{Roles: map[string]roleSpec{}, Strict: true, Version: 1, Expires: time.Now().UTC().Add(24 * time.Hour).Format(time.RFC3339)}
	for _, role := range []string{"root", "targets", "snapshot", "timestamp"} {
		n := 1
		if role == "root" || role == "targets" {
			n = 2
		}
		for i := 0; i < n; i++ {
			pub, priv, e := ed25519.GenerateKey(rand.Reader)
			must(t, e)
			raw, e := x509.MarshalPKIXPublicKey(pub)
			must(t, e)
			p := filepath.Join(drafts, role+string(rune('0'+i)))
			must(t, os.WriteFile(p+".pub", pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: raw}), 0600))
			raw, e = x509.MarshalPKCS8PrivateKey(priv)
			must(t, e)
			must(t, os.WriteFile(p+".key", pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: raw}), 0600))
			keys[role] = append(keys[role], p)
			s := spec.Roles[role]
			s.Threshold = n
			s.Keys = append(s.Keys, p+".pub")
			spec.Roles[role] = s
		}
	}
	sb, e := json.Marshal(spec)
	must(t, e)
	sp := filepath.Join(drafts, "spec.json")
	must(t, os.WriteFile(sp, sb, 0600))
	root := filepath.Join(drafts, "root.json")
	must(t, rootDraft(sp, root))
	must(t, signFile(root, keys["root"][0]+".key", ""))
	if publish(repo, root) == nil {
		t.Fatal("one root key accepted")
	}
	must(t, signFile(root, keys["root"][1]+".key", ""))
	must(t, publish(repo, root))
	pinned, e := os.ReadFile(root)
	must(t, e)
	d := Descriptor{Schema: "patchplan-tuf-release-v1", Profile: "corp", Target: "linux-amd64", Version: "2.1.2", Files: map[string]string{"agent": digest([]byte("binary"))}}
	b, e := json.Marshal(d)
	must(t, e)
	must(t, os.WriteFile(filepath.Join(source, "linux-amd64.json"), b, 0600))
	publishRole := func(role string) {
		t.Helper()
		f := filepath.Join(drafts, role+".json")
		must(t, draft(repo, role, source, f, 12))
		for _, k := range keys[role] {
			must(t, signFile(f, k+".key", ""))
		}
		must(t, publish(repo, f))
	}
	publishRole("targets")
	publishRole("snapshot")
	publishRole("timestamp")
	server := httptest.NewTLSServer(http.FileServer(http.Dir(repo)))
	defer server.Close()
	state := filepath.Join(base, "state")
	must(t, os.MkdirAll(state, 0700))
	p := Policy{Profile: "corp", Target: "linux-amd64", URL: server.URL, State: state, Strict: true}
	check := func(string, bool) error { return nil } // temp sandbox paths are not host administrator paths
	get := func() (Descriptor, error) {
		return refreshDescriptor(p, context.Background(), pinned, server.Client(), check)
	}
	got, e := get()
	must(t, e)
	must(t, matches(got, d.Version, d.Files, true))
	if matches(got, d.Version, map[string]string{"agent": digest([]byte("tampered"))}, false) == nil {
		t.Fatal("tampered binary accepted")
	}
	if matches(got, "2.1.1", d.Files, false) == nil {
		t.Fatal("wrong version accepted")
	}
	oldTimestamp, e := os.ReadFile(metaPath(repo, "timestamp"))
	must(t, e)
	// Root rotation must retain both role thresholds and old-root approval.
	spec.Version = 2
	sb, e = json.Marshal(spec)
	must(t, e)
	must(t, os.WriteFile(sp, sb, 0600))
	must(t, rootDraft(sp, root))
	for _, k := range keys["root"] {
		must(t, signFile(root, k+".key", ""))
	}
	must(t, publish(repo, root))
	publishRole("targets")
	publishRole("snapshot")
	publishRole("timestamp")
	_, e = get()
	must(t, e)
	// Replaying older timestamp after a successful refresh is rejected across invocations.
	newest, e := os.ReadFile(metaPath(repo, "timestamp"))
	must(t, e)
	must(t, os.WriteFile(metaPath(repo, "timestamp"), oldTimestamp, 0644))
	if _, e = get(); e == nil {
		t.Fatal("rollback accepted")
	}
	must(t, os.WriteFile(metaPath(repo, "timestamp"), newest, 0644))
	// A correctly signed but expired timestamp must fail.
	ts, e := metadata.Timestamp().FromBytes(newest)
	must(t, e)
	ts.Signed.Version++
	ts.Signed.Expires = time.Now().Add(-time.Hour).UTC().Truncate(time.Second)
	ts.ClearSignatures()
	f := filepath.Join(drafts, "expired.json")
	must(t, writeMeta(f, ts))
	must(t, signFile(f, keys["timestamp"][0]+".key", ""))
	expired, e := os.ReadFile(f)
	must(t, e)
	must(t, os.WriteFile(metaPath(repo, "timestamp"), expired, 0644))
	if _, e = get(); e == nil {
		t.Fatal("expired timestamp accepted")
	}
	must(t, os.WriteFile(metaPath(repo, "timestamp"), newest, 0644))
	// Target tampering must not result in acceptance.
	target := filepath.Join(repo, "targets", digest(b)+".linux-amd64.json")
	must(t, os.WriteFile(target, []byte("corrupt"), 0644))
	if _, e = get(); e == nil {
		t.Fatal("tampered target accepted")
	}
	must(t, os.WriteFile(target, b, 0644))
	// Removing target is a signed revocation.
	must(t, os.Remove(filepath.Join(source, "linux-amd64.json")))
	publishRole("targets")
	publishRole("snapshot")
	publishRole("timestamp")
	if _, e = get(); e == nil {
		t.Fatal("revoked target accepted")
	}
}
func TestRootRules(t *testing.T) {
	r := metadata.Root()
	r.Signed.ConsistentSnapshot = true
	if rootRules(r, true) == nil {
		t.Fatal("missing keys accepted")
	}
}
