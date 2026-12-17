package main

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/sigstore/sigstore/pkg/signature"
	"github.com/theupdateframework/go-tuf/v2/metadata"
)

type signingAdapter struct {
	pub     crypto.PublicKey
	key     crypto.Signer
	command string
}

func (s signingAdapter) PublicKey(_ ...signature.PublicKeyOption) (crypto.PublicKey, error) {
	return s.pub, nil
}
func (s signingAdapter) SignMessage(r io.Reader, _ ...signature.SignOption) ([]byte, error) {
	b, e := io.ReadAll(io.LimitReader(r, 2<<20))
	if e != nil {
		return nil, e
	}
	if s.command != "" {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
		defer cancel()
		cmd := exec.CommandContext(ctx, s.command)
		cmd.Stdin = strings.NewReader(string(b))
		sig, e := cmd.Output()
		if e != nil || len(sig) > 16384 {
			return nil, errors.New("external signer failed")
		}
		return sig, nil
	}
	var opts crypto.SignerOpts = crypto.Hash(0)
	switch k := s.pub.(type) {
	case ed25519.PublicKey:
	case *ecdsa.PublicKey:
		if k.Curve.Params().BitSize != 256 {
			return nil, errors.New("local signer supports P-256")
		}
		h := sha256.Sum256(b)
		b = h[:]
		opts = crypto.SHA256
	case *rsa.PublicKey:
		h := sha256.Sum256(b)
		b = h[:]
		opts = &rsa.PSSOptions{Hash: crypto.SHA256, SaltLength: rsa.PSSSaltLengthEqualsHash}
	default:
		return nil, errors.New("unsupported signing key")
	}
	return s.key.Sign(rand.Reader, b, opts)
}
func pemKey(path string, private bool) (crypto.PublicKey, crypto.Signer, error) {
	b, e := readLimit(path, 65536)
	if e != nil {
		return nil, nil, e
	}
	p, _ := pem.Decode(b)
	if p == nil {
		return nil, nil, errors.New("invalid PEM")
	}
	if !private {
		k, e := x509.ParsePKIXPublicKey(p.Bytes)
		return k, nil, e
	}
	k, e := x509.ParsePKCS8PrivateKey(p.Bytes)
	if e != nil {
		return nil, nil, e
	}
	s, ok := k.(crypto.Signer)
	if !ok {
		return nil, nil, errors.New("not a signing key")
	}
	return s.Public(), s, nil
}

type roleSpec struct {
	Threshold int
	Keys      []string
}
type rootSpec struct {
	Roles   map[string]roleSpec
	Strict  bool
	Version int64
	Expires string
}

func rootDraft(spec, out string) error {
	var c rootSpec
	if e := readJSON(spec, &c, 65536); e != nil {
		return e
	}
	expiry, e := time.Parse(time.RFC3339, c.Expires)
	if e != nil || c.Version < 1 || !expiry.After(time.Now()) {
		return errors.New("invalid root version or expiration")
	}
	r := metadata.Root(expiry)
	r.Signed.ConsistentSnapshot = true
	r.Signed.Version = c.Version
	for _, role := range []string{"root", "targets", "snapshot", "timestamp"} {
		s := c.Roles[role]
		r.Signed.Roles[role].Threshold = s.Threshold
		for _, path := range s.Keys {
			pub, _, e := pemKey(path, false)
			if e != nil {
				return e
			}
			k, e := metadata.KeyFromPublicKey(pub)
			if e != nil {
				return e
			}
			if e = r.Signed.AddKey(k, role); e != nil {
				return e
			}
		}
	}
	if e = rootRules(r, c.Strict); e != nil {
		return e
	}
	return writeMeta(out, r)
}
func writeMeta[T metadata.Roles](p string, m *metadata.Metadata[T]) error {
	b, e := m.ToBytes(false)
	if e != nil {
		return e
	}
	return atomic(p, b, 0644)
}
func signMeta[T metadata.Roles](p string, m *metadata.Metadata[T], s signingAdapter) error {
	k, e := metadata.KeyFromPublicKey(s.pub)
	if e != nil {
		return e
	}
	id, e := k.ID()
	if e != nil {
		return e
	}
	for _, old := range m.Signatures {
		if old.KeyID == id {
			return errors.New("key already signed metadata")
		}
	}
	if _, e = m.Sign(s); e != nil {
		return e
	}
	return writeMeta(p, m)
}
func metaType(p string) (string, error) {
	var v struct {
		Signed struct {
			Type string `json:"_type"`
		} `json:"signed"`
	}
	e := readJSON(p, &v, 2<<20)
	return v.Signed.Type, e
}
func signFile(path, key, command string) error {
	pub, priv, e := pemKey(key, command == "")
	if e != nil {
		return e
	}
	s := signingAdapter{pub, priv, command}
	t, e := metaType(path)
	if e != nil {
		return e
	}
	switch t {
	case "root":
		m, e := metadata.Root().FromFile(path)
		if e != nil {
			return e
		}
		return signMeta(path, m, s)
	case "targets":
		m, e := metadata.Targets().FromFile(path)
		if e != nil {
			return e
		}
		return signMeta(path, m, s)
	case "snapshot":
		m, e := metadata.Snapshot().FromFile(path)
		if e != nil {
			return e
		}
		return signMeta(path, m, s)
	case "timestamp":
		m, e := metadata.Timestamp().FromFile(path)
		if e != nil {
			return e
		}
		return signMeta(path, m, s)
	}
	return errors.New("unknown metadata role")
}
func metaPath(repo, role string) string { return filepath.Join(repo, "metadata", role+".json") }
func currentVersion(repo, role string) (int64, error) {
	var d struct{ Signed struct{ Version int64 } }
	e := readJSON(metaPath(repo, role), &d, 2<<20)
	if errors.Is(e, os.ErrNotExist) {
		return 0, nil
	}
	return d.Signed.Version, e
}
func nextVersion(repo, role string) (int64, error) {
	n, e := currentVersion(repo, role)
	return n + 1, e
}
func immutable(p string, b []byte) error {
	old, e := readLimit(p, 2<<20)
	if e == nil {
		if string(old) != string(b) {
			return errors.New("immutable metadata conflict")
		}
		return nil
	}
	if !errors.Is(e, os.ErrNotExist) {
		return e
	}
	return atomic(p, b, 0644)
}
func recordMeta(repo, role string, version int64, b []byte) error {
	n, e := nextVersion(repo, role)
	if e != nil {
		return e
	}
	if n != version {
		return fmt.Errorf("%s metadata must increment to %d", role, n)
	}
	if e = os.MkdirAll(filepath.Join(repo, "metadata"), 0755); e != nil {
		return e
	}
	if role != "timestamp" {
		if e = immutable(filepath.Join(repo, "metadata", fmt.Sprintf("%d.%s.json", version, role)), b); e != nil {
			return e
		}
	}
	return atomic(metaPath(repo, role), b, 0644)
}
func rootAt(repo string) (*metadata.Metadata[metadata.RootType], error) {
	return metadata.Root().FromFile(metaPath(repo, "root"))
}
func linked(repo, role string) (*metadata.MetaFiles, error) {
	b, e := readLimit(metaPath(repo, role), 2<<20)
	if e != nil {
		return nil, e
	}
	v, e := currentVersion(repo, role)
	if e != nil {
		return nil, e
	}
	h := sha256.Sum256(b)
	m := metadata.MetaFile(v)
	m.Length = int64(len(b))
	m.Hashes = metadata.Hashes{"sha256": h[:]}
	return m, nil
}
func verifyLink(repo, role string, m *metadata.MetaFiles) error {
	if m == nil || m.Length <= 0 || len(m.Hashes["sha256"]) != 32 {
		return errors.New("missing metadata length/hash")
	}
	b, e := readLimit(metaPath(repo, role), 2<<20)
	if e != nil {
		return e
	}
	v, e := currentVersion(repo, role)
	if e != nil {
		return e
	}
	if v != m.Version {
		return errors.New("metadata version mismatch")
	}
	return m.VerifyLengthHashes(b)
}
func draft(repo, role, source, out string, hours int) error {
	max := map[string]int{"targets": 2160, "snapshot": 168, "timestamp": 48}[role]
	if hours < 1 || hours > max {
		return errors.New("invalid expiry hours")
	}
	expiry := time.Now().UTC().Add(time.Duration(hours) * time.Hour)
	v, e := nextVersion(repo, role)
	if e != nil {
		return e
	}
	switch role {
	case "targets":
		m := metadata.Targets(expiry)
		m.Signed.Version = v
		entries, e := os.ReadDir(source)
		if e != nil {
			return e
		}
		if e = os.MkdirAll(filepath.Join(repo, "targets"), 0755); e != nil {
			return e
		}
		for _, entry := range entries {
			name := entry.Name()
			if !strings.HasSuffix(name, ".json") {
				continue
			}
			var d Descriptor
			b, e := readLimit(filepath.Join(source, name), 32768)
			if e != nil {
				return e
			}
			if e = json.Unmarshal(b, &d); e != nil || !d.valid() || d.Profile != filepath.Base(filepath.Clean(repo)) || name != d.Target+".json" {
				return errors.New("invalid descriptor scope/name")
			}
			f, e := metadata.TargetFile().FromBytes(name, b, "sha256")
			if e != nil {
				return e
			}
			m.Signed.Targets[name] = f
			if e = immutable(filepath.Join(repo, "targets", digest(b)+"."+name), b); e != nil {
				return e
			}
		}
		return writeMeta(out, m)
	case "snapshot":
		m := metadata.Snapshot(expiry)
		m.Signed.Version = v
		f, e := linked(repo, "targets")
		if e != nil {
			return e
		}
		m.Signed.Meta["targets.json"] = f
		return writeMeta(out, m)
	case "timestamp":
		m := metadata.Timestamp(expiry)
		m.Signed.Version = v
		f, e := linked(repo, "snapshot")
		if e != nil {
			return e
		}
		m.Signed.Meta["snapshot.json"] = f
		return writeMeta(out, m)
	}
	return errors.New("unknown role")
}
func publish(repo, path string) error {
	if e := os.MkdirAll(repo, 0755); e != nil {
		return e
	}
	unlock, e := lock(repo)
	if e != nil {
		return e
	}
	defer unlock()
	t, e := metaType(path)
	if e != nil {
		return e
	}
	b, e := readLimit(path, 2<<20)
	if e != nil {
		return e
	}
	if t == "root" {
		m, e := metadata.Root().FromBytes(b)
		if e != nil {
			return e
		}
		if e = rootRules(m, false); e != nil {
			return e
		}
		if m.Signed.IsExpired(time.Now()) {
			return errors.New("root expired")
		}
		if e = m.VerifyDelegate("root", m); e != nil {
			return e
		}
		old, e := rootAt(repo)
		if e == nil {
			if e = old.VerifyDelegate("root", m); e != nil {
				return e
			}
		} else if !errors.Is(e, os.ErrNotExist) {
			return e
		}
		return recordMeta(repo, t, m.Signed.Version, b)
	}
	r, e := rootAt(repo)
	if e != nil {
		return e
	}
	if r.Signed.IsExpired(time.Now()) {
		return errors.New("root expired")
	}
	switch t {
	case "targets":
		m, e := metadata.Targets().FromBytes(b)
		if e != nil {
			return e
		}
		if m.Signed.IsExpired(time.Now()) || m.Signed.Delegations != nil {
			return errors.New("expired or unsupported delegated publishing")
		}
		if e = r.VerifyDelegate(t, m); e != nil {
			return e
		}
		for n, f := range m.Signed.Targets {
			if !targetOK(strings.TrimSuffix(n, ".json")) || !strings.HasSuffix(n, ".json") || len(f.Hashes["sha256"]) != 32 {
				return errors.New("invalid target")
			}
			raw, e := readLimit(filepath.Join(repo, "targets", fmt.Sprintf("%x.%s", []byte(f.Hashes["sha256"]), n)), 32768)
			if e != nil {
				return e
			}
			if e = f.VerifyLengthHashes(raw); e != nil {
				return e
			}
			var d Descriptor
			if e = json.Unmarshal(raw, &d); e != nil || !d.valid() || d.Profile != filepath.Base(filepath.Clean(repo)) || n != d.Target+".json" {
				return errors.New("wrong descriptor scope")
			}
		}
		return recordMeta(repo, t, m.Signed.Version, b)
	case "snapshot":
		m, e := metadata.Snapshot().FromBytes(b)
		if e != nil {
			return e
		}
		if m.Signed.IsExpired(time.Now()) || len(m.Signed.Meta) != 1 {
			return errors.New("invalid snapshot")
		}
		if e = r.VerifyDelegate(t, m); e != nil {
			return e
		}
		if e = verifyLink(repo, "targets", m.Signed.Meta["targets.json"]); e != nil {
			return e
		}
		return recordMeta(repo, t, m.Signed.Version, b)
	case "timestamp":
		m, e := metadata.Timestamp().FromBytes(b)
		if e != nil {
			return e
		}
		if m.Signed.IsExpired(time.Now()) || len(m.Signed.Meta) != 1 {
			return errors.New("invalid timestamp")
		}
		if e = r.VerifyDelegate(t, m); e != nil {
			return e
		}
		if e = verifyLink(repo, "snapshot", m.Signed.Meta["snapshot.json"]); e != nil {
			return e
		}
		snap, e := metadata.Snapshot().FromFile(metaPath(repo, "snapshot"))
		if e != nil {
			return e
		}
		if snap.Signed.IsExpired(time.Now()) {
			return errors.New("snapshot expired")
		}
		if e = r.VerifyDelegate("snapshot", snap); e != nil {
			return e
		}
		if e = verifyLink(repo, "targets", snap.Signed.Meta["targets.json"]); e != nil {
			return e
		}
		targets, e := metadata.Targets().FromFile(metaPath(repo, "targets"))
		if e != nil {
			return e
		}
		if targets.Signed.IsExpired(time.Now()) {
			return errors.New("targets expired")
		}
		if e = r.VerifyDelegate("targets", targets); e != nil {
			return e
		}
		return recordMeta(repo, t, m.Signed.Version, b)
	}
	return errors.New("unknown metadata")
}
func repoCommand(a []string) error {
	if len(a) == 0 {
		return errors.New("repo root-draft, sign, sign-external, publish, descriptor, targets-draft, snapshot-draft, timestamp-draft")
	}
	switch a[0] {
	case "root-draft":
		if len(a) == 3 {
			return rootDraft(a[1], a[2])
		}
	case "sign":
		if len(a) == 3 {
			return signFile(a[1], a[2], "")
		}
	case "sign-external":
		if len(a) == 4 && filepath.IsAbs(a[3]) {
			return signFile(a[1], a[2], a[3])
		}
	case "publish":
		if len(a) == 3 {
			return publish(a[1], a[2])
		}
	case "descriptor":
		if len(a) == 3 {
			var p Packet
			if e := readJSON(a[1], &p, maxPacket); e != nil {
				return e
			}
			d, e := packetDescriptor(p)
			if e != nil {
				return e
			}
			b, e := json.Marshal(d)
			if e != nil {
				return e
			}
			return atomic(a[2], b, 0644)
		}
	case "targets-draft":
		if len(a) == 5 {
			h, e := strconv.Atoi(a[4])
			if e != nil {
				return e
			}
			return draft(a[1], "targets", a[2], a[3], h)
		}
	case "snapshot-draft", "timestamp-draft":
		if len(a) == 4 {
			h, e := strconv.Atoi(a[3])
			if e != nil {
				return e
			}
			return draft(a[1], strings.TrimSuffix(a[0], "-draft"), "", a[2], h)
		}
	}
	return errors.New("invalid repository command arguments")
}
