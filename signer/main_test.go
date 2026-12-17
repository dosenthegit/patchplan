package main

import (
	"strings"
	"testing"
)

func TestPinnedRequest(t *testing.T) {
	h := strings.Repeat("a", 64)
	c := Config{Profile: "lab"}
	r := Request{ID: h, Profile: "lab", Version: "2.0.158", Target: "linux-amd64", ImageDigest: h, Commit: h, Issued: 10, Expires: 3610, Files: map[string]string{"agent": h}}
	if !valid(c, r, r, 15) {
		t.Fatal("valid request rejected")
	}
	for _, edit := range []func(*Request){func(x *Request) { x.Expires = 15 }, func(x *Request) { x.Commit = "other" }, func(x *Request) { x.Target = "windows-amd64" }, func(x *Request) { x.Files = map[string]string{"extra": h} }, func(x *Request) { x.ID = "../a" }} {
		bad := r
		edit(&bad)
		if valid(c, bad, r, 15) {
			t.Fatal("invalid request accepted")
		}
	}
}
