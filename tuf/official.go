package main

import (
 "crypto/ed25519"
 "encoding/base64"
 "encoding/json"
 "errors"
 "os"
 "runtime"
)

// Verify a detached release approval with the existing local key. Never import
// a remote key, source URL, command, route, or permission.
type officialRecord struct {
 Target, Version, ManifestSHA256, MSIHash, Commit string
}
func verifyOfficial(old approval, target, version string, raw, sig []byte) (officialRecord,error) {
 var r officialRecord
 key,e:=base64.StdEncoding.Strict().DecodeString(old.ReleaseKey)
 if e!=nil || len(key)!=ed25519.PublicKeySize || !ed25519.Verify(key,raw,sig) ||
    json.Unmarshal(raw,&r)!=nil || r.Target!=target || r.Version!=version ||
    versionCode(old.Version)<0 || versionCode(version)<=versionCode(old.Version) ||
    !hashRE.MatchString(r.ManifestSHA256) || (target=="windows-amd64" && !hashRE.MatchString(r.MSIHash)) {
  return r,errors.New("invalid or stale official approval")
 }
 return r,nil
}
func officialCommand(args []string) error {
 if len(args)!=5 {return errors.New("official POLICY APPROVAL VERSION RECORD SIGNATURE")}
 p,e:=loadPolicy(args[0]); if e!=nil{return e}
 if !p.Strict || p.Profile!="official" || p.Target!=runtime.GOOS+"-"+runtime.GOARCH {return errors.New("wrong local profile")}
 var a approval
 if protectedTrust(args[1])!=nil || readJSON(args[1],&a,4096)!=nil{return errors.New("invalid local approval")}
 raw,e:=readLimit(args[3],4096);if e!=nil{return e}
 sig,e:=readLimit(args[4],64);if e!=nil{return e}
 r,e:=verifyOfficial(a,p.Target,args[2],raw,sig);if e!=nil{return e}
 return json.NewEncoder(os.Stdout).Encode(r)
}
