package main

import (
 "crypto/ed25519"
 "encoding/base64"
 "encoding/json"
 "testing"
)
func TestOfficialRecord(t *testing.T) {
 pub,priv,_:=ed25519.GenerateKey(nil)
 old:=approval{"3.0.0",digest([]byte("previous")),base64.StdEncoding.EncodeToString(pub)}
 rec:=officialRecord{Target:"linux-amd64",Version:"3.0.1",ManifestSHA256:digest([]byte("manifest"))}
 raw,_:=json.Marshal(rec)
 sig:=ed25519.Sign(priv,raw)
 if _,err:=verifyOfficial(old,rec.Target,rec.Version,raw,sig);err!=nil {t.Fatal(err)}
 if _,err:=verifyOfficial(old,"linux-arm64",rec.Version,raw,sig);err==nil {t.Fatal("different target accepted")}
 old.Version="3.0.1"
 if _,err:=verifyOfficial(old,rec.Target,rec.Version,raw,sig);err==nil {t.Fatal("replacement accepted")}
 old.Version="3.0.0"
 sig[0]^=1
 if _,err:=verifyOfficial(old,rec.Target,rec.Version,raw,sig);err==nil {t.Fatal("modified proof accepted")}
}
