package main
import("testing";"crypto/ed25519";"encoding/base64")
func TestLocalApproval(t *testing.T){
 pub,key,_:=ed25519.GenerateKey(nil)
 p:=Packet{Manifest:`{"issued":100,"expires":500}`}
 p.Signature=base64.StdEncoding.EncodeToString(ed25519.Sign(key,[]byte(p.Manifest)))
 a:=approval{"2.2.0",digest([]byte(p.Manifest)),base64.StdEncoding.EncodeToString(pub)}
 d:=Descriptor{Version:"2.2.0"}
 if validApproval(a,p,d,200)!=nil||validApproval(a,p,d,500)==nil{t.Fatal("validity")}
 p.Manifest+=" ";if validApproval(a,p,d,200)==nil{t.Fatal("changed manifest")}
 if versionCode("2.02.0")!=-1||versionCode("2.2.0")<=versionCode("2.1.999999"){t.Fatal("version")}
}
func TestReleaseOrigin(t *testing.T){
 if !originOK("dosenthegit/patchplan"){t.Fatal("valid owner")}
 for _,s:=range []string{"https://example.test","a/../b","x/r?y","x/rel#1","x/y/z"}{if originOK(s){t.Fatal("invalid origin")}}
}
