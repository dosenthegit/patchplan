package main
import("testing";"time";"crypto/ed25519";"encoding/base64";"os";"path/filepath")
func TestAdmission(t *testing.T){
 start,end:=0,1440
 now:=time.Unix(1800000000,0)
 p:=policy{Device:"12345678-1111-2222-3333-444444444444",Channel:"linux",StartUTC:&start,EndUTC:&end,AllowPatch:true}
 j:=job{ID:"12345678-1111-2222-3333-555555555555",Action:"linux",Deadline:now.UnixMilli()+60000,Packages:[]string{"curl"}}
 d:=t.TempDir()
 if authorized(p,j,now,d){t.Fatal("missing profile")}
 p.Profile="restricted"
 pub,priv,_:=ed25519.GenerateKey(nil);p.ApprovalKey=base64.StdEncoding.EncodeToString(pub)
 if authorized(p,j,now,d){t.Fatal("missing signature")}
 if err:=os.WriteFile(filepath.Join(d,j.ID+".sig"),ed25519.Sign(priv,message(p,j)),0600);err!=nil{t.Fatal(err)}
 changed:=j;changed.Packages=[]string{"bash"}
 if authorized(p,changed,now,d)||authorized(p,j,now.Add(time.Minute),d)||!consume(p,j,now,d)||consume(p,j,now,d){t.Fatal("authorization or replay")}
 p.Profile="managed"
 for _,a:=range []string{"shell","reboot","removal","agent-update","winget"}{changed.Action=a;if authorized(p,changed,now,d){t.Fatal(a)}}
 j.Packages=[]string{};if authorized(p,j,now,d){t.Fatal("bulk")}
}
func TestChangedCode(t *testing.T){
 f:=filepath.Join(t.TempDir(),"file")
 if err:=os.WriteFile(f,[]byte("abc"),0600);err!=nil{t.Fatal(err)}
 pin:="ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
 if !matchesFile(f,pin){t.Fatal("valid digest")}
 if err:=os.WriteFile(f,[]byte("abd"),0600);err!=nil{t.Fatal(err)}
 if matchesFile(f,pin){t.Fatal("changed code")}
}
