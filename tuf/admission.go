package main

import (
 "crypto/ed25519"
 "encoding/base64"
 "encoding/json"
 "errors"
 "fmt"
 "os"
 "path/filepath"
 "runtime"
 "time"
)

// ApprovedManifest is delivered via configuration management, never HTTP.
type approval struct { Version, ManifestSHA256, ReleaseKey string }
func validApproval(a approval, pkt Packet, d Descriptor, now int64) error {
 var times struct{Issued,Expires int64}
 key,ke:=base64.StdEncoding.Strict().DecodeString(a.ReleaseKey)
 sig,se:=base64.StdEncoding.Strict().DecodeString(pkt.Signature)
 if ke!=nil||se!=nil||len(key)!=ed25519.PublicKeySize||!ed25519.Verify(key,[]byte(pkt.Manifest),sig)||
  d.Version!=a.Version||digest([]byte(pkt.Manifest))!=a.ManifestSHA256||
  json.Unmarshal([]byte(pkt.Manifest),&times)!=nil||times.Issued<=0||times.Issued>now+300||
  times.Expires<=now||times.Expires<=times.Issued||times.Expires-times.Issued>30*86400 {
  return errors.New("release signature, time or independent approval rejected")
 }
 return nil
}
func versionCode(v string) int64 {
 var x,y,z int64
 if !versionRE.MatchString(v){return -1}
 if n,e:=fmt.Sscanf(v,"%d.%d.%d",&x,&y,&z);e!=nil||n!=3||fmt.Sprintf("%d.%d.%d",x,y,z)!=v{return -1}
 return x*1000000000000+y*1000000+z
}
func stage(p Policy,pkt Packet,d Descriptor,approvalPath,dst string)error{
 if !p.Strict||p.Target!=runtime.GOOS+"-"+runtime.GOARCH||!filepath.IsAbs(approvalPath)||!filepath.IsAbs(dst){return errors.New("strict local target and absolute paths required")}
 if e:=protectedTrust(approvalPath);e!=nil{return e}
 var a approval
 if e:=readJSON(approvalPath,&a,4096);e!=nil{return e}
 if e:=validApproval(a,pkt,d,time.Now().Unix());e!=nil{return e}
 if e:=adjustState(&p);e!=nil{return e}
 unlock,e:=lock(p.State);if e!=nil{return e};defer unlock()
 record:=filepath.Join(p.State,"admitted-"+p.Profile+"-"+p.Target+".json")
 var previous approval
 if e=readJSON(record,&previous,4096);e==nil{
  old,next:=versionCode(previous.Version),versionCode(a.Version)
  if old<0||next<old||next==old&&previous.ManifestSHA256!=a.ManifestSHA256{return errors.New("downgrade or release replacement denied")}
 }else if !os.IsNotExist(e){return e}
 if versionCode(a.Version)<versionCode("2.2.0"){return errors.New("obsolete release")}
 parent:=filepath.Dir(dst)
 if e=protected(parent,true);e!=nil{return e}
 if _,e=os.Lstat(dst);!os.IsNotExist(e){return errors.New("use a new staging directory")}
 tmp,e:=os.MkdirTemp(parent,".admission-");if e!=nil{return e}
 defer os.RemoveAll(tmp)
 for name,b:=range pkt.Files{if e=atomic(filepath.Join(tmp,name),b,0600);e!=nil{return e}}
 // This is a local verification output, not a server-provided executable.
 if e=atomic(filepath.Join(tmp,"verified-manifest.json"),[]byte(pkt.Manifest),0600);e!=nil{return e}
 data,e:=json.Marshal(a);if e!=nil{return e}
 if e=atomic(record,data,0600);e!=nil{return e}
 return os.Rename(tmp,dst)
}
