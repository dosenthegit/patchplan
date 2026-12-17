// Independently installed job admission helper. No network, command execution,
// server-selected paths or keys. All times are UTC milliseconds.
package main

import (
 "bytes"
 "crypto/ed25519"
 "encoding/base64"
 "encoding/json"
 "fmt"
 "io"
 "os"
 "path/filepath"
 "regexp"
 "runtime"
 "strings"
 "time"
)

type policy struct {
 Profile string
 Device string
 Channel string
 StartUTC,EndUTC *int
 AllowPatch,AllowPatchAll,AllowReboot bool
 ApprovalKey,ManifestSHA256 string
}
type job struct {
 ID,Action,Profile string
 Deadline int64
 Packages,Excluded []string
}
var idPattern=regexp.MustCompile("^[a-f0-9]{8}(-[a-f0-9]{4}){3}-[a-f0-9]{12}$")
var namePattern=regexp.MustCompile("^[A-Za-z0-9][A-Za-z0-9+_.:-]{0,199}$")
func decode(raw []byte, output any) bool {
 d:=json.NewDecoder(bytes.NewReader(raw)); d.DisallowUnknownFields()
 return len(raw)<=524288 && d.Decode(output)==nil && d.Decode(new(any))==io.EOF
}
func valid(p policy) bool {
 return (p.Profile=="managed" || p.Profile=="restricted") && idPattern.MatchString(p.Device) &&
 (p.Channel=="linux" || p.Channel=="windows-update" || p.Channel=="winget") &&
 p.StartUTC!=nil && p.EndUTC!=nil && *p.StartUTC>=0 && *p.StartUTC<*p.EndUTC && *p.EndUTC<=1440 &&
 (!p.AllowPatchAll || p.AllowPatch) && (!p.AllowReboot || p.Channel!="winget")
}
func message(p policy,j job) []byte {
 return []byte(fmt.Sprintf("patchplan-job-v1\n%s\n%s\n%s\n%s\n%d\n%s\n%s\n",p.Device,p.Channel,j.ID,j.Action,j.Deadline,strings.Join(j.Packages,","),strings.Join(j.Excluded,",")))
}
// Stable process exit codes. Callers must map only known values to public messages.
const (
 admitted = 0
 denied = 1
 policyInvalid = 10
 integrityFailed = 11
 outsideWindow = 12
 expired = 13
 patchDenied = 14
 bulkDenied = 15
 rebootDenied = 16
 approvalRequired = 17
 replayOrRateLimit = 18
 profileMismatch = 19
)
func decision(p policy,j job,now time.Time,dir string) int {
 if !valid(p){return policyInvalid}
 if j.Deadline<=now.UnixMilli()||j.Deadline>now.Add(24*time.Hour).UnixMilli(){return expired}
 m:=now.UTC().Hour()*60+now.UTC().Minute()
 if m<*p.StartUTC||m>=*p.EndUTC{return outsideWindow}
 if !idPattern.MatchString(j.ID){return denied}
 if j.Action=="reboot" {
  if !p.AllowReboot{return rebootDenied}
  if len(j.Packages)+len(j.Excluded)!=0{return denied}
 } else {
  if j.Action!=p.Channel||j.Packages==nil||len(j.Packages)>50||len(j.Excluded)>2500{return denied}
  if !p.AllowPatch{return patchDenied}
  if len(j.Packages)==0&&!p.AllowPatchAll{return bulkDenied}
 }
 for _,list:=range [][]string{j.Packages,j.Excluded}{for _,s:=range list{if !namePattern.MatchString(s){return denied}}}
 if p.Profile=="restricted" {
  key,e:=base64.StdEncoding.Strict().DecodeString(p.ApprovalKey)
  sig,err:=os.ReadFile(filepath.Join(dir,j.ID+".sig"))
  if e!=nil||err!=nil||len(key)!=ed25519.PublicKeySize||!ed25519.Verify(ed25519.PublicKey(key),message(p,j),sig){return approvalRequired}
 }
 return admitted
}
func authorized(p policy,j job,now time.Time,dir string) bool {return decision(p,j,now,dir)==admitted}
func consumeDecision(p policy,j job,now time.Time,dir string) int {
 if code:=decision(p,j,now,dir);code!=admitted{return code}
 // A crash consumes permission. Protected state must survive upgrades.
 for _,name:=range []string{"used-"+j.ID,"slot-"+now.UTC().Format("200601021504")}{
  if os.Mkdir(filepath.Join(dir,name),0700)!=nil{return replayOrRateLimit}
 }
 if j.Action=="reboot" && os.Mkdir(filepath.Join(dir,"reboot-"+now.UTC().Format("20060102")),0700)!=nil{return replayOrRateLimit}
 return admitted
}
func consume(p policy,j job,now time.Time,dir string) bool {return consumeDecision(p,j,now,dir)==admitted}
func run() int {
 if len(os.Args)!=3{return denied}
 channel:=os.Args[1]
 base:="/etc/patchplan-guard"
 if runtime.GOOS=="windows"{base=`C:\Program Files\Patchplan Guard`;if channel!="windows-update"&&channel!="winget"{return denied}}else if channel!="linux"{return denied}
 path:=filepath.Join(base,channel+".json")
 if !protectedPath(path,false)||!protectedPath(filepath.Join(base,channel+".manifest.json"),false)||!protectedPath(filepath.Join(base,channel),true){return policyInvalid}
 data,e:=os.ReadFile(path)
 var p policy
 if e!=nil||!decode(data,&p)||!valid(p)||p.Channel!=channel{return policyInvalid}
 if !installed(base,p){return integrityFailed}
 switch os.Args[2]{
 case "integrity":return admitted
 case "managed","restricted":if p.Profile==os.Args[2]{return admitted};return profileMismatch
 case "patch":if p.AllowPatch{return admitted};return patchDenied
 case "bulk":if p.AllowPatchAll{return admitted};return bulkDenied
 case "restart":if p.AllowReboot{return admitted};return rebootDenied
 case "admit":
  var j job
  raw,err:=io.ReadAll(io.LimitReader(os.Stdin,524289))
  if err!=nil||!decode(raw,&j){return denied}
  if j.Profile!=p.Profile{return profileMismatch}
  return consumeDecision(p,j,time.Now(),filepath.Join(base,channel))
 }
 return denied
}
func main(){os.Exit(run())}
