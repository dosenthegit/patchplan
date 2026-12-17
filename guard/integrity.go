package main

import (
 "crypto/sha256"
 "encoding/json"
 "fmt"
 "io"
 "os"
 "path/filepath"
 "runtime"
)

// This manifest is provisioned alongside Guard by an independent administrator.
// Its hash is the approved hash of the EXACT signed release manifest.
func matchesFile(path,want string)bool{
 st,err:=os.Lstat(path)
 if err!=nil||!st.Mode().IsRegular()||st.Size()<=0||st.Size()>67108864{return false}
 f,err:=os.Open(path);if err!=nil{return false};defer f.Close()
 h:=sha256.New();n,err:=io.Copy(h,io.LimitReader(f,67108865))
 return err==nil&&n==st.Size()&&fmt.Sprintf("%x",h.Sum(nil))==want
}
func installed(base string,p policy)bool{
 path:=filepath.Join(base,p.Channel+".manifest.json")
 if !matchesFile(path,p.ManifestSHA256){return false}
 b,err:=os.ReadFile(path)
 var m struct{Target,Schema string;Files map[string]string}
 if err!=nil||len(b)>8192||fmt.Sprintf("%x",sha256.Sum256(b))!=p.ManifestSHA256||
  json.Unmarshal(b,&m)!=nil||m.Schema!="patchplan-release-v1"||m.Target!=runtime.GOOS+"-"+runtime.GOARCH{return false}
 if runtime.GOOS=="linux"{
  return matchesFile("/usr/local/lib/patchplan-agent-go/patchplan-agent",m.Files["patchplan-agent-"+m.Target])
 }
 root:=`C:\Program Files\PatchplanAgent - Windows Update`
 if p.Channel=="winget"{root=`C:\Program Files\PatchplanAgent - WinGet System`}
 for _,name:=range []string{"patchplan-windows-inventory.exe","Runner.ps1","Transport.ps1","Inventory.ps1"}{
  if !matchesFile(filepath.Join(root,name),m.Files[name]){return false}
 }
 return true
}
