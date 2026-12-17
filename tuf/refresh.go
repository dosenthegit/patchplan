package main

import (
 "context"
 "encoding/json"
 "errors"
 "io"
 "net/http"
 "os"
 "path/filepath"
 "regexp"
 "runtime"
 "strings"
 "time"
)

// Local update route. No address, version or release key is supplied by the UI.
type route struct { Route, GitHub string }
func originOK(s string)bool{
 if !regexp.MustCompile("^[A-Za-z0-9][A-Za-z0-9-]{0,38}/[A-Za-z0-9][A-Za-z0-9_.-]{0,99}$").MatchString(s){return false}
 return !strings.Contains(s,"..")
}
func refresh(args []string)error{
 if len(args)!=4{return errors.New("refresh POLICY APPROVAL ROUTE NEW_DIRECTORY")}
 for _,path:=range args[:3]{if !filepath.IsAbs(path)||protectedTrust(path)!=nil{return errors.New("protected absolute input paths required")}}
 p,err:=loadPolicy(args[0]);if err!=nil{return err}
 var a approval;var r route
 if !p.Strict||p.Target!=runtime.GOOS+"-"+runtime.GOARCH||readJSON(args[1],&a,4096)!=nil||versionCode(a.Version)<versionCode("2.2.0")||readJSON(args[2],&r,4096)!=nil{return errors.New("invalid deployment configuration")}
 ctx,cancel:=context.WithTimeout(context.Background(),3*time.Minute);defer cancel()
 d,e:=fetchDescriptor(p,ctx);if e!=nil{return e}
 if d.Version!=a.Version{return errors.New("approval and current TUF release differ")}
 path:="/usr/share/patchplan-agent/release.packet.json"
 if runtime.GOOS=="windows"{path=`C:\Program Files\Patchplan Release\release.packet.json`}
 var b []byte
 switch r.Route{
 case "auto","repository","winget":
  if r.Route=="winget"&&runtime.GOOS!="windows"{return errors.New("invalid route")}
  b,e=readLimit(path,maxPacket)
  if e!=nil&&!(os.IsNotExist(e)&&r.Route=="auto"){return e}
 case "github":
 default:return errors.New("missing or unsupported route")
 }
 if b==nil{
  if !originOK(r.GitHub){return errors.New("invalid GitHub owner/repository")}
  client:=http.Client{Transport:&http.Transport{DisableCompression:true},CheckRedirect:func(req *http.Request, via []*http.Request)error{
   if len(via)>3||req.URL.Scheme!="https"||req.URL.User!=nil||req.URL.Host!="release-assets.githubusercontent.com"{return errors.New("release redirect denied")}
   return nil
  }}
  req,err:=http.NewRequestWithContext(ctx,"GET","https://github.com/"+r.GitHub+"/releases/download/v"+a.Version+"/"+p.Target+".packet.json",nil)
  if err!=nil{return err}
  res,err:=client.Do(req);if err!=nil{return errors.New("release download failed")};defer res.Body.Close()
  if res.StatusCode!=200{return errors.New("release unavailable")}
  b,e=io.ReadAll(io.LimitReader(res.Body,maxPacket+1));if e!=nil||len(b)>maxPacket{return errors.New("invalid download")}
 }
 var pkt Packet
 if json.Unmarshal(b,&pkt)!=nil{return errors.New("invalid packet")}
 candidate,e:=packetDescriptor(pkt)
 if e!=nil||candidate.Profile!=p.Profile||candidate.Target!=p.Target||matches(d,candidate.Version,candidate.Files,true)!=nil{return errors.New("unapproved release")}
 return stage(p,pkt,candidate,args[1],args[3])
}
