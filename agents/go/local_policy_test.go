package main
import "testing"
func TestLocalDenialCodes(t *testing.T){
 yes,no:=true,false
 c:=config{URL:"https://example.invalid",Profile:"managed",AllowPatch:&yes,AllowPatchAll:&no,AllowReboot:&no}
 o:=job{Action:"linux",Packages:[]string{},Deadline:2000}
 if v:=c.localDenial(o,1000);v!="BULK_PATCH_NOT_ALLOWED"{t.Fatal(v)}
 o.Packages=[]string{"bash"};if v:=c.localDenial(o,1000);v!=""{t.Fatal(v)}
 if v:=c.localDenial(o,2000);v!="START_WINDOW_EXPIRED"{t.Fatal(v)}
 o.Action="reboot";o.Packages=nil;if v:=c.localDenial(o,1000);v!="REBOOT_NOT_ALLOWED"{t.Fatal(v)}
 c.Profile="inventory";if v:=c.localDenial(o,1000);v!="LOCAL_POLICY_DENIED"{t.Fatal(v)}
}
