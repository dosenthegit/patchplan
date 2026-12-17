package main

import ("os";"path/filepath";"syscall")
// The SYSTEM runner independently checks ACLs. Reject junctions and links here too.
func protectedPath(path string, directory bool) bool {
 if !filepath.IsAbs(path){return false}
 for {
  st,e:=os.Lstat(path);if e!=nil{return false}
  sys,ok:=st.Sys().(*syscall.Win32FileAttributeData)
  if !ok||sys.FileAttributes&0x400!=0||st.Mode()&os.ModeSymlink!=0{return false}
  if directory&&!st.IsDir()||!directory&&!st.Mode().IsRegular(){return false}
  parent:=filepath.Dir(path);if parent==path{return true};path=parent;directory=true
 }
}
