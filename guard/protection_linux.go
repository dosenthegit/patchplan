package main

import ("os";"path/filepath";"syscall")
func protectedPath(path string, directory bool) bool {
 if !filepath.IsAbs(path){return false}
 for {
  st,e:=os.Lstat(path);if e!=nil{return false}
  sys,ok:=st.Sys().(*syscall.Stat_t)
  if !ok||sys.Uid!=0||st.Mode().Perm()&0022!=0||st.Mode()&os.ModeSymlink!=0{return false}
  if directory&&!st.IsDir()||!directory&&(!st.Mode().IsRegular()||st.Mode().Perm()&0077!=0){return false}
  parent:=filepath.Dir(path);if parent==path{return true};path=parent;directory=true
 }
}
