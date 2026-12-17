package main

import (
	"crypto/ed25519"
	"encoding/base64"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"unicode/utf8"
)

func TestDebianVersionCompare(t *testing.T) {
	cases := []struct {
		left, right string
		want        int
	}{
		{"1:1.0-1", "1.0-99", 1},
		{"1.0~rc1-1", "1.0-1", -1},
		{"1.0-2", "1.0-1", 1},
		{"1.0-1", "1.0-1", 0},
		{"1.0-1ubuntu1", "1.0-1", 1},
	}
	for _, tc := range cases {
		if got := debianVersionCompare(tc.left, tc.right); got != tc.want {
			t.Errorf("debianVersionCompare(%q, %q) = %d, want %d", tc.left, tc.right, got, tc.want)
		}
	}
}

func TestAgentConfigMustBePrivateRegularRootFile(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("root ownership is a deployment invariant; CI executes this test as root")
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "runner.json")
	if err := os.WriteFile(path, []byte(`{"token":"secret"}`), 0600); err != nil {
		t.Fatal(err)
	}
	if err := validateConfigFile(path); err != nil {
		t.Fatalf("private root-owned config rejected: %v", err)
	}
	if err := os.Chmod(path, 0644); err != nil {
		t.Fatal(err)
	}
	if err := validateConfigFile(path); err == nil {
		t.Fatal("world-readable agent config was accepted")
	}
	if err := os.Chmod(path, 0600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "runner-link.json")
	if err := os.Symlink(path, link); err != nil {
		t.Fatal(err)
	}
	if err := validateConfigFile(link); err == nil {
		t.Fatal("symlinked agent config was accepted")
	}
	info, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	if stat, ok := info.Sys().(*syscall.Stat_t); !ok || stat.Uid != 0 {
		t.Fatal("test config is not root-owned")
	}
}

func TestVersionIsNewerUsesNumericComponents(t *testing.T) {
	for _, tc := range []struct {
		candidate, current string
		want               bool
	}{
		{"2.0.10", "2.0.9", true},
		{"2.1.0", "2.0.99", true},
		{"2.0.9", "2.0.10", false},
		{"2.0.10", "2.0.10", false},
		{"2.0.x", "2.0.9", false},
	} {
		if got := versionIsNewer(tc.candidate, tc.current); got != tc.want {
			t.Errorf("versionIsNewer(%q, %q) = %v, want %v", tc.candidate, tc.current, got, tc.want)
		}
	}
}

func TestInvalidPendingJournalCanBePreservedWithoutBlockingTheAgent(t *testing.T) {
	path := filepath.Join(t.TempDir(), "pending.json")
	contents := []byte("{truncated journal")
	if err := os.WriteFile(path, contents, 0600); err != nil {
		t.Fatal(err)
	}
	if err := quarantineJournal(path); err != nil {
		t.Fatalf("quarantine invalid journal: %v", err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("invalid journal still blocks the agent")
	}
	archives, err := filepath.Glob(path + ".invalid-*")
	if err != nil || len(archives) != 1 {
		t.Fatalf("preserved journal archives = %v, error = %v", archives, err)
	}
	archived, err := os.ReadFile(archives[0])
	if err != nil || string(archived) != string(contents) {
		t.Fatalf("preserved journal contents = %q, error = %v", archived, err)
	}
}

func TestZypperSettingReplacementIsScopedToMain(t *testing.T) {
	input := "[main]\nlocksfile.path = /etc/zypp/locks\n\n[repo]\nlocksfile.path = leave-me\n"
	got := replaceZypperSetting(input, "locksfile.path", "/tmp/private-locks")
	if value := zypperSetting(got, "locksfile.path"); value != "/tmp/private-locks" {
		t.Fatalf("main setting = %q, want private path", value)
	}
	if !strings.Contains(got, "[repo]\nlocksfile.path = leave-me") {
		t.Fatalf("non-main section changed: %q", got)
	}
}

func TestTrimInventoryMarksTypedPackageSectionsPartial(t *testing.T) {
	rows := make([]installedPackage, 10000)
	for i := range rows {
		rows[i] = installedPackage{Name: fmt.Sprintf("%s-%d", strings.Repeat("pkg", 40), i), Installed: "1.0", Comparison: "unknown"}
	}
	snapshot := inventory{InstalledPackages: map[string]any{"state": "ok", "total": len(rows), "rows": rows}}
	trimInventory(&snapshot)
	if !snapshot.Truncated {
		t.Fatal("oversized inventory was not marked truncated")
	}
	section := snapshot.InstalledPackages
	if section["state"] != "partial" {
		t.Fatalf("installed package state = %v, want partial", section["state"])
	}
	trimmed, ok := section["rows"].([]installedPackage)
	if !ok || len(trimmed) == 0 || len(trimmed) >= len(rows) {
		t.Fatalf("typed inventory rows were not trimmed: type %T, length %d", section["rows"], len(trimmed))
	}
}

func TestLimitReportTextKeepsUTF8AndCapsPayload(t *testing.T) {
	input := strings.Repeat("package → updated\n", 2000)
	got := limitReportText(input, 15000)
	if len(got) > 15000 {
		t.Fatalf("limited report is %d bytes, over 15000", len(got))
	}
	if !utf8.ValidString(got) {
		t.Fatal("limited report contains invalid UTF-8")
	}
	if !strings.HasSuffix(got, "... (truncated)") {
		t.Fatal("limited report does not disclose truncation")
	}
}

func TestCommandOutputBufferCapsButDrainsLargeOutput(t *testing.T) {
	buffer := boundedCommandOutput{limit: 5}
	if n, err := buffer.Write([]byte("1234")); err != nil || n != 4 {
		t.Fatalf("first write = %d, %v", n, err)
	}
	if n, err := buffer.Write([]byte("56789")); err != nil || n != 5 {
		t.Fatalf("overflow write = %d, %v", n, err)
	}
	if got := buffer.String(); got != "12345" {
		t.Fatalf("captured output = %q, want bounded prefix", got)
	}
	if !buffer.overflow {
		t.Fatal("output overflow was not reported")
	}
}

func TestContainerResourceCaps(t *testing.T) {
	for _, tc := range []struct {
		logical int
		quota, period int64
		want int
	}{
		{8, 50000, 100000, 1},
		{8, 200000, 100000, 2},
		{8, -1, 100000, 8},
		{0, 100000, 100000, 1},
	} {
		if got := capCPUCount(tc.logical, tc.quota, tc.period); got != tc.want {
			t.Errorf("capCPUCount(%d, %d, %d) = %d, want %d", tc.logical, tc.quota, tc.period, got, tc.want)
		}
	}
	const gib = uint64(1 << 30)
	if got := capMemorySize(16*gib, 4*gib); got != 4*gib { t.Errorf("container memory = %d, want %d", got, 4*gib) }
	if got := capMemorySize(16*gib, 32*gib); got != 16*gib { t.Errorf("unbounded host memory = %d, want %d", got, 16*gib) }
	if got := capMemorySize(0, 4*gib); got != 4*gib { t.Errorf("memory with unreadable host total = %d, want %d", got, 4*gib) }
}

func TestCgroupDirectoriesIncludeNestedLimitsAndRejectOutOfMountPaths(t *testing.T) {
	dirs := cgroupDirs("/sys/fs/cgroup", "/", "/system.slice/patchplan.service")
	want := []string{
		"/sys/fs/cgroup/system.slice/patchplan.service",
		"/sys/fs/cgroup/system.slice",
		"/sys/fs/cgroup",
	}
	if fmt.Sprint(dirs) != fmt.Sprint(want) {
		t.Fatalf("cgroup directories = %v, want %v", dirs, want)
	}
	if got := cgroupDirs("/sys/fs/cgroup/container", "/container-a", "/container-b/child"); len(got) != 0 {
		t.Fatalf("cgroup path outside mount root was accepted: %v", got)
	}
}

func TestPackageQueryOutputIsNotLimitedToJobLogSize(t *testing.T) {
	data := "linux-image-6.8.0-155-generic\t1\n" + strings.Repeat("ordinary-package\t1\n", 500)
	buffer := boundedCommandOutput{limit:commandOutputLimit}
	if _,err:=buffer.Write([]byte(data));err!=nil{t.Fatal(err)}
	output := strings.TrimRight(buffer.String(),"\r\n")
	if output != strings.TrimSuffix(data, "\n") {
		t.Fatalf("package query returned %d bytes, want %d", len(output), len(data)-1)
	}
	log := packageLog(output)
	if !strings.HasPrefix(log, "[Earlier output omitted]") || len(log) >= len(output) {
		t.Fatal("job log should retain a bounded excerpt")
	}
}

func TestBootChangeRequiresTwoReadableIdentities(t *testing.T) {
	for _, pair := range [][2]string{{"", ""}, {"before", ""}, {"", "after"}, {"same", "same"}} {
		if bootChanged(pair[0], pair[1]) {
			t.Fatal("Restart verified without two distinct boot IDs")
		}
	}
	if !bootChanged("before", "after") {
		t.Fatal("New boot ID was ignored")
	}
}

func TestInventoryPackageMetadata(t *testing.T) {
	for _, test := range []struct{manager,line,name,version,arch,vendor,maintainer string}{
		{"apt-get","ii \tlibc6:amd64\t2:1.0\tamd64\tDebian Team <test@example.org>","libc6:amd64","2:1.0","amd64","","Debian Team"},
		{"dnf","curl.x86_64\t0:1.1-1\tx86_64\tFedora Project","curl.x86_64","1.1-1","x86_64","Fedora Project",""},
		{"zypper","lib.noarch\t1:1-1\tnoarch\t(none)","lib.noarch","1:1-1","noarch","",""},
		{"apk","P:busybox\nA:aarch64\nV:1.1-r1\nm:test@example.org\n","busybox","1.1-r1","aarch64","",""},
	}{
		meta:=map[string]installedPackage{}
		versions:=parseInstalled(test.manager,test.line,meta)
		row:=meta[test.name]
		if versions[test.name]!=test.version || row.Arch!=test.arch || row.Vendor!=test.vendor || row.Maintainer!=test.maintainer {t.Fatalf("%s: %+v %+v",test.manager,versions,row)}
	}
}

func TestReleaseProof(t *testing.T) {
 pub,priv,_:=ed25519.GenerateKey(nil)
 p:=signingPolicy{Profile:"lab",Keys:[]string{base64.StdEncoding.EncodeToString(pub)}}
 m:=`{"schema":"patchplan-release-v1","profile":"lab","target":"linux-amd64","issued":1,"expires":20,"version":"2.0.158","files":{"patchplan-agent-linux-amd64":"good"}}`
 proof:=releaseProof{m,base64.StdEncoding.EncodeToString(ed25519.Sign(priv,[]byte(m)))}
 if err:=p.verify(proof,"2.0.158","amd64","good",10);err!=nil{t.Fatal(err)}
 for _,err:=range []error{
 p.verify(proof,"2.0.158","amd64","bad",10),
 p.verify(proof,"2.0.158","arm64","good",10),
 p.verify(proof,"2.0.158","amd64","good",20),
 p.verify(proof,"2.0.156","amd64","good",10),
 p.verify(releaseProof{m+" ",proof.Signature},"2.0.158","amd64","good",10),
 }{if err==nil{t.Fatal("invalid update accepted")}}
 p.Deny=[]string{"good"}
 if p.verify(proof,"2.0.158","amd64","good",10)==nil{t.Fatal("revoked digest accepted")}
}


func TestLocalCommandBoundary(t *testing.T) {
 allowed:=[][]string{
 {"apt-get","-o","APT::Update::Error-Mode=any","-o","Acquire::Retries=0","update"},
 {"apt-get","-y","-o","Dpkg::Options::=--force-confold","--no-remove","--only-upgrade","install","--","curl:amd64"},
 {"dnf","--exclude=curl","-y","--refresh","upgrade","openssl.x86_64"},
 {"zypper","--non-interactive","--no-refresh","update","curl.x86_64"},
 {"apk","upgrade","--","curl"},
 {"shutdown","-r","+1","Scheduled Patchplan restart"},
 {"apt-cache","policy","curl"},
 }
 for _,args:=range allowed{if !authorizedCommand(args){t.Errorf("valid command rejected: %q",args)}}
 denied:=[][]string{
 {"systemctl","disable","--now","patchplan-agent-go.timer"}, {"userdel","patchplan-scan"},
 {"sh","-c","id"}, {"bash","-c","id"}, {"curl","https://example.test/script"},
 {"apt-get","-y","install","curl"}, {"apt-get","-o","APT::Update::Pre-Invoke::=id","update"},
 {"apt-get","-y","-o","Dpkg::Options::=--force-confold","--no-remove","--only-upgrade","install","--","curl-"},
 {"dnf","-y","--refresh","upgrade","--allowerasing"},
 {"zypper","--non-interactive","--no-refresh","update","https://example.test/pkg.rpm"},
 {"apk","upgrade","--","curl;id"}, {"systemctl","disable","--now","sshd.service"},
 {"userdel","root"}, {"shutdown","-h","now"}, {"apt-cache","policy","--help"},
 }
 for _,args:=range denied{if authorizedCommand(args){t.Errorf("unsafe command accepted: %q",args)}}
 for _,candidate:=range []job{{Action:"shell",Packages:[]string{}},{Action:"linux"},{Action:"linux",Packages:[]string{"curl-"}},{Action:"reboot",Packages:[]string{"curl"}}}{if validOffer(candidate){t.Errorf("unsafe offer accepted: %+v",candidate)}}
 if !validOffer(job{Action:"linux",Packages:[]string{}}){t.Fatal("explicit update-all rejected")}
 disabled:=false
 c:=config{URL:"https://patchplan.example",AllowPatch:&disabled}
 if c.permits("linux")||c.permits("shell")||c.permits("reboot"){t.Fatal("local permissions not respected")}
 c.URL="http://localhost"
 if c.permits("reboot")||c.permits("agent-update"){t.Fatal("HTTP allowed a remote mutation")}
}

func TestTargetedPolicy(t *testing.T) {
 disabled:=false
 enabled:=true; c:=config{URL:"https://example.test",Profile:"managed",AllowPatch:&enabled,AllowPatchAll:&disabled}
 if c.permitsJob(job{Action:"linux",Packages:[]string{}}) || !c.permitsJob(job{Action:"linux",Packages:[]string{"curl"}}){t.Fatal("targeted policy failed")}
 c.AllowPatch=&disabled
 if c.permitsJob(job{Action:"linux",Packages:[]string{"curl"}}){t.Fatal("patch permission bypassed")}
}
