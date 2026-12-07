#!/usr/bin/env python3
"""Poll a Patchplan server for Linux patch and reboot jobs."""
import base64
import configparser
import datetime
import errno
import fcntl
import gzip
import json
import os
import pwd
import ssl
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import time
from urllib import error, parse, request

AGENT_VERSION = "2.0.81"
CONFIG = Path("/etc/patchplan-agent/runner.json")
TRIVY_MANAGED = CONFIG.with_name("manage-trivy")
STATE = Path("/var/lib/patchplan-agent")
BOOT = Path("/proc/sys/kernel/random/boot_id")
PACKAGE = re.compile(r"[A-Za-z0-9][A-Za-z0-9.+_:-]{0,119}")


class NoRedirect(request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def validate_server_url(url, allow_http=False):
    target = parse.urlsplit(url)
    loopback = target.hostname in {"localhost", "127.0.0.1", "::1"}
    allowed_protocol = target.scheme == "https" or (
        target.scheme == "http" and (allow_http or loopback)
    )
    if (not allowed_protocol or not target.hostname or target.username is not None
            or target.password is not None or target.path not in ("", "/")
            or target.query or target.fragment):
        raise ValueError("Enter an HTTPS origin without a path. LAN HTTP requires explicit test mode.")
    return url.rstrip("/")


def api(config, endpoint, data):
    url = config["url"].rstrip("/") + "/api/runner/" + endpoint
    req = request.Request(url, data=json.dumps(data).encode(), method="POST", headers={
        "Content-Type": "application/json",
        "Authorization": "Bearer " + config["token"],
    })
    handlers = [NoRedirect, request.ProxyHandler({})]
    if config.get("clientCert"):
        context = ssl.create_default_context(cafile=config.get("caFile") or None)
        context.load_cert_chain(config["clientCert"], config["clientKey"])
        handlers.append(request.HTTPSHandler(context=context))
    with request.build_opener(*handlers).open(req, timeout=30) as reply:
        raw = reply.read(262145)
        if len(raw) > 262144:
            raise ValueError("The server response exceeded the size limit.")
        return json.loads(raw)


def save(path, data):
    temporary = path.with_suffix(".tmp")
    with temporary.open("w") as out:
        json.dump(data, out)
        out.flush()
        os.fsync(out.fileno())
    temporary.replace(path)
    directory = os.open(path.parent, os.O_DIRECTORY)
    try:
        os.fsync(directory)
    finally:
        os.close(directory)


def output(argv):
    return subprocess.check_output(argv, text=True, timeout=90, stderr=subprocess.STDOUT)


def run(argv, environment=None):
    env = {**os.environ, "LC_ALL": "C", "DEBIAN_FRONTEND": "noninteractive"}
    if environment:
        env.update(environment)
    with tempfile.TemporaryFile() as log:
        process = subprocess.run(argv, env=env, stdin=subprocess.DEVNULL,
                                 stdout=log, stderr=subprocess.STDOUT)
        log.seek(max(0, log.tell() - 5400))
        return process.returncode, log.read().decode(errors="replace").strip()


def installed_packages(debian):
    if debian:
        rows = output(["dpkg-query", "-W", "-f=${db:Status-Abbrev}\t${binary:Package}\t${Version}\n"])
        return dict(line.split("\t")[1:] for line in rows.splitlines() if line.startswith("ii "))
    rows = output(["rpm", "-qa", "--qf", "%{NAME}.%{ARCH}\t%{EPOCHNUM}:%{VERSION}-%{RELEASE}\n"])
    packages = {}
    for line in rows.splitlines():
        name, version = line.split("\t", 1)
        packages.setdefault(name, []).append(version)
    return {name: ", ".join(sorted(versions)) for name, versions in packages.items()}


def result(state, message, installed="", reboot=False):
    return dict(state=state, message=message, installed=installed, reboot=reboot)


def patch(raw, excluded=None):
    if not isinstance(raw, list) or len(raw) > 50 or not all(isinstance(p, str) and PACKAGE.fullmatch(p) for p in raw):
        return result("failed", "Invalid package list.")
    from patchplan_inventory import apk_installed, package_manager
    manager = package_manager()
    if not manager:
        return result("failed", "This Linux distribution or package manager is unsupported.")
    binary = Path(manager).name
    excluded = excluded or []
    if not isinstance(excluded, list) or not all(isinstance(p, str) and PACKAGE.fullmatch(p) for p in excluded):
        return result("action", "Invalid package exceptions.")
    debian = binary == "apt-get"
    read_packages = apk_installed if binary == "apk" else lambda: installed_packages(debian)
    before = read_packages()
    if not before:
        return result("failed", "Could not read the installed package database.")
    names = set(before)
    if debian:
        names.update(name.split(":")[0] for name in before)
    elif binary != "apk":
        names.update(name.rsplit(".", 1)[0] for name in before)
    missing = [name for name in raw if name not in names]
    if missing:
        return result("action", "Packages are not installed or could not be identified: " + ", ".join(missing))
    if debian:
        rc, message = run(["apt-get", "-o", "APT::Update::Error-Mode=any", "update"])
        if rc:
            return result("failed", "APT could not refresh the package indexes.\n" + message)
        args = ["apt-get", "-y", "-o", "Dpkg::Options::=--force-confold", "--no-remove"]
        args += ["--only-upgrade", "install", "--", *raw] if raw else ["upgrade"]
    elif binary in ("apk", "zypper"):
        refresh = [manager, "update"] if binary == "apk" else [manager, "--non-interactive", "refresh"]
        rc, message = run(refresh)
        if rc:
            return result("failed", "Could not refresh the package indexes.\n" + message)
        args = [manager, "upgrade"] if binary == "apk" else [manager, "--non-interactive", "--no-refresh", "update"]
        args += ["--", *raw] if raw else []
    else:
        args = [manager, "-y", "--refresh", "upgrade", *(["--", *raw] if raw else [])]
    if excluded and binary == "zypper":
        # Give only this solver process a private locks file. Preserve the
        # system's existing locks and the rest of its zypp configuration.
        source = Path(os.environ.get("ZYPP_CONF", "/etc/zypp/zypp.conf"))
        config = configparser.RawConfigParser(strict=False)
        config.optionxform = str
        if source.exists():
            with source.open() as stream:
                config.read_file(stream)
        if not config.has_section("main"):
            config.add_section("main")
        with tempfile.TemporaryDirectory() as temporary:
            locks = Path(temporary) / "locks"
            original = Path(config.get("main", "locksfile.path", fallback="/etc/zypp/locks"))
            if not original.is_absolute() or "{" in str(original):
                return result("action", "Cannot resolve the configured libzypp locks file.")
            locks.write_bytes(original.read_bytes() if original.exists() else b"")
            with locks.open("a") as out:
                for package in excluded:
                    name = package.rsplit(".", 1)[0] if package in before else package
                    out.write(f"\n\ntype: package\nsolvable_name: {name}\nmatch_type: exact\ncase_sensitive: on\n")
            config.set("main", "locksfile.path", str(locks))
            config.set("main", "locksfile.apply", "true")
            settings = Path(temporary) / "zypp.conf"
            with settings.open("w") as out:
                config.write(out)
            rc, message = run(args, {"ZYPP_CONF": str(settings)})
    elif excluded and debian:
        # Keep the existing APT preferences and preferences.d. Pin excluded
        # packages for this invocation only, including dependency resolution.
        with tempfile.NamedTemporaryFile(mode="wb") as pins:
            preferences = Path("/etc/apt/preferences")
            for package in excluded:
                pins.write(f"\n\nPackage: {package}\nPin: version *\nPin-Priority: -1\n".encode())
            if preferences.exists():
                pins.write(b"\n" + preferences.read_bytes())
            pins.flush()
            rc, message = run([args[0], "-o", "Dir::Etc::preferences=" + pins.name, *args[1:]])
    else:
        if excluded and binary == "apk":
            held = set(excluded)
            if raw:
                held.update(set(before).difference(raw))
            args = [manager, "upgrade", "--no-self-upgrade", "--ignore", "--", *sorted(held)]
        elif excluded:
            args[1:1] = ["--exclude=" + package for package in excluded]
        rc, message = run(args)
    after = read_packages()
    changes = "\n".join(f"{name} {before.get(name, '–')} → {version}"
                        for name, version in sorted(after.items()) if before.get(name) != version)
    reboot = Path("/run/reboot-required").is_file()
    if binary == "apk" and any(name.startswith("linux-") and before.get(name) != version for name,version in after.items()):
        reboot = True
    if binary == "zypper" and rc == 102:
        reboot = True
        rc = 0
    if rc:
        return result("failed", f"The package manager exited with code {rc}.\n{message}", changes, reboot)
    if changes:
        return result("installed", "The package database changed after the update.\n" + message, changes, reboot)
    return result("noop", "No package versions changed.\n" + message, reboot=reboot)


def deliver(config, journal_path, entry):
    try:
        api(config, "report", {"id": entry["id"], **entry["result"]})
    except error.HTTPError as exc:
        # A terminal API rejection requires operator review. Keep it visible locally.
        if exc.code in (400, 404):
            rejected = journal_path.with_name("rejected-" + entry["id"] + ".json")
            journal_path.replace(rejected)
            print(f"The result for {entry['id']} was rejected and saved in {rejected}.", file=sys.stderr)
            return
        raise
    journal_path.unlink(missing_ok=True)


def inventory():
    account = pwd.getpwnam("patchplan-scan")
    if account.pw_uid == 0 or account.pw_gid == 0 or Path(account.pw_shell).name not in {"nologin", "false"}:
        raise ValueError("The inventory account must be unprivileged and have no login shell.")
    freshness = "unknown"
    from patchplan_inventory import execute, package_manager, refresh_apt
    manager = package_manager()
    binary = Path(manager).name if manager else ""
    if binary == "apt-get":
        freshness = "fresh" if refresh_apt() else "stale"
    elif binary in ("apk", "zypper"):
        command = [manager, "update"] if binary == "apk" else [manager, "--non-interactive", "refresh"]
        code, _ = execute(command, 75)
        freshness = "fresh" if code == 0 else "stale"

    def drop_privileges():
        os.setgroups([])
        os.setgid(account.pw_gid)
        os.setuid(account.pw_uid)

    with tempfile.TemporaryDirectory(prefix="patchplan-scan-") as home:
        os.chown(home, account.pw_uid, account.pw_gid)
        env = {"HOME": home, "XDG_CACHE_HOME": home, "TMPDIR": home, "PATH": os.defpath + ":/usr/sbin:/sbin", "LC_ALL": "C"}
        raw = subprocess.check_output(
            ["/usr/bin/python3", str(Path(__file__).with_name("patchplan_inventory.py")), freshness],
            env=env, cwd="/", timeout=300, preexec_fn=drop_privileges)
    if len(raw) > 950000:
        raise ValueError("The inventory exceeded the size limit.")
    return json.loads(raw)


def uninstall(config, request_id):
    success, detail = False, ""
    try:
        # Keep the credentials in memory to acknowledge removal after cleanup.
        if config.get("init") == "openrc":
            service = Path("/etc/init.d/patchplan-agent")
            enabled = Path("/etc/runlevels/default/patchplan-agent")
            if enabled.is_symlink():
                subprocess.run(["rc-update", "del", "patchplan-agent", "default"], check=True, timeout=30)
            service.unlink(missing_ok=True)
            Path("/run/patchplan-agent.pid").unlink(missing_ok=True)
        else:
            subprocess.run(["systemctl", "disable", "--now", "patchplan-agent.timer"],
                           check=True, timeout=30)
            for unit in ("patchplan-agent.timer", "patchplan-agent.service"):
                Path("/etc/systemd/system", unit).unlink(missing_ok=True)
            subprocess.run(["systemctl", "daemon-reload"], check=True, timeout=30)
        app = Path("/usr/local/lib/patchplan-agent")
        for file in ("runner.py", "patchplan_inventory.py"):
            (app / file).unlink(missing_ok=True)
        cache = app / "__pycache__"
        if cache.is_dir() and not cache.is_symlink():
            for match in cache.glob("patchplan_inventory.*.pyc"):
                match.unlink()
        owned = STATE / "owns-scan-account"
        if owned.is_file():
            try:
                pwd.getpwnam("patchplan-scan")
            except KeyError:
                pass
            else:
                subprocess.run(["userdel", "patchplan-scan"], check=True, timeout=30)
            owned.unlink()
        for path in [*STATE.glob("rejected-*.json"), STATE / "pending.tmp", STATE / "pending.json", STATE / "lock", TRIVY_MANAGED, CONFIG]:
            path.unlink(missing_ok=True)
        for directory in (cache, app, STATE, CONFIG.parent):
            try:
                directory.rmdir()
            except FileNotFoundError:
                pass
            except OSError as exc:
                if exc.errno not in (errno.ENOTEMPTY, errno.EEXIST):
                    raise
        success = True
    except (OSError, subprocess.SubprocessError) as exc:
        detail = "Local uninstall failed (" + type(exc).__name__ + ")."
    payload = {"removalResult": {"id": request_id, "ok": success, "detail": detail}}
    for attempt in range(3):
        try:
            api(config, "poll", payload)
            return
        except error.HTTPError as exc:
            if success and exc.code == 401:
                return
            if exc.code < 500 or attempt == 2:
                raise
        except OSError:
            if attempt == 2:
                raise
        time.sleep(2)


def update_runtime(config):
    if not config["url"].startswith("https://"):
        return False
    offer = api(config, "poll", {"agentVersion": AGENT_VERSION, "checkAgentUpdate": True}).get("update")
    if not offer:
        return False
    version = offer["version"]
    if (offer["channel"] != "linux" or not re.fullmatch(r"[0-9]{1,6}(\.[0-9]{1,6}){2}", version)
            or tuple(map(int, version.split("."))) <= tuple(map(int, AGENT_VERSION.split(".")))):
        raise ValueError("Invalid runtime release.")
    app = Path(__file__).resolve().parent
    if app != Path("/usr/local/lib/patchplan-agent") or any(
            path.stat().st_uid != 0 or path.stat().st_mode & 0o022 for path in (app, *app.parents)):
        raise ValueError("The runtime directory must be protected by root ownership.")
    targets = {"patchplan_inventory.py": "patchplan_inventory.py", "patchplan-runner.py": "runner.py"}
    with tempfile.TemporaryDirectory(prefix=".update-", dir=app) as directory:
        stage = Path(directory)
        for source, name in targets.items():
            raw = base64.b64decode(offer["files"][source], validate=True)
            compile(raw, name, "exec")
            (stage / name).write_bytes(raw)
            (stage / name).chmod(0o644 if source==name else 0o755)
            shutil.copy2(app / name, stage / (name + ".previous"))
        updated = []
        try:
            for name in targets.values():
                (stage / name).replace(app / name)
                updated.append(name)
        except OSError:
            for name in reversed(updated):
                (stage / (name + ".previous")).replace(app / name)
            raise
    print("Agent runtime updated to " + version)
    return True


def source_version(version, split_release=True):
    epoch, separator, remainder = version.partition(":")
    if not separator:
        epoch, remainder = "", version
    if split_release and "-" in remainder:
        upstream, release = remainder.rsplit("-", 1)
    else:
        upstream, release = remainder, ""
    return upstream, release, epoch


def os_package_evidence():
    from patchplan_inventory import os_release

    info = os_release()
    distro = info.get("ID", "")
    container = ""
    detector = shutil.which("systemd-detect-virt")
    if detector:
        try:
            detected = subprocess.run([detector, "--container"], capture_output=True, text=True, timeout=2)
            if detected.returncode == 0 and detected.stdout.strip().lower() not in {"", "none"}:
                value = detected.stdout.strip().lower()
                container = value if value in {"lxc", "docker", "podman"} else "container"
        except (OSError, subprocess.SubprocessError):
            pass
    if not container:
        for path in ("/run/systemd/container", "/proc/1/environ", "/proc/1/cgroup", "/proc/1/mountinfo", "/proc/self/mountinfo"):
            try:
                data = Path(path).read_bytes().decode("utf-8", "ignore").lower()
            except OSError:
                continue
            if "lxc" in data:
                container = "lxc"
                break
            if "podman" in data or Path("/run/.containerenv").exists():
                container = "podman"
                break
            if "docker" in data or Path("/.dockerenv").exists():
                container = "docker"
                break
            if "kubepods" in data or "containerd" in data or "crio" in data:
                container = "container"
                break
    if not container and (Path("/proc/vz").exists() or Path("/proc/bc").exists()):
        container = "container"
    evidence = {"distro": distro, "release": info.get("VERSION_ID", ""), "arch": os.uname().machine, "runningKernel": os.uname().release,
                "container": container, "state": "complete", "packages": []}
    try:
        if distro in {"debian", "ubuntu"}:
            records = output(["dpkg-query", "-W", "-f=${db:Status-Status}\t${Package}\t${Version}\t${Architecture}\t${source:Package}\t${source:Version}\n"])
            for line in records.splitlines():
                status, name, version, arch, source, src_ver = line.split("\t")
                if status == "installed":
                    evidence["packages"].append([name, version, arch, source, *source_version(src_ver)])
        elif distro == "alpine":
            content = Path("/lib/apk/db/installed").read_text()
            for entry in re.split(r"\n\s*\n", content):
                fields = dict(line.split(":", 1) for line in entry.splitlines() if ":" in line)
                if fields.get("P"):
                    name, version, arch = (fields.get(key, "") for key in ("P", "V", "A"))
                    evidence["packages"].append([name, version, arch, fields.get("o") or name, version, "", ""])
        elif distro in {"rhel", "rocky", "almalinux", "opensuse-leap"}:
            records = output(["rpm", "-qa", "--qf", "%{NAME}\t%{EPOCHNUM}:%{VERSION}-%{RELEASE}\t%{ARCH}\t%{SOURCERPM}\n"])
            for line in records.splitlines():
                name, version, arch, source_rpm = line.split("\t")
                if name == "gpg-pubkey":
                    continue
                source = re.sub(r"\.src\.rpm$", "", source_rpm)
                match = source.rsplit("-", 2)
                if len(match)==3 and source!=source_rpm:
                    src_name, src_ver, src_release = match
                    epoch = source_version(version)[2] if version.split(":", 1)[-1]==f"{src_ver}-{src_release}" else ""
                    evidence["packages"].append([name,version,arch,src_name,src_ver,src_release,epoch])
                else:
                    evidence["state"] = "partial"
                    evidence["packages"].append([name,version,arch,"","","",""])
        else:
            evidence["state"] = "unsupported"
    except (OSError, ValueError, subprocess.SubprocessError):
        evidence.update(state="failed", packages=[])

    allowed = re.compile(r"[A-Za-z0-9._+~:%^-]*")
    for key in ("distro", "release", "arch"):
        if not allowed.fullmatch(evidence[key]) or len(evidence[key])>40:
            evidence[key]=""
            evidence["state"]="unsupported"
    rows = [row for row in evidence["packages"] if all(row[:3]) and all(allowed.fullmatch(value) and
            len(value)<=bound for value, bound in zip(row, (160,160,40,160,160,160,9))) and
            (not row[6] or row[6].isdigit())]
    if len(rows)!=len(evidence["packages"]) or len(rows)>20000:
        evidence["state"]="partial"
    evidence["packages"] = rows[:20000]
    return evidence


def collect_trivy_evidence(config):
    lease = api(config, "poll", {"trivy": {"action": "claim"}}).get("id")
    if not lease:
        return
    account = pwd.getpwnam("patchplan-scan")
    if account.pw_uid == 0 or account.pw_gid == 0 or Path(account.pw_shell).name not in {"nologin", "false"}:
        raise ValueError("OS package collection requires the unprivileged inventory account.")

    def drop_privileges():
        os.setgroups([])
        os.setgid(account.pw_gid)
        os.setuid(account.pw_uid)

    try:
        raw = subprocess.check_output([sys.executable, __file__, "--trivy-evidence"], cwd="/",
            env={"PATH": os.defpath + ":/usr/sbin:/sbin", "LC_ALL": "C"},
            preexec_fn=drop_privileges, timeout=120)
        evidence = json.loads(raw)
    except (OSError, ValueError, subprocess.SubprocessError):
        evidence = {"distro": "", "release": "", "arch": "", "state": "failed", "packages": []}

    while True:
        document = json.dumps(evidence).encode()
        compressed = base64.b64encode(gzip.compress(document)).decode()
        if len(compressed)<=960000 and len(document)<=8*1024*1024:
            break
        evidence["state"]="partial"
        evidence["packages"]=evidence["packages"][:len(evidence["packages"])//2]
    api(config, "poll", {"trivy": {"action": "evidence", "id": lease, "evidence": compressed}})


def work(config, journal_path):
    boot_id = BOOT.read_text().strip()
    entry = json.loads(journal_path.read_text()) if journal_path.exists() else None
    if entry and entry["phase"] != "claiming":
        if entry["phase"] == "reboot":
            if entry["boot"] != boot_id:
                observed = datetime.datetime.now(datetime.timezone.utc).isoformat()
                entry["result"] = result("verified", f"A new boot ID was observed: {observed}.")
            elif time.time() - entry["time"] < 600:
                return
            else:
                entry["result"] = result("unknown", "No new boot ID was observed within ten minutes. Verify the restart before releasing the host.")
        elif entry["phase"] == "executing":
            entry["result"] = result("unknown", "The agent was interrupted. Check package status manually before releasing the host.")
        entry["phase"] = "result"
        save(journal_path, entry)
        deliver(config, journal_path, entry)
        return
    if entry:
        job = entry["job"]
    else:
        poll_data = {"trivyEvidence": True, "packageExceptions": True, "agentVersion": AGENT_VERSION, "wantRepoPackages": bool(shutil.which("apt-get")), "wantInstalledPackages": True, "reserveJob": True, "supportsRemoval": True}
        reply = api(config, "poll", poll_data)
        if reply.get("agentUpdateAvailable"):
            try:
                if update_runtime(config):
                    return
            except (OSError, ValueError, KeyError, TypeError, SyntaxError):
                print("Agent runtime update failed. Check HTTPS connectivity and installed runtime files.", file=sys.stderr)
        if not reply["job"] and not reply.get("removal") and reply.get("inventoryDue"):
            reply = api(config, "poll", {**poll_data, "inventory": inventory()})
            if reply.get("inventoryAccepted") is False:
                print("Patchplan rejected the inventory report.", file=sys.stderr)
        if reply.get("removal"):
            job_id = reply["removal"].get("id", "")
            if not isinstance(job_id,str) or not re.fullmatch(r"[a-f0-9-]{36}",job_id):
                raise ValueError("Invalid host removal identifier.")
            uninstall(config, job_id)
            return
        job = reply["job"]
        if not job:
            if reply.get("trivyDue") and reply.get("trivyMode") == "central":
                collect_trivy_evidence(config)
            return
    if not isinstance(job.get("id"),str) or not re.fullmatch(r"[a-f0-9-]{36}",job["id"]):
        raise ValueError("Invalid job identifier.")
    if job.get("action") not in {"linux","reboot"} or not isinstance(job.get("deadline"),(int,float)):
        raise ValueError("Invalid job action or deadline.")
    if "reservation" in job:
        if not entry:
            save(journal_path, {"id": job["id"], "phase": "claiming", "job": job})
        reply = api(config, "poll", {"claim": {"id": job["id"], "reservation": job["reservation"]}})
        if reply.get("accepted") is False:
            journal_path.unlink(missing_ok=True)
            return
        if reply.get("accepted") is not True:
            raise ValueError("The server did not confirm the job reservation.")
    elif entry:
        raise ValueError("The job journal does not contain its reservation.")
    entry = dict(id=job["id"], phase="executing")
    save(journal_path, entry)
    try:
        if time.time() * 1000 >= job["deadline"]:
            entry["result"] = result("action", "The start window expired before the agent could start the job.")
        elif job["action"] == "reboot":
            entry.update(phase="reboot", boot=boot_id, time=time.time())
            save(journal_path, entry)
            command = ["/sbin/reboot"] if config.get("init") == "openrc" else ["shutdown", "-r", "+1", "Scheduled Patchplan restart"]
            rc, message = run(command)
            if not rc:
                return
            entry["result"] = result("failed", "Could not schedule the restart.\n" + message)
        elif job["action"] == "linux":
            entry["result"] = patch(job["packages"], job.get("excluded"))
        else:
            entry["result"] = result("failed", "The Linux agent does not support this action.")
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        entry["result"] = result("failed", "Job execution or result verification failed: " + str(exc))
    entry["phase"] = "result"
    save(journal_path, entry)
    deliver(config, journal_path, entry)


def main():
    if os.geteuid() != 0:
        raise ValueError("The agent requires root to update packages and restart the host.")
    os.umask(0o077)
    config = json.loads(CONFIG.read_text())
    config["url"] = validate_server_url(config["url"], config.get("allowHttp") is True)
    if not re.fullmatch(r"[a-f0-9]{64}", config["token"]):
        raise ValueError("Invalid agent token.")
    STATE.mkdir(mode=0o700, exist_ok=True)
    with (STATE / "lock").open("a") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return
        work(config, STATE / "pending.json")


if __name__ == "__main__":
    openrc = sys.argv[1:] == ["--openrc"]
    try:
        if sys.argv[1:] == ["--trivy-evidence"]:
            print(json.dumps(os_package_evidence()))
        elif sys.argv[1:] == ["--manage-trivy"]:
            print("Trivy scans now run on the Patchplan server.")
        else:
            main()
    except (KeyError, OSError, ValueError, subprocess.SubprocessError) as unexpected:
        print("Agent:", unexpected, file=sys.stderr)
        if not openrc:
            sys.exit(1)
    if openrc and CONFIG.is_file():
        time.sleep(60)
        os.execv(sys.executable, [sys.executable, __file__, "--openrc"])
