#!/usr/bin/python3 -I
"""Remove the local Patchplan Go agent, never the OS package manager or independent trust."""
import argparse
import contextlib
import fcntl
import os
import shutil
import stat
import subprocess
from pathlib import Path

C = Path('/etc/patchplan-agent')
S = Path('/var/lib/patchplan-agent')
RUNTIME = Path('/usr/local/lib/patchplan-agent-go')
UNITS = Path('/etc/systemd/system')
TIMERS = ('patchplan-agent-go.timer', 'patchplan-local.timer')
SERVICES = ('patchplan-agent-go.service', 'patchplan-local.service', 'patchplan-activate.service')


def require(ok, message):
    if not ok:
        raise RuntimeError(message)


def exists(path):
    return os.path.lexists(path)


def protected(path, directory=False):
    for i, item in enumerate((path, *path.parents)):
        st = item.lstat()
        require(st.st_uid == 0 and not st.st_mode & 0o022 and
                (stat.S_ISDIR(st.st_mode) if i or directory else stat.S_ISREG(st.st_mode)),
                'Unsafe ownership, permissions or file type: ' + str(item))


def run(*args):
    return subprocess.run(args, check=True, text=True, stdout=subprocess.PIPE, timeout=60).stdout


def remove_file(path):
    if exists(path):
        protected(path)
        path.unlink()


def lock_file(stack, path):
    if not exists(path.parent):
        return
    protected(path.parent, directory=True)
    handle = stack.enter_context(os.fdopen(os.open(path, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600), 'r+b'))
    protected(path)
    fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)


def systemd_units():
    result = run('systemctl','list-unit-files','--no-legend','--no-pager')
    return {line.split()[0] for line in result.splitlines() if line.strip()}


def uninstall():
    openrc = bool(shutil.which('rc-service') and shutil.which('rc-update') and exists(Path('/etc/init.d/patchplan-agent-go')))
    systemd = exists(Path('/run/systemd/system'))
    require(openrc or systemd or not (exists(RUNTIME) or exists(C/'runner.json')), 'Cannot safely identify the active service manager')
    for directory in (C, S, RUNTIME):
        if exists(directory):
            protected(directory, directory=True)
    if systemd:
        units = systemd_units()
        for name in TIMERS:
            if name in units:
                run('systemctl','disable','--now',name)
        for name in SERVICES:
            state = run('systemctl','show',name,'--property=ActiveState','--value').strip() if name in units else 'inactive'
            require(state in ('inactive','failed'), name + ' is busy; timers remain disabled; retry after maintenance')
    # Match the native controller's lock order. Never abort an active package transaction.
    with contextlib.ExitStack() as stack:
        lock_file(stack,C/'native.lock')
        lock_file(stack,S/'lock')
        require(not any(exists(S/name) for name in ('pending.json','go-migration.pending')), 'Pending maintenance journal: reconcile on the host before removal')
        if openrc:
            # The loop is idle while its job lock is held by this process.
            if 'patchplan-agent-go' in run('rc-update','show','default'):
                run('rc-update','del','patchplan-agent-go','default')
            state=subprocess.run(['rc-service','patchplan-agent-go','status'],capture_output=True,text=True,timeout=60)
            if state.returncode==0:run('rc-service','patchplan-agent-go','stop')
            elif 'stopped' not in state.stdout.lower():raise RuntimeError('Cannot confirm OpenRC agent is stopped')
        if systemd:
            for name in (*TIMERS,*SERVICES):
                if name in units:
                    run('systemctl','disable',name) if name in TIMERS else None
                    # Failed state is local to these units only.
                    subprocess.run(['systemctl','reset-failed',name],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,check=False)
                remove_file(UNITS/name)
            dropin=UNITS/'patchplan-agent-go.service.d'
            remove_file(dropin/'native.conf')
            if exists(dropin):
                protected(dropin,directory=True)
                if not any(dropin.iterdir()):dropin.rmdir()
            run('systemctl','daemon-reload')
            remove_file(Path('/var/lib/systemd/timers/stamp-patchplan-agent-go.timer'))
        for p in (Path('/etc/init.d/patchplan-agent-go'),Path('/etc/periodic/15min/patchplan'),
                  Path('/usr/local/sbin/patchplan-agent'),Path('/usr/local/sbin/patchplan-configure-guard'),
                  C/'runner.json',C/'native.json',C/'native-last.json',S/'release-check.request'):
            remove_file(p)
        if exists(RUNTIME):
            protected(RUNTIME,directory=True)
            # Only the dedicated runtime directory, not /usr/local/lib itself.
            require(shutil.rmtree.avoids_symlink_attacks,'Safe directory removal unavailable')
            shutil.rmtree(RUNTIME)
        marker=S/'owns-scan-account'
        if exists(marker):
            protected(marker)
            import pwd
            try:
                pwd.getpwnam('patchplan-scan')
            except KeyError:
                pass
            else:
                run('userdel','patchplan-scan')
            marker.unlink()
    require(not exists(RUNTIME) and not exists(C/'runner.json') and not exists(C/'native.json'), 'Runtime remains')
    print('Local runtime removed. Independent Guard, TUF state, approved release pins and diagnostics retained.')
    print('Remove the inert patchplan-agent-release package with your local package manager if desired.')
    print('In Patchplan confirm local removal, or keep the host and issue a new enrollment code.')


if __name__ == '__main__':
    ap=argparse.ArgumentParser(description=__doc__,allow_abbrev=False)
    ap.add_argument('--confirm',action='store_true',help='Explicitly remove the local agent runtime and credentials')
    args=ap.parse_args()
    if not args.confirm:ap.error('Use --confirm to uninstall; no changes made')
    try:
        require(os.geteuid()==0,'Root required')
        os.umask(0o077)
        os.environ.clear()
        os.environ.update(PATH='/usr/sbin:/usr/bin:/sbin:/bin',HOME='/root',LC_ALL='C')
        uninstall()
    except (OSError, RuntimeError, subprocess.SubprocessError) as e:
        raise SystemExit('Removal incomplete: '+str(e))
