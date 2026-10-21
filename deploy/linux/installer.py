#!/usr/bin/env python3
"""Install an already-built X-Tier release on a native Linux systemd host."""

import argparse
from contextlib import contextmanager
import json
import os
from pathlib import Path
import platform
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import time

sys.dont_write_bytecode = True

from common import (DeployError, PAYLOAD, absolute_path, check_path, copy_regular, digest,
                    read_regular, release_id, verify_release, version_id)


CONFIG = Path("/etc/xtier")
UNIT = Path("/etc/systemd/system/xtierd.service")
LOCK = Path("/run/xtier-installer.lock")
USER = "xtier"
SERVICE = "xtierd.service"
FORMAT = "xtier-linux-systemd-v1"
COMMAND_PATH = "/usr/sbin:/usr/bin:/sbin:/bin"


def run(argv, *, timeout=45, check=True):
    # No shell interpolation, inherited application variables or secret output.
    result = subprocess.run(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE, timeout=timeout,
                            env={"PATH": COMMAND_PATH, "LANG": "C", "LC_ALL": "C"})
    if check and result.returncode:
        raise DeployError(f"{Path(argv[0]).name} {argv[1] if len(argv) > 1 else ''} failed (exit {result.returncode}); inspect the service journal locally")
    return result


def sync_dir(directory):
    fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def atomic_file(path, data, mode=0o600):
    check_path(path.parent, root_owned=True)
    if path.exists() or path.is_symlink():
        check_path(path, root_owned=True)
        read_regular(path, 65536)
    fd, temporary = tempfile.mkstemp(prefix=".xtier-write-", dir=path.parent)
    try:
        os.fchmod(fd, mode)
        with os.fdopen(fd, "wb") as output:
            output.write(data)
            output.flush()
            os.fsync(output.fileno())
        os.replace(temporary, path)
        sync_dir(path.parent)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


def atomic_json(path, value):
    atomic_file(path, (json.dumps(value, sort_keys=True) + "\n").encode())


def metadata(path):
    check_path(path, root_owned=True)
    return json.loads(read_regular(path, 65536))


@contextmanager
def installer_lock():
    import fcntl
    check_path(LOCK.parent, root_owned=True)
    fd = os.open(LOCK, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_nlink != 1 or info.st_mode & 0o077:
            raise DeployError("installer lock has unsafe ownership/type/permissions")
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise DeployError("another X-Tier installer is running") from None
        yield
    finally:
        os.close(fd)


def selected_release(prefix, name):
    """Only these two installer-owned, relative symlinks are permitted."""
    pointer = prefix / name
    try:
        info = pointer.lstat()
    except FileNotFoundError:
        return None
    if not stat.S_ISLNK(info.st_mode) or info.st_uid != 0:
        raise DeployError(f"{name} must be an installer-owned symlink")
    target = os.readlink(pointer)
    if not target.startswith("releases/") or target.count("/") != 1:
        raise DeployError(f"invalid {name} release target")
    chosen = version_id(target.split("/")[1])
    check_path(prefix / target, root_owned=True)
    return chosen


def select_release(prefix, name, chosen):
    selected_release(prefix, name)  # Reject an unowned/non-link destination.
    if chosen is None:
        (prefix / name).unlink(missing_ok=True)
        sync_dir(prefix)
        return
    version_id(chosen)
    check_path(prefix / "releases" / chosen, root_owned=True)
    temporary = prefix / (".xtier-link-" + os.urandom(12).hex())
    try:
        os.symlink("releases/" + chosen, temporary)
        os.replace(temporary, prefix / name)
        sync_dir(prefix)
    finally:
        temporary.unlink(missing_ok=True)


def verify_installed(prefix, chosen):
    directory = prefix / "releases" / version_id(chosen)
    meta = verify_release(directory, root_owned=True)
    if release_id(meta) != chosen:
        raise DeployError("release directory and manifest identity differ")
    verify_host_arch(meta)
    for path in (directory.parent, directory):
        if not path.stat().st_mode & stat.S_IXOTH:
            raise DeployError("installed release is not traversable by the service user")
    for name in ("xtierd", "xtierctl"):
        if (directory / name).stat().st_mode & 0o005 != 0o005:
            raise DeployError("installed binary is not readable/executable by the service user")
    return meta


def verify_host_arch(meta):
    machine = {"x86_64": "amd64", "aarch64": "arm64"}.get(platform.machine())
    if machine != meta["arch"]:
        raise DeployError("release architecture does not match this Linux host")


def check_private_tree(directory, uid, gid):
    # Existing private data is validated, never recursively chowned or replaced.
    check_path(directory)
    for root, dirs, files in os.walk(directory, followlinks=False):
        for path in [Path(root), *(Path(root) / name for name in dirs + files)]:
            try:
                info = path.lstat()
            except FileNotFoundError:
                continue  # A running daemon can rename an atomic temporary file.
            if (not (stat.S_ISDIR(info.st_mode) or stat.S_ISREG(info.st_mode))
                    or info.st_uid != uid or info.st_gid != gid or info.st_mode & 0o077
                    or (stat.S_ISREG(info.st_mode) and info.st_nlink != 1)):
                raise DeployError(f"private state ownership/type/permissions are unsafe: {path}; migrate deliberately as its current owner")


def service_account(create):
    import grp
    import pwd
    try:
        account = pwd.getpwnam(USER)
    except KeyError:
        if not create:
            raise DeployError("service account is missing") from None
        try:
            grp.getgrnam(USER)
        except KeyError:
            run(["groupadd", "--system", USER])
        shell = next((path for path in ("/usr/sbin/nologin", "/sbin/nologin") if Path(path).is_file()), None)
        if shell is None:
            raise DeployError("nologin shell is unavailable")
        run(["useradd", "--system", "--gid", USER, "--home-dir", str(CONFIG),
             "--no-create-home", "--shell", shell, USER])
        account = pwd.getpwnam(USER)
    try:
        group = grp.getgrnam(USER)
    except KeyError:
        raise DeployError("the existing xtier account has no matching dedicated group") from None
    if account.pw_uid == 0 or group.gr_gid == 0 or account.pw_gid != group.gr_gid or account.pw_dir != str(CONFIG):
        raise DeployError("existing xtier account does not match the dedicated service identity")
    if account.pw_shell not in ("/usr/sbin/nologin", "/sbin/nologin", "/bin/false"):
        raise DeployError("xtier account must have a non-login shell")
    if set(os.getgrouplist(USER, group.gr_gid)) != {group.gr_gid}:
        raise DeployError("xtier must be a dedicated account without supplementary groups")
    return account.pw_uid, group.gr_gid


def render_unit(release, settings):
    text = read_regular(release / "xtierd.service.in", 16384).decode("utf-8")
    substitutions = {
        "@PREFIX@": settings["prefix"], "@CONTROL_PORT@": str(settings["control_port"]),
        "@PRIVATE_DEVICES@": "no" if settings["network_admin"] else "yes",
        "@DEVICE_ALLOW@": "DeviceAllow=/dev/net/tun rw" if settings["network_admin"] else "",
        "@CAPABILITIES@": "CAP_NET_ADMIN" if settings["network_admin"] else "",
    }
    for key, value in substitutions.items():
        if key not in text:
            raise DeployError("service template is missing a required placeholder")
        text = text.replace(key, value)
    if re.search(r"@[A-Z_]+@", text):
        raise DeployError("unresolved service template placeholder")
    return text.encode()


def settings_for(prefix):
    value = metadata(prefix / "installation.json")
    if not isinstance(value, dict) or set(value) != {"format", "prefix", "control_port", "network_admin", "unit_sha256"}:
        raise DeployError("invalid installation metadata")
    if value["format"] != FORMAT or value["prefix"] != str(prefix):
        raise DeployError("installation metadata belongs to another prefix")
    if type(value["network_admin"]) is not bool or type(value["control_port"]) is not int or not 1024 <= value["control_port"] <= 65535:
        raise DeployError("invalid saved service settings")
    if not isinstance(value["unit_sha256"], str) or not re.fullmatch("[0-9a-f]{64}", value["unit_sha256"]):
        raise DeployError("invalid saved service digest")
    return value


def verify_unit(settings):
    check_path(UNIT, root_owned=True)
    if digest(UNIT) != settings["unit_sha256"]:
        raise DeployError("managed service unit changed; restore its original file before upgrading (use systemctl edit for overrides)")


def health(prefix, chosen, settings, uid, budget):
    until = time.monotonic() + budget
    expected_exe = str(prefix / "releases" / chosen / "xtierd")
    while time.monotonic() < until:
        try:
            if run(["systemctl", "is-active", "--quiet", SERVICE], check=False, timeout=3).returncode == 0:
                pid = int(run(["systemctl", "show", "--property=MainPID", "--value", SERVICE], timeout=3).stdout.strip())
                process = Path("/proc") / str(pid)
                if pid > 0 and process.stat().st_uid == uid and os.readlink(process / "exe") == expected_exe:
                    result = run(["runuser", "-u", USER, "--", str(prefix / "releases" / chosen / "xtierctl"),
                                  "--config", str(CONFIG / "xtier.json"), "--control", f"127.0.0.1:{settings['control_port']}",
                                  "--json", "daemon", "status"], check=False, timeout=min(3, max(0.1, until - time.monotonic())))
                    if result.returncode == 0:
                        response = json.loads(result.stdout)
                        status = response.get("daemon", {})
                        if (response.get("ok") is True and status.get("state") == "running"
                                and status.get("config_path") == str(CONFIG / "xtier.json")
                                and not status.get("web_addr") and status.get("rendr", {}).get("state") == "running"
                                and status.get("xray", {}).get("state") == "running"):
                            return
        except (OSError, ValueError, DeployError, subprocess.TimeoutExpired):
            pass
        time.sleep(min(0.5, max(0, until - time.monotonic())))
    raise DeployError("daemon health check failed; no CLI output or credentials were logged")


def check_journal(value):
    fields = {"format", "old", "target", "previous", "was_enabled", "was_active", "fresh"}
    if not isinstance(value, dict) or set(value) != fields or value["format"] != FORMAT:
        raise DeployError("invalid installer transaction journal")
    for key in ("old", "target", "previous"):
        if value[key] is not None:
            version_id(value[key])
    for key in ("was_enabled", "was_active", "fresh"):
        if type(value[key]) is not bool:
            raise DeployError("invalid installer journal state")
    if (value["old"] is None) != value["fresh"]:
        raise DeployError("inconsistent installer journal identity")
    return value


def restore_transaction(prefix, settings, journal, uid, budget):
    # Verify the previous release before moving any link back to it.
    if journal["old"]:
        verify_installed(prefix, journal["old"])
    if UNIT.exists():
        verify_unit(settings)
        run(["systemctl", "daemon-reload"])
        run(["systemctl", "stop", SERVICE])
    elif not journal["fresh"]:
        raise DeployError("previous service unit is missing; refusing incomplete rollback")
    select_release(prefix, "current", journal["old"])
    select_release(prefix, "previous", journal["previous"])
    if journal["fresh"]:
        run(["systemctl", "disable", SERVICE], check=False)
        if UNIT.exists():
            verify_unit(settings)
            UNIT.unlink()
            sync_dir(UNIT.parent)
        run(["systemctl", "daemon-reload"])
    else:
        run(["systemctl", "daemon-reload"])
        run(["systemctl", "enable" if journal["was_enabled"] else "disable", SERVICE])
        # If an old daemon existed, restart it after a failed upgrade even when
        # the caller had stopped it before the attempted release operation.
        run(["systemctl", "restart", SERVICE])
        health(prefix, journal["old"], settings, uid, budget)
        if not journal["was_active"]:
            run(["systemctl", "stop", SERVICE])
    (prefix / "transaction.json").unlink()
    sync_dir(prefix)


def copy_release(source, prefix, meta, manifest_digest):
    releases = prefix / "releases"
    releases.mkdir(mode=0o755, exist_ok=True)
    check_path(releases, root_owned=True)
    releases.chmod(0o755)
    chosen = release_id(meta)
    target = releases / chosen
    if target.exists() or target.is_symlink():
        verify_installed(prefix, chosen)
        if digest(target / "SHA256SUMS") != manifest_digest:
            raise DeployError("release version already exists with different contents")
        return chosen
    temporary = Path(tempfile.mkdtemp(prefix=".xtier-stage-", dir=releases))
    try:
        for name in (*PAYLOAD, "SHA256SUMS"):
            file = temporary / name
            copy_regular(source / name, file, 0o755 if name in ("xtierd", "xtierctl", "install.sh") else 0o644)
        verify_release(temporary, root_owned=True)
        if digest(temporary / "SHA256SUMS") != manifest_digest:
            raise DeployError("artifact manifest changed after initial verification")
        temporary.chmod(0o755)
        sync_dir(temporary)
        os.rename(temporary, target)
        sync_dir(releases)
    finally:
        if temporary.exists():
            # Only this process's freshly created directory is removed here.
            for file in temporary.iterdir():
                file.unlink()
            temporary.rmdir()
    return chosen


def uninstall(prefix, settings):
    verify_unit(settings)
    # Validate all deletion targets before stopping the service. Never recurse
    # through unknown files, symlinks, state directories or foreign releases.
    allowed = {"releases", "current", "previous", "installation.json"}
    if any(item.name not in allowed for item in prefix.iterdir()):
        raise DeployError("prefix has unknown files; preserving them and refusing uninstall")
    releases = prefix / "releases"
    check_path(releases, root_owned=True)
    managed = list(releases.iterdir())
    for directory in managed:
        verify_installed(prefix, directory.name)
    selected_release(prefix, "current")
    selected_release(prefix, "previous")
    run(["systemctl", "disable", "--now", SERVICE])
    UNIT.unlink()
    sync_dir(UNIT.parent)
    run(["systemctl", "daemon-reload"])
    for name in ("current", "previous"):
        (prefix / name).unlink(missing_ok=True)
    for directory in managed:
        for file in (*PAYLOAD, "SHA256SUMS"):
            (directory / file).unlink()
        directory.rmdir()
    releases.rmdir()
    (prefix / "installation.json").unlink()
    prefix.rmdir()
    print("Service and managed binaries removed. /etc/xtier, its private state, and the xtier account were preserved.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("install", "upgrade", "rollback", "uninstall"))
    parser.add_argument("--prefix", default="/opt/xtier")
    parser.add_argument("--artifacts", help="absolute extracted release directory (install/upgrade)")
    parser.add_argument("--release", help="installed release directory ID (rollback; defaults to previous)")
    parser.add_argument("--control-port", type=int, help="install only; loopback CLI port, default 19090")
    parser.add_argument("--network-admin", action="store_true", help="install only; explicitly grant CAP_NET_ADMIN and /dev/net/tun")
    parser.add_argument("--health-timeout", type=int, default=30, help="5-300 seconds, default 30")
    args = parser.parse_args()
    if args.action in ("install", "upgrade") and not args.artifacts:
        parser.error("--artifacts is required for install/upgrade")
    if args.action not in ("install", "upgrade") and args.artifacts:
        parser.error("--artifacts is only valid for install/upgrade")
    if args.release and args.action != "rollback":
        parser.error("--release is only valid for rollback")
    if args.action != "install" and (args.control_port is not None or args.network_admin):
        parser.error("--control-port and --network-admin are install-only settings")
    if not 5 <= args.health_timeout <= 300 or (args.control_port is not None and not 1024 <= args.control_port <= 65535):
        parser.error("invalid health timeout or control port")
    if sys.platform != "linux" or os.geteuid() != 0:
        raise DeployError("installation actions require root on a native Linux systemd host")
    for command in ("systemctl", "runuser", "useradd", "groupadd"):
        if shutil.which(command, path=COMMAND_PATH) is None:
            raise DeployError(f"required host command is missing: {command}")
    if not Path("/run/systemd/system").is_dir():
        raise DeployError("systemd is not running on this host")
    manager_version = re.match(rb"systemd ([0-9]+)", run(["systemctl", "--version"], timeout=3).stdout)
    if manager_version is None or int(manager_version[1]) < 247:
        raise DeployError("this service profile requires systemd 247 or newer")
    prefix = absolute_path(args.prefix)
    if prefix.parts[1] in ("root", "home", "tmp", "run", "dev", "proc", "sys") or prefix == Path("/var/tmp") or Path("/var/tmp") in prefix.parents:
        raise DeployError("prefix is inside a temporary, virtual or service-sandbox-inaccessible directory")
    for reserved in (CONFIG, UNIT.parent, LOCK.parent):
        if prefix == reserved or prefix in reserved.parents or reserved in prefix.parents:
            raise DeployError("binary prefix overlaps a protected state/service/runtime directory")
    check_path(prefix, root_owned=True, allow_missing=True)
    check_path(UNIT.parent, root_owned=True)
    source = None
    if args.artifacts:
        source = absolute_path(args.artifacts)
        if source == prefix or prefix in source.parents:
            raise DeployError("artifact source must be outside the installation prefix")
        check_path(source)
        manifest_digest = digest(source / "SHA256SUMS")
        release = verify_release(source)
        if digest(source / "SHA256SUMS") != manifest_digest:
            raise DeployError("artifact manifest changed during initial verification")
        verify_host_arch(release)
    with installer_lock():
        check_path(prefix, root_owned=True, allow_missing=True)
        fresh = not (prefix / "installation.json").exists()
        if fresh and args.action != "install":
            raise DeployError("no managed installation exists at this prefix")
        if fresh:
            if UNIT.exists() or UNIT.is_symlink():
                raise DeployError("an existing xtierd.service is not owned by this installation")
            if prefix.exists() and any(prefix.iterdir()):
                raise DeployError("initial prefix must be absent or empty")
            prefix.mkdir(mode=0o755, parents=True, exist_ok=True)
            prefix.chmod(0o755)
            check_path(prefix, root_owned=True)
            settings = {"format": FORMAT, "prefix": str(prefix), "control_port": args.control_port or 19090,
                        "network_admin": args.network_admin, "unit_sha256": "0" * 64}
            # Persist ownership before copying a release so an interrupted
            # first installation can safely retry without discarding staging.
            atomic_json(prefix / "installation.json", settings)
        else:
            settings = settings_for(prefix)
            if args.action == "install" and selected_release(prefix, "current") is not None:
                raise DeployError("already installed; use upgrade")
        for ancestor in [prefix, *prefix.parents]:
            if not ancestor.stat().st_mode & stat.S_IXOTH:
                raise DeployError(f"service account cannot traverse binary directory: {ancestor}")
        uid, gid = service_account(create=args.action == "install")
        check_path(CONFIG.parent, root_owned=True)
        if not CONFIG.exists():
            CONFIG.mkdir(mode=0o700)
            os.chown(CONFIG, uid, gid)
        check_private_tree(CONFIG, uid, gid)
        if (prefix / "transaction.json").exists():
            journal = check_journal(metadata(prefix / "transaction.json"))
            print("Recovering the interrupted release operation before proceeding.")
            restore_transaction(prefix, settings, journal, uid, args.health_timeout)
        old = selected_release(prefix, "current")
        previous = selected_release(prefix, "previous")
        if old:
            verify_installed(prefix, old)
            verify_unit(settings)
        elif UNIT.exists():
            verify_unit(settings)
        elif args.action != "install":
            raise DeployError("installation has no active release; rerun install")
        if args.action == "uninstall":
            uninstall(prefix, settings)
            return
        if args.action == "rollback":
            target = args.release or previous
            if not target:
                raise DeployError("no previous release is recorded; specify --release")
            verify_installed(prefix, target)
        else:
            target = copy_release(source, prefix, release, manifest_digest)
        if target == old:
            raise DeployError("requested release is already active")
        if not old:
            import hashlib
            content = render_unit(prefix / "releases" / target, settings)
            settings["unit_sha256"] = hashlib.sha256(content).hexdigest()
            atomic_json(prefix / "installation.json", settings)
        journal = {"format": FORMAT, "old": old, "target": target, "previous": previous,
                   "was_enabled": run(["systemctl", "is-enabled", "--quiet", SERVICE], check=False).returncode == 0,
                   "was_active": run(["systemctl", "is-active", "--quiet", SERVICE], check=False).returncode == 0,
                   "fresh": old is None}
        atomic_json(prefix / "transaction.json", journal)
        try:
            if not old:
                atomic_file(UNIT, content, 0o644)
                run(["systemctl", "daemon-reload"])
            # Recheck immutable, root-owned staging immediately before switch.
            verify_installed(prefix, target)
            run(["systemctl", "stop", SERVICE])
            select_release(prefix, "current", target)
            run(["systemctl", "daemon-reload"])
            run(["systemctl", "enable" if old is None or journal["was_enabled"] else "disable", SERVICE])
            run(["systemctl", "restart", SERVICE])
            health(prefix, target, settings, uid, args.health_timeout)
            select_release(prefix, "previous", old)
            (prefix / "transaction.json").unlink()
            sync_dir(prefix)
        except BaseException as failure:
            print("Release activation failed; restoring the previous binary selection.", file=sys.stderr)
            try:
                restore_transaction(prefix, settings, journal, uid, args.health_timeout)
            except BaseException as rollback_error:
                raise DeployError("automatic rollback could not complete; transaction.json was preserved; inspect the service and rerun the installer to retry recovery") from rollback_error
            raise DeployError("release activation failed; previous service state restored and /etc/xtier preserved") from failure
        print(f"Healthy release selected: {target}")
        print(f"CLI: runuser -u xtier -- {prefix}/current/xtierctl --config /etc/xtier/xtier.json --control 127.0.0.1:{settings['control_port']} daemon status")


if __name__ == "__main__":
    try:
        main()
    except (DeployError, OSError, ValueError, subprocess.TimeoutExpired) as error:
        print(f"xtier-install: {error}", file=sys.stderr)
        sys.exit(1)
