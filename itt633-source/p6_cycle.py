"""Run the existing Phase 6 scripts with credentials held in this process only."""
import builtins
import getpass
import json
import os
from pathlib import Path
import re
import runpy
import sys
from contextlib import ExitStack
from unittest.mock import patch

ROOT = Path("/root/phase6")
os.chdir(ROOT)
os.umask(0o077)
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "legacy-ssh"))
import lab
from netmiko import ConnectHandler

digest = "ca8abfd2c304693d308ee7b58df66d5bc8fffb87c80ff69d30ee82214746e67b"
inv, rules, commands = lab.inputs()
history = []


def main():
    if not sys.stdin.isatty():
        raise SystemExit("Use an interactive AutomationPc terminal")
    ftp = getpass.getpass("FTP password (ftpuser): ")
    password = getpass.getpass("Router password (acladmin): ")
    enable = getpass.getpass("Enable secret (Enter if privileged): ")

    def hidden(prompt):
        if prompt.startswith("FTP password"):
            return ftp
        if prompt.startswith("Router password"):
            return password
        if prompt.startswith("Enable secret"):
            return enable
        raise ValueError("Unexpected credential prompt")

    def visible(prompt):
        if prompt.startswith("Expected SHA256"):
            return digest
        if prompt.startswith("HTTP marker") or prompt.startswith("Router SSH username"):
            return ""
        raise ValueError("Unexpected prompt")

    def stage(script, action, *extra):
        before = set(Path("runs").iterdir())
        rc = 0
        with patch.object(builtins, "input", visible), patch.object(getpass, "getpass", hidden), patch.object(sys, "argv", [script, action, *extra]):
            try:
                runpy.run_path(str(ROOT / script), run_name="__main__")
            except SystemExit as exc:
                rc = exc.code
        dirs = set(Path("runs").iterdir()) - before
        if len(dirs) != 1:
            raise RuntimeError("Cannot identify exact run directory")
        folder = dirs.pop()
        history.append(dict(action=action, run=str(folder), rc=rc))
        (record / "stages.json").write_text(json.dumps(history, indent=2))
        if rc:
            raise RuntimeError(f"{script} {action} failed: {folder}")
        return folder

    import tempfile
    record = Path(tempfile.mkdtemp(prefix="cycle-", dir=ROOT))
    print("Evidence:", record, flush=True)
    # Both credentials and end-to-end controls must work before touching the ACLs.
    verified = stage("lab.py", "verify")
    stage("probes.py", "post")
    safe = {}
    with ExitStack() as stack:
        for router, item in inv["routers"].items():
            conn = stack.enter_context(ConnectHandler(host=item["host"], device_type=item["device_type"], username="acladmin", password=password, secret=enable, ssh_strict=True, system_host_keys=True))
            if not conn.check_enable_mode():
                conn.enable()
            if conn.find_prompt().strip() != router + "#":
                raise RuntimeError("Unexpected router")
            cfg = conn.send_command("show running-config").replace("\r", "")
            if lab.inspect(cfg, item["targets"], rules, False) or cfg.strip() != (verified / (router + "-after.cfg")).read_text().strip():
                raise RuntimeError("Router changed since verify: " + router)
            for acl in item["targets"]:
                refs = [line.strip() for line in cfg.splitlines() if re.search(r"\b" + re.escape(acl) + r"\b", line)]
                if sorted(refs) != sorted(["ip access-list extended " + acl, "ip access-group " + acl + " in"]):
                    raise RuntimeError("Unexpected references: " + acl)
            safe[router] = conn
        changed = False
        try:
            for router, conn in safe.items():
                remove = []
                for acl, iface in inv["routers"][router]["targets"].items():
                    remove.extend(["interface " + iface, "no ip access-group " + acl + " in", "exit", "no ip access-list extended " + acl])
                changed = True
                conn.send_config_set(remove, error_pattern=r"(?m)^\s*%")
            baseline = stage("lab.py", "baseline")
            pre = stage("probes.py", "pre")
            deployed = stage("lab.py", "deploy")
            for router in safe:
                if not (deployed / (router + ".started")).is_file() or not (deployed / (router + "-before.cfg")).is_file():
                    raise RuntimeError("Missing per-router backup or deployment marker")
            stage("lab.py", "verify")
            stage("probes.py", "post")
            stage("lab.py", "verify")
            stage("lab.py", "rollback", "--from-run", str(deployed))
            restored = stage("lab.py", "baseline")
            traffic = stage("probes.py", "restored")
            for router in safe:
                def scope(folder):
                    cfg = (folder / (router + "-after.cfg")).read_text()
                    names = inv["routers"][router]["targets"]
                    return [lab.management(cfg), *[lab.section(cfg, "interface " + x) for x in names.values()], *[lab.section(cfg, "ip access-list extended " + x) for x in names]]
                if scope(baseline) != scope(restored):
                    raise RuntimeError("Restored configuration mismatch: " + router)
            def outcomes(folder):
                return {(r["client"], r["test"]): (r["actual"], r.get("received_sha256")) for r in json.loads((folder / "clients.json").read_text())}
            if outcomes(pre) != outcomes(traffic):
                raise RuntimeError("Restored traffic differs")
            stage("lab.py", "deploy")
            stage("probes.py", "post")
            stage("lab.py", "verify")
            for router, conn in safe.items():
                reply = conn.save_config()
                if "[OK]" not in reply:
                    raise RuntimeError("Check startup save on " + router)
            changed = False
        finally:
            if changed:
                for router, conn in safe.items():
                    targets = inv["routers"][router]["targets"]
                    cfg = conn.send_command("show running-config").replace("\r", "")
                    if not lab.inspect(cfg, targets, rules, False):
                        print(router, "ACL active")
                    elif not lab.inspect(cfg, targets, rules, True):
                        conn.send_config_set(commands[router], error_pattern=r"(?m)^\s*%")
                        cfg = conn.send_command("show running-config").replace("\r", "")
                        print(router, "returned to approved ACL" if not lab.inspect(cfg, targets, rules, False) else "needs console review")
                    else:
                        print(router, "partial or unexpected configuration; inspect via console")


if __name__ == "__main__":
    main()
