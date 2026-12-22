#!/usr/bin/env python3
"""Oracle for ComposeHardeningClaimKit: for each case it writes a fresh compose project, runs
`docker compose config --format json`, then `docker compose up -d` (or `create`) and reads the container's
`HostConfig` and `State` with `docker inspect`. The service runs a probe that prints the process's user, capability
sets, `NoNewPrivs` and seccomp mode, which paths it can write, whether it can bind port 80, and what `/tmp` is; the
oracle reads it back with `docker logs`. Only the cached `swift:6.0` image is used (`pull_policy: never`); every project
carries a run token and is taken down (with its volumes) after its case. Privileged cases only read and write inside
the container's own filesystem: no docker socket, no host bind mounts, no sysctl writes."""
import json, os, re, subprocess, sys, tempfile, time, uuid

TOKEN = "hd" + uuid.uuid4().hex[:6]
BASE = os.path.realpath(tempfile.mkdtemp(prefix="hardening-oracle-"))
ENV = {"PATH": os.environ["PATH"], "HOME": os.environ["HOME"]}
if "DOCKER_HOST" in os.environ:
    ENV["DOCKER_HOST"] = os.environ["DOCKER_HOST"]
IMAGE = "swift:6.0"

PROBE = r"""
echo "uid=$(id -u)"; echo "gid=$(id -g)"; echo "groups=$(id -G | tr ' ' ,)"; echo "name=$(id -un 2>&1 | head -1)"
grep -E '^(CapEff|CapBnd|CapPrm|NoNewPrivs|Seccomp):' /proc/self/status | tr -d '\t' | sed 's/:/=/'
t() { if sh -c "$2" >/dev/null 2>&1; then echo "$1=ok"; else echo "$1=fail"; fi; }
t rootWrite 'touch /probe-root'
t etcWrite 'touch /etc/probe'
t tmpWrite 'touch /tmp/probe'
t shmWrite 'touch /dev/shm/probe'
t runWrite 'touch /run/probe'
t hostsWrite 'echo "# probe" >> /etc/hosts'
t dataWrite 'touch /data/probe'
t bind80 'perl -MSocket -e "socket(S,PF_INET,SOCK_STREAM,0) or die; bind(S, sockaddr_in(80, INADDR_ANY)) or die"'
t chown 'touch /dev/shm/c && chown 1:1 /dev/shm/c'
t dacOverride 'touch /dev/shm/d && chmod 000 /dev/shm/d && echo x > /dev/shm/d'
t tmpExec 'cp /bin/true /tmp/probe-true && /tmp/probe-true'
echo "tmpMode=$(stat -c %a /tmp 2>/dev/null)"; echo "tmpType=$(stat -f -c %T /tmp 2>/dev/null)"
echo "tmpSizeK=$(df -k /tmp | tail -1 | awk '{print $2}')"; echo "shmSizeK=$(df -k /dev/shm | tail -1 | awk '{print $2}')"
echo "memK=$(awk '/MemTotal/ {print $2}' /proc/meminfo)"; echo "devCount=$(ls /dev | wc -l)"
echo "sysMount=$(grep ' /sys ' /proc/mounts | awk '{print $4}' | cut -d, -f1)"
echo "portStart=$(cat /proc/sys/net/ipv4/ip_unprivileged_port_start)"
echo "dataOwner=$(stat -c %u:%g /data 2>/dev/null)"; echo "probe=done"
"""


def run(args, cwd, timeout=120):
    try:
        result = subprocess.run(args, cwd=cwd, env=ENV, capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        return 124, "", "timeout"
    return result.returncode, result.stdout, result.stderr


def clean(text):
    text = re.sub(r'^time="[^"]*" level=(\w+) msg=', r"\1: ", text)
    text = re.sub(r"[0-9a-f]{64}", "<id>", text)
    return text.replace(BASE + "/", "").replace(TOKEN, "")


def first_error(stderr):
    lines = [line.strip() for line in stderr.splitlines() if line.strip()]
    errors = [line for line in lines if "rror" in line or "invalid" in line.lower() or "must" in line.lower()
              or "unknown" in line.lower() or "not" in line.lower() or "cannot" in line.lower()
              or "unable" in line.lower()]
    return clean(errors[-1] if errors else (lines[-1] if lines else ""))


def command(script):
    return "    command: " + json.dumps(["sh", "-c", script.replace("$", "$$")]) + "\n"


PROBE_CMD = command(PROBE)
SLEEP_CMD = '    command: ["sleep", "300"]\n'


def project(name, service_yaml, tail=""):
    root = os.path.join(BASE, name + TOKEN)
    os.makedirs(root, exist_ok=True)
    with open(os.path.join(root, "compose.yaml"), "w") as handle:
        handle.write("services:\n  s:\n    image: " + IMAGE + "\n    pull_policy: never\n" + service_yaml + tail)
    return root, name.lower() + TOKEN


def config(root):
    code, out, err = run(["docker", "compose", "config", "--format", "json"], root)
    if code != 0:
        return code, None, first_error(err)
    svc = json.loads(out)["services"]["s"]
    keys = ["read_only", "tmpfs", "cap_add", "cap_drop", "privileged", "security_opt", "user", "group_add", "volumes"]
    return 0, {key: svc[key] for key in keys if key in svc}, ""


def inspect(container):
    code, out, _ = run(["docker", "inspect", container], "/")
    if code != 0:
        return None
    data = json.loads(out)[0]
    host, state = data["HostConfig"], data["State"]
    return {"id": data["Id"][:12], "user": data["Config"].get("User"),
            "host": {key: host.get(key) for key in ["ReadonlyRootfs", "CapAdd", "CapDrop", "Privileged",
                                                    "SecurityOpt", "Tmpfs", "GroupAdd"]},
            "state": {"Status": state.get("Status"), "ExitCode": state.get("ExitCode"),
                      "Error": clean(state.get("Error") or "")}}


def probe_output(container):
    code, out, err = run(["docker", "logs", container], "/")
    values = {}
    for line in out.splitlines():
        if "=" in line:
            key, value = line.split("=", 1)
            values[key.strip()] = value.strip()
    return values


def down(root, name):
    run(["docker", "compose", "-p", name, "down", "-v", "--remove-orphans"], root, timeout=120)


def wait_exit(container, seconds=20):
    for _ in range(seconds * 2):
        code, out, _ = run(["docker", "inspect", "-f", "{{.State.Status}}", container], "/")
        if code != 0 or out.strip() in ("exited", "dead", "created"):
            return
        time.sleep(0.5)


cases = {}


def case(label, service_yaml, action="up", tail="", body=PROBE_CMD):
    root, name = project(label, body + service_yaml, tail)
    with open(os.path.join(root, "compose.yaml")) as handle:
        entry = {"file": handle.read(), "action": action}
    code, model, error = config(root)
    entry["config"] = {"exit": code, "error": error, "model": model}
    container = name + "-s-1"
    if code == 0:
        args = ["docker", "compose", "-p", name, "create"] if action == "create" else \
            ["docker", "compose", "-p", name, "up", "-d"]
        code, out, err = run(args, root, timeout=180)
        entry["create"] = {"exit": code, "error": first_error(err) if code != 0 else ""}
        if action == "up":
            wait_exit(container)
        entry["inspect"] = inspect(container)
        if action == "up" and entry["inspect"]:
            entry["probe"] = probe_output(container)
    down(root, name)
    cases[label] = entry


VOLUME = "    volumes:\n      - data:/data\n"
VOLUME_TAIL = "volumes:\n  data: {}\n"

# Baseline: what a service gets with none of these keys.
case("baseline", "")
# read_only: the root filesystem, and what stays writable.
case("readOnly", "    read_only: true\n")
case("readOnlyVolume", "    read_only: true\n" + VOLUME, tail=VOLUME_TAIL)
case("readOnlyTmpfs", "    read_only: true\n    tmpfs:\n      - /tmp\n")
case("tmpfsSized", "    read_only: true\n    tmpfs:\n      - /tmp:size=8m,mode=1777\n")
case("tmpfsExecOption", "    read_only: true\n    tmpfs:\n      - /tmp:exec\n")
case("tmpfsString", "    read_only: true\n    tmpfs: /tmp\n")
case("readOnlyQuoted", '    read_only: "true"\n')
case("readOnlyFalse", "    read_only: false\n")
# Capabilities.
case("capDropAll", "    cap_drop:\n      - ALL\n")
case("capDropAllAddBind", "    cap_drop:\n      - ALL\n    cap_add:\n      - NET_BIND_SERVICE\n")
case("capDropAllAddChown", "    cap_drop:\n      - ALL\n    cap_add:\n      - CHOWN\n")
case("capAddNetAdmin", "    cap_add:\n      - NET_ADMIN\n")
case("capAddPrefix", "    cap_add:\n      - CAP_NET_ADMIN\n")
case("capAddLower", "    cap_add:\n      - net_admin\n")
case("capDropAllLower", "    cap_drop:\n      - all\n")
case("capAddUnknown", "    cap_add:\n      - NET_FOO\n")
case("capAddUnknownCreate", "    cap_add:\n      - NET_FOO\n", action="create")
case("capAddAll", "    cap_add:\n      - ALL\n")
case("capAddAndDropSame", "    cap_add:\n      - NET_ADMIN\n    cap_drop:\n      - NET_ADMIN\n")
case("capDropOne", "    cap_drop:\n      - NET_RAW\n")
case("capAddString", "    cap_add: NET_ADMIN\n")
case("capDropChown", "    cap_drop:\n      - CHOWN\n")
# privileged.
case("privileged", "    privileged: true\n")
case("privilegedCapDrop", "    privileged: true\n    cap_drop:\n      - ALL\n")
case("privilegedReadOnly", "    privileged: true\n    read_only: true\n")
case("privilegedUser", '    privileged: true\n    user: "1000"\n')
# Can a write get past `read_only: true` by remounting the root filesystem? Only the container's own rootfs is touched.
REMOUNT = command('if mount -o remount,rw / 2>/dev/null; then echo "remount=ok"; else echo "remount=fail"; fi; '
                  'if touch /probe-root 2>/dev/null; then echo "rootWrite=ok"; else echo "rootWrite=fail"; fi')
case("privilegedRemount", "    privileged: true\n    read_only: true\n", body=REMOUNT)
case("readOnlyRemount", "    read_only: true\n", body=REMOUNT)
# security_opt: no-new-privileges and its spellings.
case("nnpColonTrue", "    security_opt:\n      - no-new-privileges:true\n")
case("nnpBare", "    security_opt:\n      - no-new-privileges\n")
case("nnpEquals", "    security_opt:\n      - no-new-privileges=true\n")
case("nnpFalse", "    security_opt:\n      - no-new-privileges:false\n")
case("nnpUnderscore", "    security_opt:\n      - no_new_privileges:true\n")
case("nnpUnderscoreCreate", "    security_opt:\n      - no_new_privileges:true\n", action="create")
case("nnpMapping", "    security_opt:\n      - no-new-privileges: true\n")
case("nnpServiceKey", "    no_new_privileges: true\n")
case("nnpTypo", "    security_opt:\n      - no-new-privilege:true\n")
case("nnpTypoCreate", "    security_opt:\n      - no-new-privilege:true\n", action="create")
case("nnpUser", '    user: "1000"\n    security_opt:\n      - no-new-privileges:true\n')
# user.
case("userNumeric", '    user: "1000"\n')
case("userNumericGroup", '    user: "1000:1000"\n')
case("userBareInt", "    user: 1000\n")
case("userBarePair", "    user: 1000:1000\n")
case("userName", "    user: appuser\n")
case("userNameCreate", "    user: appuser\n", action="create")
case("userRootName", "    user: root\n")
case("userUnknownUid", '    user: "4321"\n')
case("userUnknownUidGroup", '    user: "4321:4321"\n')
case("userCapAdd", '    user: "1000"\n    cap_add:\n      - NET_ADMIN\n      - CHOWN\n')
case("userVolume", '    user: "1000"\n' + VOLUME, tail=VOLUME_TAIL)
case("userReadOnly", '    user: "1000"\n    read_only: true\n')
case("groupAdd", '    user: "1000"\n    group_add:\n      - "1234"\n')


# Lifecycle: what `docker compose exec` runs as, and what survives `docker compose restart`.
def lifecycle(label, service_yaml, steps, tail=""):
    root, name = project(label, SLEEP_CMD + service_yaml, tail)
    with open(os.path.join(root, "compose.yaml")) as handle:
        entry = {"file": handle.read(), "steps": []}
    run(["docker", "compose", "-p", name, "up", "-d"], root, timeout=180)
    time.sleep(1)
    for step in steps:
        if step == "restart":
            code, _, err = run(["docker", "compose", "-p", name, "restart"], root, timeout=120)
            entry["steps"].append({"step": "restart", "exit": code})
            time.sleep(1)
            continue
        user, script = step
        args = ["docker", "compose", "-p", name, "exec", "-T"] + (["-u", user] if user else []) + \
            ["s", "sh", "-c", script]
        code, out, err = run(args, root, timeout=60)
        entry["steps"].append({"user": user, "script": script, "exit": code, "out": out.strip()[-200:],
                               "error": first_error(err) if code != 0 else ""})
    down(root, name)
    cases[label] = entry


lifecycle("execUser", '    user: "1000"\n',
          [(None, "id -u"), ("root", "id -u"), ("0", "id -u")])
lifecycle("restartTmpfs", "    tmpfs:\n      - /tmp\n",
          [(None, "touch /tmp/keep /keep-root"), "restart",
           (None, "ls /tmp/keep"), (None, "ls /keep-root")])
lifecycle("execReadOnly", "    read_only: true\n",
          [(None, "touch /probe-exec"), ("root", "touch /etc/probe-exec"), (None, "id -u")])

version = run(["docker", "compose", "version", "--short"], "/")[1].strip()
engine = run(["docker", "version", "--format", "{{.Server.Version}}"], "/")[1].strip()
json.dump({"compose": version, "engine": engine, "cases": cases}, sys.stdout, indent=1, sort_keys=True)
print()
