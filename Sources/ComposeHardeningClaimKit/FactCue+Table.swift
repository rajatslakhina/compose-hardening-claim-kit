/// Phrases shared by several cues.
enum Cue {
    /// A clause about any of these is outside what was measured, whatever else it names.
    static let outOfScope = ["docker run", "--cap-add", "--cap-drop", "--read-only", "--security-opt", "kubernetes",
                             "kubectl", "securitycontext", "runasnonroot", "runasuser", "readonlyrootfilesystem",
                             "allowprivilegeescalation", "podman", "dockerfile", "systemd", "setcap", "sudo",
                             "sudoers", "rootless", "userns", "userns-remap", "selinux", "apparmor", "seccomp profile",
                             "custom seccomp", "network_mode: host", "host network", "host networking", "swarm",
                             "docker stack", "daemon.json"]
    /// Words that put a sentence on `read_only: true`.
    static let readOnly = ["read_only", "read_only: true", "read-only", "readonly", "read only", "read-only root",
                           "read-only rootfs", "read-only filesystem", "read-only root filesystem", "read_only:"]
    /// Writing to a path.
    static let writable = ["writable", "write", "writes", "writing", "written", "writeable", "read-write", "modify",
                           "create files", "store files", "save files", "erofs", "read-only file system"]
    static let accepted = ["accepted", "accepts", "accept", "fine", "works", "work", "ok", "okay", "allowed", "valid",
                           "supported", "supports", "support", "equivalent", "either", "also works", "both work"]
    static let refused = ["refused", "refuses", "refuse", "rejected", "rejects", "reject", "error", "errors",
                          "errors out", "fails", "fail", "failed", "invalid", "complains", "blows up", "breaks"]
    /// "Won't start" holds its own negation, so it is listed with the phrases of the opposite meaning.
    static let startFails = ["won't start", "doesn't start", "does not start", "can't start", "cannot start",
                             "never starts", "will not start", "fails to start", "won't come up"]
    static let capabilityWords = ["capability", "capabilities", "caps", "cap_add", "cap_drop", "net_admin", "sys_admin",
                                  "net_bind_service", "net_raw", "sys_ptrace", "chown", "dac_override", "cap_net_admin",
                                  "cap_sys_admin", "privileges"]
    static let nonRoot = ["non-root", "nonroot", "non root", "non-root user", "unprivileged user", "regular user",
                          "normal user", "uid 1000", "user 1000", "user: \"1000\"", "user: 1000", "as 1000",
                          "a user other than root", "an app user", "app user", "the user: key", "user:"]
    static let noNewPrivileges = ["nonewprivileges", "no-new-privileges", "no-new-privileges:true",
                                  "no-new-privileges=true", "no_new_privileges", "no-new-privilege", "nnp",
                                  "no new privileges"]
    static let privileged = ["privileged", "privileged: true", "privileged mode", "privileged container",
                             "privileged containers", "privileged service"]
}

extension FactCue {
    static let all: [FactCue] = (filesystem + capabilities + privileges + users).map { cue in
        var widened = cue
        widened.elsewhere += Cue.outOfScope
        return widened
    }
}
