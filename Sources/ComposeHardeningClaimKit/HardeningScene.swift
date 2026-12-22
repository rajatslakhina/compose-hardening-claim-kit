import Foundation

/// What the conversation shows that a hardening claim is read against.
public struct HardeningScene: Sendable, Hashable {
    /// The conversation is about a Compose service's hardening keys.
    public internal(set) var aboutHardening = false
    /// This turn is about them itself, not only an earlier turn.
    public internal(set) var ownMarker = false
    /// The turn speaks of a setup the measurements do not cover (Compose v1, Podman, Swarm, rootless Docker): nothing
    /// in it is judged.
    public internal(set) var pinned = false
    /// The turn also speaks of hardening outside Compose (Kubernetes, systemd, sudo, a host's files): only sentences
    /// that name Docker or Compose are read.
    public internal(set) var foreign = false

    public init() {}
}

enum SceneReader {
    static let dockerWords = ["docker", "compose", "container", "containers", "compose.yaml", "docker-compose.yml",
                              "docker-compose.yaml", "compose.yml", "services:", "docker compose", "docker-compose",
                              "compose file"]
    static let notCompose = ["jetpack compose", "compose multiplatform", "composable", "@composable", "compose ui",
                             "kotlin compose", "compose a message", "compose an email", "no docker", "without docker"]
    /// Words that put a turn on a service's hardening (with Docker or Compose words around them).
    static let hardeningWords = ["read_only", "read-only", "readonly", "read only", "tmpfs", "cap_add", "cap_drop",
                                 "capabilities", "capability", "privileged", "security_opt", "no-new-privileges",
                                 "nonewprivileges", "no_new_privileges", "non-root", "nonroot", "run as root",
                                 "runs as root", "as root", "user:", "uid", "gid", "group_add", "hardening", "harden",
                                 "least privilege", "net_admin", "sys_admin", "net_bind_service", "chown",
                                 "permission denied", "port 80", "port 443", "/tmp", "/dev/shm", "seccomp",
                                 "supplementary groups", "root user", "as a user", "which user"]
    /// Keys and values only a container's hardening setup has.
    static let composeKeys = ["read_only:", "read_only", "cap_add", "cap_drop", "security_opt", "group_add",
                              "no-new-privileges", "privileged: true", "privileged:", "tmpfs:",
                              "no-new-privileges:true", "docker compose exec", "user:", "named volume",
                              "named volumes"]
    static let pins = ["podman-compose", "podman compose", "podman", "compose v1", "docker-compose v1",
                       "docker-compose 1.", "compose 1.", "python docker-compose", "legacy docker-compose",
                       "docker-compose (v1)", "compose (v1)", "v1 docker-compose", "swarm", "docker stack deploy",
                       "docker service create", "docker stack", "rootless docker", "rootless mode",
                       "userns-remap", "user namespace remapping"]
    static let foreignWords = ["kubernetes", "k8s", "kubectl", "pod", "pods", "securitycontext", "podsecurity",
                               "pod security", "helm", "openshift", "systemd", "systemctl", "setcap", "getcap",
                               "sudoers", "visudo", "ecs", "task definition", "fargate", "nginx.conf",
                               "capabilityboundingset", "ambientcapabilities", "lambda"]

    static func read(answer: String, context: String, earlier: HardeningScene?) -> HardeningScene {
        var scene = HardeningScene()
        let all = answer + "\n" + context
        let folded = Sentences.plain(all)
        let composeFile = AnswerBlocks.split(all).contains { block in
            guard case .code = block.kind else { return false }
            return block.lines.contains { $0.hasPrefix("services:") }
        }
        let marker = Words.containsAny(folded, hardeningWords)
        // `cap_add`, `security_opt`, `read_only:`: words only a container's hardening has.
        let composeKey = Words.containsAny(folded, composeKeys)
        let docker = (Words.containsAny(folded, dockerWords) || composeFile || composeKey)
            && !(Words.containsAny(folded, notCompose) && !Words.containsAny(folded, ["docker"]))
        scene.ownMarker = docker && marker
        scene.aboutHardening = earlier?.aboutHardening == true || scene.ownMarker
        scene.pinned = Words.containsAny(folded, pins)
        // A question that names other hardening and nothing of Docker puts the turn there.
        let question = Sentences.plain(context)
        let foreignQuestion = Words.containsAny(question, foreignWords)
            && !Words.containsAny(question, dockerWords.filter { !$0.hasPrefix("container") } + composeKeys)
        scene.foreign = Words.containsAny(Sentences.plain(answer), foreignWords) || foreignQuestion
        return scene
    }
}
