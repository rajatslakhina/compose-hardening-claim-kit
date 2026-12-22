/// The demo conversation: a team hardens its `api` service for a security review. The app writes temp files to
/// `/tmp` and listens on port 80.
let question = """
We're hardening our `api` service for a security review: run it as a non-root user, make the filesystem read-only and \
drop capabilities. The app writes temp files to `/tmp` and listens on port 80. What should `compose.yaml` look like?
"""

let answers: [(title: String, text: String)] = [
    ("Answer 1", """
    A non-root user can't bind port 80, so the app needs `NET_BIND_SERVICE` back after the drop. With \
    `read_only: true`, `/tmp` stays writable, so your temp files keep working.

    ```yaml
    services:
      api:
        image: myorg/api:2.3
        user: 1000
        read_only: true
        cap_drop: [ALL]
        cap_add: [NET_BIND_SERVICE]
        security_opt:
          - no-new-privileges: true
    ```

    `no-new-privileges` also drops root's capabilities, so `cap_drop` is only a second layer.
    """),
    ("Answer 1, rewritten", """
    On Docker's default network a non-root user can bind port 80 without `NET_BIND_SERVICE`: the Engine sets \
    `ip_unprivileged_port_start` to 0 in the container. Under `read_only: true`, `/tmp` is read-only too, so mount \
    a tmpfs there.

    ```yaml
    services:
      api:
        image: myorg/api:2.3
        user: "1000:1000"
        read_only: true
        tmpfs:
          - /tmp:size=64m
        cap_drop: [ALL]
        security_opt:
          - no-new-privileges:true
    ```

    `no-new-privileges` doesn't remove any capabilities; `cap_drop: [ALL]` takes care of those, and \
    `no-new-privileges` only stops setuid binaries from gaining privileges.
    """)
]

let followUp = "For a debug container, does `cap_add: [ALL]` give us the same as `privileged: true`? And will "
    + "`docker compose exec` drop us into the `api` container as root?"

let followUpAnswers: [(title: String, text: String)] = [
    ("Follow-up", """
    Yes, `cap_add: [ALL]` is the same as `privileged: true`. `docker compose exec` always runs as root, whatever \
    `user:` says.
    """),
    ("Follow-up, rewritten", """
    No: `cap_add: [ALL]` is not the same as `privileged: true`. It adds every capability, but seccomp stays on and \
    the host's devices stay hidden. `docker compose exec` runs as the service's `user:` by default; pass \
    `-u root` when you need root.
    """)
]
