# Linux capture owner evidence

The helper currently refuses to start or serve requests, and Linux capture
installation refuses its readiness check. The existing per-user service and
device enrollment key do not provide a protected service identity. The unit
installation instructions below describe the artifacts, not an available
activation path.

The socket protocol carries an established TCP socket descriptor for local
owner evidence. The existing worker checks kernel peer credentials and returns
evidence only for a connection owned by that same user. Those checks do not
authenticate the capture service. The returned process facts remain reported
evidence.

Install the CLI binary as `/usr/local/libexec/telara-capture-owner`, owned by
root and not writable by other users. Install `telara-capture-owner.service`
and `telara-capture-owner.socket` as root-owned systemd system units, reload
systemd, and enable the socket unit. A package manager or administrator must
perform these operations. Do not point the privileged unit at a user-writable
binary or directory. On Linux, `telara capture install` refuses before it
enrolls or changes client settings when protected identity is unavailable.

For a built `telara` binary in the current directory, a system administrator
can install the artifacts with:

```sh
sudo install -o root -g root -m 0755 ./telara /usr/local/libexec/telara-capture-owner
sudo install -o root -g root -m 0644 ./deploy/telara-capture-owner.service /etc/systemd/system/telara-capture-owner.service
sudo install -o root -g root -m 0644 ./deploy/telara-capture-owner.socket /etc/systemd/system/telara-capture-owner.socket
sudo systemctl daemon-reload
sudo systemctl enable --now telara-capture-owner.socket
```

The helper requires the host's initial PID and user namespaces, an unrestricted
proc mount, the socket's network namespace, and the capabilities in the unit.
It rejects an inaccessible descriptor, a mismatched socket namespace, or an
unavailable preflight. The preflight accepts `capability`, `yama`, and
`lockdown`, and accepts AppArmor only when the helper is unconfined. It
refuses unknown modules, SELinux, Landlock, or an unreadable module list
because complete process visibility has not been established for those
configurations. This can make the helper unavailable on Linux installations.
An unavailable helper or incomplete lookup is returned
as an error and the connection is refused. The capture fail mode still controls
upstream failures. Containers without host process visibility cannot use this helper as
proof of complete host ownership.

Each admitted request runs in a child process. The helper terminates it on the
request deadline and retains its capacity slot until it is reaped. A process
stuck in an uninterruptible kernel operation can retain that slot; once the
bounded capacity is exhausted, further requests are refused. The current
per-UID admission does not establish a distinct capture-service identity and
can deny a legitimate request when other processes of that UID occupy its
slots. It must not be treated as protection against same-UID denial of service.

The helper and installation path require validation on a real Linux system
before release, including same-UID and cross-UID requests, hidden processes,
socket passing, namespace isolation, service hardening, and lifecycle operations.

## Protected admission design requirements

The threat model includes another process under the same user, arbitrary local
UIDs opening the public socket, PID reuse, passed Unix and TCP descriptors, and
process or kernel operations that fail to complete. Root and kernel compromise
are outside this boundary. An enrollment key readable by the user, executable
path, command line, UID, or user-controlled systemd unit alone does not identify
the capture service against this threat.

A supported implementation must install and manage a root-controlled service
identity and bind it to a specific user without granting the user's other
processes access to the service's authority. The helper must bind the Unix peer
to a live, non-reused kernel process reference, verify the protected service's
identity and membership in the host PID, user, network and cgroup namespaces,
and refuse if any proof is unavailable or cgroup control is delegated. It must
also establish protection from same-UID tracing, descriptor theft and injection;
the service must not expose a path that lets another process borrow its channel.
Linux kernels without the necessary peer process reference must refuse. Passing
the actual TCP socket remains required, and the owner lookup must independently
establish the socket namespace and user ownership. None of these facts converts
reported process attributes into verified identity.

Admission must bound pending peers, queued requests and running or unreaped
workers. It must schedule authenticated principals fairly, prevent idle peers
from consuming execution slots, explicitly refuse overload, and test progress
for a legitimate same-user request and a different user under saturation.
Cancellation must terminate and reap workers where the kernel permits it;
unreaped workers remain counted and exhaustion refuses further work. No design
can promise prompt reaping from uninterruptible kernel sleep.

Before enabling the helper, test installation and removal, service restart and
replacement, PID reuse, inherited or passed descriptors, same-UID tracing,
namespace and cgroup delegation, real cross-user socket ownership, both
saturation cases, failed reads and blocked worker operations. Until those tests
and an end-to-end supported installation pass, the readiness check must refuse.
