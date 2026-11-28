# Inactive native-host clock evidence collector

Contract: private clock-collector-scope7b3ebb117c9c1c0e360ae483fa87a999c942ae64e85fd353f1057917fa8d2855,
scope review d14dbf72c925556562abf9000abc4a3bd13bfb42c04cec2103c7bcc90db4fcd1.
No entrypoint, daemon changes, service creation, role grants or shared deployment.

The small C helper compiles against native Linux headers. It zeroes the timex
structure and always calls adjtimex with modes0, which only reads clock state.
Fields maxerror and precision are microseconds even when STA_NANO is set;
tolerance is scaled ppm (65536 units per ppm). Documentation:
https://man7.org/linux/man-pages/man2/adjtimex.2.html

HostCollector verifies an absolute, non-symlink, non-group/world-writable helper
file against its configured SHA256 and executes that open descriptor. The
helper is built separately from this repository's scripts/clock_probe.c and
pinned by the deployment build; it is not bundled as an architecture-specific
binary in the Python wheel. No guessed ctypes ABI.

Collection uses one shared250ms deadline, streaming output caps and process
group termination on timeout/overflow. It checks that exactly one discipline
daemon of systemd-timesyncd.service, chrony.service and chronyd.service is active
(an alias such as chronyd.service for chrony.service counts once; two active
daemons refuse) and the configured host boot ID matches. A chrony unit counts only
while its configuration (/etc/chrony/chrony.conf or /etc/chrony.conf, with its
include and confdir files) carries rtcsync, without which chrony never clears
STA_UNSYNC on Linux. The active unit, its ActiveState and its InvocationID
bracket the helper. A changed unit or invocation resets the baseline; a restart
during collection rejects the sample. Two fresh consistent observations are
required after an active-to-active restart. (Solo-Compose amendment, D1 C3:
before it, systemd-timesyncd.service was the only accepted daemon.)
No shell, inherited Docker context or request-supplied command is used.
Process termination/reaping has a further1s bound; scheduler/kernel stalls
cannot be represented as a guaranteed real-time completion deadline.

A sample carries maximum kernel error+precision+syscall bracket, never the
possibly zero estimated error. Drift rounds kernel tolerance upward. It starts
at the helper's first monotonic capture and expires250ms later; all collection
and inspection latency consumes that window. Two consistent samples less than
250ms apart are needed after startup or invalidation.

The helper brackets BOOTTIME and REALTIME with monotonic captures. Consecutive
BOOTTIME-minus-monotonic intervals must overlap within reported precision.
REALTIME-minus-monotonic intervals may additionally move within elapsed time
times maximum observed drift. Larger changes reject the new sample and reset
the baseline. Missing/delayed collector work expires rather than extends
readiness. Rejected refresh invalidates the prior monitor state.

This is sampled detection: steps between samples and malicious or incorrect
NTP discipline are not excluded. The kernel's maximum error is the discipline
mechanism's declared bound, not independently proven UTC accuracy. Host and
time-service administration remain trusted. This changes neither the accepted
database commit authority point nor logical release into a physical-delivery
guarantee.

## Primary association

Host evidence must not be copied to arbitrary PostgreSQL servers.
primary_sql_receipt performs a bounded read-only primary/endpoint/postmaster
query on an explicitly supplied idle connection. SQL host(inet_server_addr())
returns the endpoint address without the inet text /32 or /128 prefix; exact
comparison to the configured Docker address remains required. This is an owner-fixture seam;
deployment-role admission remains unqualified and no privilege is installed.

local_primary brackets that actual SQL query with two process/container inspections
and takes an idle connection plus exact configured container ID,
network ID, address and postmaster incarnation. It inspects only the explicitly
local Docker socket, requires the exact running container/network/address,
reads the host process time namespace and starttime, performs the SQL query,
and rechecks identity and starttime. A pre-collected SQL receipt is never accepted. The collector namespace must stay pinned; the primary namespace must remain
stable across the SQL bracket. It also checks host
boot ID and both receipt and host observation expiry. A restart, stale receipt,
namespace change, collector-domain mismatch, endpoint mismatch or unavailable inspection refuses.

Namespace clarification: Linux time namespaces virtualize monotonic/boottime,
not REALTIME (https://man7.org/linux/man-pages/man7/time_namespaces.7.html).
A stable different primary namespace is allowed only under the existing exact
local-kernel/container/process/SQL association; its namespace must remain stable
across both inspections. No primary monotonic value is imported.

HostCollector pins its own namespace and requires time_for_children to match,
before and after helper execution. Host observation identity is boot-ID plus
that collector namespace. local_primary rejects wrong-domain observations before
reading their monotonic ages. Namespace transitions invalidate the baseline.
Reviewed amendment8d9e8d502a5b7f41115a7ad4099b3df6a3d122d89a3e908b44099c729ed203db;
review37f1d457335c8f7b6641e0d9aa57758dfbfad1ddea13a6a5a33eadef70516e29.
Prior failed primary fixtures remain failed evidence.

The returned primary observation is bounded by the earlier host/SQL deadline
and identified by container ID plus postmaster incarnation. It shares host
uncertainty only after association succeeds. This narrow profile keeps every capture and age in the
native API/collector process clock domain; transferring observations to another
namespace requires an explicit translation/trust contract. Remote managed primaries have
no implicit fallback.

Trusted host supervision supplies these observations; public API callers must
never construct the receipts or callbacks. Docker access stays with the
existing host operator. This implementation does not mount its socket into
the RelayBrain API or add privileges. Starting/replacing a primary requires
new configured identity and association, never automatic trust renewal.

Solo-Compose profile (docs/clockd.md). The host-side half above runs in
relaybrain-clockd, a host service at the API's uid with the docker group, and
reaches the API container through the begin/end protocol on a read-only Unix
socket: that protocol is the explicit translation/trust contract named above.
It amends two sentences for that profile only: the Docker socket moves from the
API process to clockd (the API container holds none), and a started or replaced
primary is re-identified automatically, once per API process, from the
installer's compose labels through clockd (a re-created or restarted primary
fails the pins, the process exits 4, the restarted process resolves the new
identity), not configured by hand. The host-unit profile is unchanged.

## Review and test gates

Ten pure tests cover units and upward rounding, duplicate/type/state checks,
stale and future samples, step/suspend/gap transitions, real subprocess output
and timeout bounds, invalidation, missing primary, endpoint mismatch, service active-to-active restart, SQL ordering and mocked
container restart/namespace failures. They are not host or primary qualification.

Exact source/SQL review precedes compiling/executing the admitted real helper
fixture and disposable primary association fixture. Report actual declared
uncertainty and compare with chosen budgets; no synthetic zero-error bounds.
No integrated readiness claim until role/lifecycle/schema/CAS/source checks
also pass. Existing runtime.py and deployment routes remain unchanged.
