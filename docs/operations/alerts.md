# Operator alert interpretation (local examples)

This is a planning runbook for the in-process recorder in
[`internal/observability/telemetry.go`](../../internal/observability/telemetry.go).
It configures no alerts, exporters, endpoints or remediation. The recorder is a
library for later adoption; the presence of a dimension does not mean a service
currently records it. No cache load, policy age, index lag, or CI pipeline status
metric is emitted by this recorder. An absent signal is unknown, not healthy.
The roles below are proposed response owners, not established on-call assignments.

## Reading a snapshot

`Snapshot`/`ExportJSON` returns nonzero metric tuples with `component`,
`operation`, `outcome`, `count`, `latency_nanoseconds` and cumulative `buckets`.
Bounds are 1 ms, 10 ms, 100 ms, 1 s, 10 s and an all-observations bucket.
Counts and sums saturate; they reset with a new recorder. Compare snapshots
only within the same recorder lifetime, and treat a reset, saturation or missing
sample as unknown rather than a negative rate. Health values are caller-set:
0 unknown, 1 healthy, 2 degraded, 3 down. They do not diagnose a cause. The
unlabeled `dropped_traces`, `invalid_events`, and `invalid_request_ids`
counters describe telemetry quality; dropped traces do not imply dropped work.
Correlations are recorder-local digests, not stable IDs across restarts.

## Triage examples

The following fictional triggers illustrate interpretation, not thresholds or
proof that any producer or alert exists. For each, the proposed owner first
checks whether the signal is actually wired and the sample is current. Within
one triage cycle, record the observation and escalate to the relevant service
owner if the cause or safe next step is unclear. Do not change policy, bypass a
cache, repair data, or restart a service based on these examples alone.

| Concern / proposed owner | Fictional trigger and interpretation | Bounded response |
| --- | --- | --- |
| Cache load / cache owner | A local fixture records `regional_cache`, `cache`, `resource_exhausted` once. This signals a reported failure, not measured utilization or its cause. | Compare failure and success count deltas and latency buckets for the same tuple family; check whether the sample reset. Escalate capacity investigation; do not bypass the cache to authority. |
| Policy freshness / policy owner | A fixture records `authority`, `validate`, `failed_precondition`. This is not a policy-age measurement and can have other causes. | Check the authorized policy/version evidence available to the owner; preserve failed-closed behavior and escalate if freshness cannot be established. |
| Index lag / derived-data owner | A fixture sets `derived` health to degraded. This is a caller assertion, not a lag measurement. | Ask the owner for a trusted source and applied position; if either is unavailable, report lag unknown. Do not infer freshness from a healthy gauge. |
| Corruption / storage owner | A fixture records `authority`, `read`, `corrupt_data`. This reports a caller classification, not the location or extent of damage. | Preserve sanitized evidence, avoid serving suspected data, and escalate to the storage owner for a separately authorized investigation. Do not repair or delete data here. |
| CI health / CI owner | A fixture records `ci`, `validate`, `unavailable`. This is an operation outcome, not a pipeline or runner status. | Check the relevant authorized CI result separately; report unknown if unavailable and escalate repeated failures to the CI owner. |

## Reproducing the examples safely

In an isolated local test using `NewRecorder`, call `Record` with the component,
operation and outcome in a row above, or `SetHealth(Derived, Degraded)` for the
index example, then inspect `Snapshot`. These are fabricated inputs to the
recorder, not induced service failures or production checks. The package tests
exercise the snapshot, bucket, health and diagnostic behavior. Real alert
thresholds, ownership, collection and domain-specific freshness/load signals
need implementation and validation before operational use.
