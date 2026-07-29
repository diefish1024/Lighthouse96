# Lighthouse 96 implementation plan

## 1. Runtime contract

The production runtime is a small POSIX C program. It has no database server,
interpreter, JavaScript runtime, AI model, cloud dependency, or GPU code. The
wire-facing code uses fixed upper bounds and fails closed on malformed input.

The reference target is a Pentium 133 MHz host with 32 MiB RAM and a 4 GB disk.
Development builds run on current Linux and are continuously checked with
modern sanitizers, fuzzers, static analysis, deterministic replay, and resource
limits. Release builds target i586 without SSE.

The main process owns sockets, authorization, cache reads, job scheduling, and
small metadata updates. Expensive image decoding eventually runs in one
restricted helper process. No request creates a process or thread.

## 2. Components and stable boundaries

| Component | Responsibility | Persistent state |
|---|---|---|
| `lh_http` | Bounded HTTP/1.0 parsing and upstream request construction | None |
| `lh_cache` | Atomic URL lookup, content storage, freshness, usage counters | `cache/objects` and append log |
| `lh_server` | Poll-based connection state machines and routing | None |
| `lh_ui` | HTML 3.2 home, errors, reports, and forms | None |
| `lh_store` | Append-only records, namespaces, crash recovery | Segment and commit files |
| `lh_index` | Tokenization, immutable postings segments, BM25 | Index segments and manifest |
| `lh_watch` | Conditional fetch schedule and version comparison | Watch log and content versions |
| `lh_mail` | SMTP/POP3/MIME, threads, rules, private archive | Per-user message store |
| `lh_pack` | Offline manifest, dependency closure, incremental volumes | Regenerable pack files |

Cross-component identifiers are fixed-width integers. Variable data is passed
as `(pointer, length)` or caller-owned bounded buffers. Persistent formats carry
a magic value, version, record length, and checksum so an interrupted final
record can be ignored safely.

## 3. Storage layout

```text
state/
  cache/
    objects/aa/bbbbbbbbbbbbbbb   immutable response objects
    urls.log                    URL -> object/version append log
  index/
    manifest
    seg-000001.dat              immutable dictionary/postings segment
  watch/
    subscriptions.log
    schedule.dat
  users/00000001/
    mail.log
    rules.dat
  packs/00000001/
  runtime/
    stats.dat
    jobs.log
```

Every acknowledged mail or user mutation follows:

1. append a length-delimited record;
2. flush it to durable storage;
3. publish the new in-memory pointer or manifest;
4. compact old segments only after the replacement is durable.

Cache data may use weaker durability because it can be fetched again. Private
mail and user collections may not.

## 4. Delivery milestones

### M0 — feasibility proxy, weeks 1–2

Deliver:

- HTTP/1.0 forward proxy for bounded `GET` and `HEAD`;
- single-process connection handling and explicit timeouts;
- atomic disk cache with URL collision verification;
- cache freshness and stale fallback primitives;
- HTML 3.2 status page below 15 KiB;
- request, hit, miss, upstream, and saved-byte counters;
- compiler warnings-as-errors and isolated unit tests.

Exit gate:

- old-browser-shaped requests parse and render correctly;
- a cold fetch followed by a hot fetch transfers no external bytes on the
  second request;
- cached content remains readable with the origin unavailable;
- truncated cache data becomes a miss and never crashes the process;
- a 24-hour loop test under a 32 MiB limit has no unbounded growth.

### M1 — recoverable shared cache, weeks 3–5

Deliver:

- content-addressed objects shared across URLs;
- append-only URL metadata log and startup replay;
- conditional requests, per-type TTL, explicit refresh;
- quotas by user/domain/type, watermark cleanup, pinned objects;
- resumable large downloads and partial-object cleanup;
- `PUBLIC_CACHE`, `GROUP_ONLY`, `PRIVATE`, and `ADMIN` namespaces.

Exit gate:

- power-loss injection at every write point preserves the last committed view;
- a hash collision test never returns content for the wrong URL;
- disk-full mode serves hits and refuses optional writes without taking the
  service down;
- permission matrix tests have zero cross-namespace results.

### M2 — search and watch, weeks 6–9

Deliver:

- tolerant HTML text/title/link/anchor extraction;
- English tokenization plus dictionary/max-match Chinese tokenization;
- immutable inverted-index segments with background merge;
- BM25 field scoring, offline link score, recency and community inputs;
- prefix, phrase, spelling suggestion, duplicate folding, score explanation;
- `Last-Modified`, size, hash, and block-level page change detection;
- immediate/daily/weekly update views.

Exit gate:

- 100,000-document corpus builds inside the disk budget;
- top-20 search P95 is at most 1.5 seconds on the reference simulation;
- index merge preserves a golden result set;
- template-only changes do not create body-change alerts in the historical
  corpus.

### M3 — mail workbench, weeks 10–12

Deliver:

- SMTP submission and POP3 collection state machines;
- bounded RFC-style header and MIME parsing;
- message threading by normalized subject and reference headers;
- private full-text index, attachment hash deduplication;
- user rules, allow/deny lists, conservative quarantine;
- optional, independently disabled Naive Bayes word counters.

Exit gate:

- confirmed messages survive crash injection;
- interoperability corpus passes for the selected SMTP/POP3 clients;
- malformed MIME cannot escape quotas or parser depth limits;
- correcting quarantine updates rules without deleting source messages.

### M4 — offline packs and operations, weeks 13–14

Deliver:

- dependency-closed HTML packs with rewritten local links;
- manifest hashes, incremental updates, volume splitting and resume;
- daily text reports, quotas, queue controls and cleanup;
- overload modes disabling prefetch, conversion, and optional ranking in order.

Exit gate:

- a pack can be browsed after external connectivity is removed;
- unchanged objects are not retransmitted;
- disk and job-queue pressure automatically reaches a stable degraded mode.

### M5 — hardening and pilot, weeks 15–18

Deliver:

- fuzz targets for HTTP, SMTP, POP3, NNTP, MIME, HTML, images and manifests;
- power loss, short write, disk full, timeout and corrupt-data injection;
- i586 release builds and reproducible build metadata;
- Pentium/33.6 kbit/s benchmark report;
- installer, recovery utility, administrator guide and pilot telemetry.

Exit gate:

- seven days of stress without a severe failure or manual restart;
- steady service working set at most 24 MiB;
- cached text hit P95 at most one second;
- no confirmed mail loss and no private-content disclosure;
- two of three pilot organizations elect to continue.

## 5. Immediate implementation sequence

The repository is built in vertical slices. Each step leaves a runnable binary:

1. parser, cache, legacy UI, build and unit-test harness;
2. listener, local route and cache-hit response;
3. bounded origin fetch and atomic cache fill;
4. poll-driven concurrent slots and per-state deadlines;
5. conditional fetch and stale-on-error;
6. persistent stats and capacity reclamation;
7. document extraction and a one-segment search index;
8. subscription record and change-only display;
9. offline pack containing selected cached documents.

The first three steps are the active feasibility slice. Search and watch begin
only after cache crash behavior is covered by tests.

## 6. Verification matrix

Every feature must have at least one test in each applicable row:

| Test class | Examples |
|---|---|
| Unit | parser limits, URL normalization, HTML escaping, checksums |
| Golden corpus | historical browser requests, HTML, mail and news messages |
| Property | encode/decode roundtrip, merge invariance, pack convergence |
| Fault | short write, rename failure, disk full, truncated tail, timeout |
| Security | traversal, request smuggling, cross-user lookup, decompression bomb |
| Performance | allocations, bytes read, CPU/request, index P50/P95/P99 |
| Compatibility | Netscape/IE-shaped requests and HTML 3.2 rendering |

Performance numbers are reported with corpus hash, build flags, CPU throttle,
memory limit, disk latency, link rate, cache state, and percentile definition.

