# Lighthouse 96 runnable demo

## Start

```sh
./scripts/run_demo.sh
```

The launcher builds the server, creates durable demo state, imports a sample
mail message, starts a local origin site, and primes the public cache/index.
It prints the exact proxy port, origin PID, credentials, and log directory.

Configure only the browser's **HTTP proxy** as `127.0.0.1:18096`. Open:

```text
http://lighthouse.local/
```

When a private page asks for credentials:

```text
user: demo
password: beacon-lamp
```

## Five-minute walkthrough

1. Open the demo origin page. The launcher has already cached it, so the
   response header is `X-Lighthouse-Cache: HIT`.
2. Search for `distributed`. The cached course bulletin appears with its
   field/freshness/link/community score explanation.
3. Open Mail. The imported message appears as a private searchable archive;
   open it to see the rule score and separate delete/spam controls.
4. Open Subscriptions. Add the printed origin URL using the daily interval.
   The background scheduler fetches it, records the title and advances the
   next-check time.
5. Open Offline packs and build a pack for `distributed`. Repeating the build
   reuses the content-addressed object instead of writing it again.
6. Open Administration to see live cache, request, index, subscription and
   byte-saving counters.

## Hero moment: disconnect the origin

In another terminal, run the `kill <Origin PID>` command printed by the
launcher. Then reopen the same origin URL through the configured proxy. It
still returns `200` with:

```text
X-Lighthouse-Cache: HIT
```

Search, Mail, the subscription list, and the generated offline pack continue
to work because they are served entirely from Lighthouse state.

## Stop and reset

Press `Ctrl-C` in the launcher terminal. State is retained under `var/demo`, so
the next launch demonstrates restart recovery and incremental reuse.

To create an isolated fresh demo without deleting anything:

```sh
LH96_DEMO_DIR=/tmp/lighthouse96-fresh ./scripts/run_demo.sh
```

## Automated verification

```sh
make check
make integration
```

The integration test creates an isolated user and mailbox, performs cold and
hot proxy loads, searches the newly indexed page, authenticates Webmail, adds a
subscription, builds an offline pack, opens the administrator page, restarts
the server with the origin down, and confirms another cache hit.
