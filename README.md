# Lighthouse 96

> 让互联网先抵达你，再让你连接互联网。

Lighthouse 96 is a low-resource HTTP cache and offline information server
designed for 1996-class clients and networks. The runtime is written in
conservative C, uses no AI services, and emits pages that work without
JavaScript or modern CSS.

The repository currently contains the first feasibility milestone:

- a bounded HTTP/1.0 request parser;
- an atomic, persistent on-disk response cache;
- an HTML 3.2-compatible status page;
- a small forward-proxy server tying those pieces together;
- deterministic unit and integration tests.

See [docs/IMPLEMENTATION_PLAN.md](docs/IMPLEMENTATION_PLAN.md) for the complete
18-week plan and the exact acceptance gates.

## Build

```sh
make
make test
```

Run a local development instance:

```sh
mkdir -p var/cache
./build/lighthouse96 --listen 127.0.0.1 --port 8080 --cache var/cache
```

Configure an HTTP client to use `127.0.0.1:8080` as its proxy. The built-in
status page is available through the proxy at `http://lighthouse.local/`.

The integrated demo supports plain-HTTP `GET`/`HEAD` proxying, persistent
content-addressed caching, unified search, authenticated Webmail, webpage
subscriptions, offline packs, and the administrator report. SMTP/POP3 and
NNTP protocol state machines are implemented and tested, but their standalone
socket listeners are not yet enabled by the demo launcher. JPEG transformation
is an optional helper build requiring libjpeg development headers.

```sh
# Install libjpeg development headers first.
make image
make test-image
```

## Run the integrated demo

```sh
./scripts/run_demo.sh
```

The script builds the project, creates a private demo user, imports a sample
mail message, starts a local 1996-style origin site, launches Lighthouse, and
primes two cache/search documents. Configure the browser HTTP proxy as
`127.0.0.1:18096`, then open `http://lighthouse.local/`.

Demo credentials are `demo` / `beacon-lamp`. Search for `distributed`, open
Mail, add the demo page under Subscriptions, and build an Offline pack. The
demo state is kept under `var/demo`, so a second run demonstrates persistent
cache and incremental object reuse.

See [docs/DEMO.md](docs/DEMO.md) for the complete walkthrough.

Production deployment for `lighthouse.cwinf.top` is documented in
[docs/DEPLOY.md](docs/DEPLOY.md).

## Resource and protocol limits

All network-facing buffers and field lengths are compile-time bounded. The
server closes each client and upstream connection after one request, sends
`Connection: close`, and rejects unsupported methods and schemes explicitly.
It is intended to be tested under:

- a 24 MiB process working-set target;
- 32 simultaneous client slots;
- 33.6 kbit/s external link shaping;
- i586-compatible compiler flags with no SSE requirement.

## Repository layout

```text
include/       public C interfaces
src/           runtime implementation
tests/         unit and local integration tests
docs/          architecture and delivery plan
scripts/       repeatable smoke-test helpers
```
