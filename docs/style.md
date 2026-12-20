# Style guide

Architecture conventions every woobeat PR follows, recorded as rules with the in-repo
precedent that already carries them. See [rules](rules.md) and [server](server.md) for the
routing and server contracts these patterns support.

## Architecture patterns

Ten patterns govern package boundaries, dependency wiring, errors, config, context,
concurrency, retries, validation and dependency adoption. Each entry states the rule,
why it exists, a verified repository precedent and the anti-pattern to avoid.

### 1. Composition root and constructor wiring

- **Rule** — `cmd/labctl` wires concrete dependencies by hand through constructors; internal packages take dependencies as constructor arguments and small interfaces, never through package globals or a service locator. The coordinator (`internal/coord`) is composed only in `cmd`; the `cmd-direct-set` and `coord-is-leaf` rules in `.golangci.yml` enforce the command-layer composition boundary.
- **Why** — Explicit construction keeps startup order visible in one place, makes tests construct only what they use, and keeps leaf packages free of import cycles.
- **Precedent** — `cmd/labctl/up.go` creates `coord.NewClient` and brings up the device via `wg.BringUp`; `cmd/labctl/server.go` constructs `coord.NewRegistry`, `coord.NewHandler` and `coord.NewCoordServer`, and starts the server tunnel via `wg.BringUpServer`; `internal/wg/device.go` defines `wg.New` for the device constructor; `cmd/labctl/serve.go` creates `api.NewServer`.
- **Anti-pattern** — Package-level singletons, an `init()` that reaches into another package, or `internal/coord` constructing its own consumers instead of receiving them from `cmd`.

### 2. Errors

- **Rule** — Define sentinel errors named `ErrX` (errname) in the package that owns the failure domain, wrap causes with `%w`, and inspect them with `errors.Is`/`errors.As`. Use lowercase error strings without terminal punctuation (revive `error-strings`, staticcheck ST1005). Do not `panic`, `log.Fatal*` or `os.Exit` in production code outside `cmd/labctl/main.go` (forbidigo; tests excepted). Log or return at boundaries; never silently discard errors (`errcheck` with `check-blank` and `check-type-assertions`).
- **Why** — Sentinel errors preserve a typed channel without a framework; `%w` keeps the chain inspectable, and explicit checks prevent string matching and dropped cleanup failures.
- **Precedent** — `internal/config/types.go` defines `ErrInvalidMTU`, `ErrInvalidPort`, `ErrInvalidEndpoint`, `ErrInvalidName` and related sentinels, wrapping them with `fmt.Errorf("%w: ...")`; `internal/config/types_test.go` checks them with `errors.Is`; `internal/wg/routes/routes_ip.go`, `internal/wg/server.go` and `internal/wg/server_linux.go` join independent failures with `errors.Join`.
- **Anti-pattern** — Returning formatted strings with no sentinel, matching error text with `strings.Contains`, `panic` on bad input, or `_ = err` / ignored type assertions to silence `errcheck`.

### 3. Config boundary: parse once, validate in constructors

- **Rule** — YAML is parsed into typed, validated values exactly once in `internal/config`; every value carries its invariant from construction time. New config types follow the same shape: parse and validate in a constructor returning `(T, error)`, and when a type has several fields to check at once expose a `Validate()` method that returns `errors.Join` of all field errors.
- **Why** — Parsing once at the boundary means downstream packages (`internal/rules`, `internal/dns`, `internal/wg`) receive values that cannot be in an invalid state, and all field errors surface in one pass instead of one per run.
- **Precedent** — `internal/config/types.go` provides `ParseEndpoint`, `NewMTU`, `ParsePort`, `NewProcessName`, `NewPrefixList` and `NewAddressList`, each returning a sentinel-wrapped error; `internal/config/yaml.go` (`ParseYAML`) is the single YAML decode entry; multi-error reporting uses `errors.Join` as in `internal/wg/routes/routes_ip.go` and `internal/wg/server.go`.
- **Anti-pattern** — Passing raw strings or YAML nodes across package boundaries, re-validating the same field in several layers, returning only the first failure from a multi-field checker, or adding struct-tag validation for config defaults.

### 4. Context first, no context.TODO

- **Rule** — `ctx context.Context` is the first parameter of any function that does I/O, waits or calls another context-aware dependency (revive `context-as-argument`). Never use `context.TODO()` (forbidigo); `context.Background()` is allowed only at entry and composition points such as `cmd/labctl` and top-level package entry points that have no caller-supplied context.
- **Why** — Passing context explicitly makes cancellation and deadlines flow through control-plane calls, while the narrow `Background` exception keeps process entry points explicit instead of hiding a TODO.
- **Precedent** — `internal/coord/client.go` takes `ctx context.Context` first in `Register`, `Fetch`, `ReportEndpoints` and `Poll`, and `sleepContext(ctx context.Context, ...)` selects on `ctx.Done()`; `cmd/labctl/up.go` creates `context.WithCancel(context.Background())` at the command boundary.
- **Anti-pattern** — Storing contexts in structs, passing `nil` contexts, using `context.TODO()` as a placeholder, or calling `context.Background()` where a caller-supplied context already exists.

### 5. Concurrency and fan-out

- **Rule** — Use idiomatic Go concurrency: goroutines with channels or atomics, `sync.WaitGroup` for joining, and `golang.org/x/sync/errgroup` (BSD-3) as the approved fan-out tool when a real fan-out appears. The first use of `errgroup` must land with a `-race` test proving the first error cancels sibling goroutines. Never wrap the vendored `third_party/wireguard-go` data path with a concurrency or functional library.
- **Why** — Most woobeat concurrency is a small fixed set of loops; `errgroup` adds structured cancellation only when fan-out is real. Keeping third-party packet paths untouched preserves the vendored fork's hot path and upgrade boundary.
- **Precedent** — `internal/dns/server.go` runs accept loops with `sync.WaitGroup` and updates counters with `atomic.Uint64`; `internal/wg/bind_linux.go` uses `atomic.Pointer` and atomic counters; `go.mod` currently lists `golang.org/x/sync` only as an indirect requirement and no Go source imports it directly; the vendored fork lives at `third_party/wireguard-go`.
- **Anti-pattern** — Starting unbounded goroutines with no cancellation, using `errgroup` for a single background loop, or introducing an FP or concurrency framework into `third_party/wireguard-go`.

### 6. Retry

- **Rule** — Control-plane calls retry with a hand-written, context-aware loop: a timer or backoff selected against `ctx.Done()`. Consider `avast/retry-go` or `cenkalti/backoff` (both MIT) only after three or more call sites need the same retry behavior.
- **Why** — A short loop keeps the cancellation point visible and avoids a dependency for one call site; the three-call-site threshold names when a library earns its place.
- **Precedent** — `internal/coord/client.go` implements `sleepContext(ctx context.Context, d time.Duration) bool` with `time.NewTimer` and a `select` on `ctx.Done()`, and `Poll` uses it for the control-plane poll and backoff loop.
- **Anti-pattern** — `time.Sleep` in a retry path that ignores cancellation, unbounded retries, or adding a retry library before the third call site exists.

### 7. Validation libraries

- **Rule** — Hand-written constructor and `errors.Join` checks are the default for config validation. `go-ozzo/ozzo-validation` (MIT) is the only named candidate, and only if config-validation logic repeats a third time; no struct-tag validator is used by default.
- **Why** — Typed constructors already put each invariant next to its type, and keeping validation in plain Go avoids magic tags and reflection on the config hot path.
- **Precedent** — `internal/config/types.go` validates endpoints, MTUs, ports, names and prefix and address lists by hand; `internal/wg/server_linux.go` and `internal/wg/server.go` collect multiple errors with `errors.Join`.
- **Anti-pattern** — Sprinkling `validate:"..."` struct tags on config structs, duplicating field rules between YAML decoding and constructors, or adopting `go-ozzo/ozzo-validation` before the third repetition.

### 8. Library adoption gate

- **Rule** — Before adding any dependency: license must be MIT, BSD or Apache-2.0; there must be maintenance evidence (recent release or commit); it must pass the strict lint set; the same PR must add the depguard entry and license check; and the smallest validating spike must run on a throwaway branch first. GPL components stay quarantined outside `cmd/` and `internal/` (see the [README license provenance table](../README.md#license-provenance)).
- **Why** — The core links only MIT-compatible code and runs a strict linter; gating adoption up front prevents a dependency from arriving without a boundary rule, a license record or a maintenance signal.
- **Precedent** — `.golangci.yml` holds the `depguard` rule set and the strict lint configuration; `README.md` records component licenses in its License provenance table and states the GPL quarantine; `scripts/check.sh` is the repository gate that runs lint on the result.
- **Anti-pattern** — Adding a module to `go.mod` without a depguard rule or license table update, relying on a single-maintainer library with no release history, or linking a GPL package into `cmd/` or `internal/`.

### 9. FP decision record

- **Rule** — Keep errors and composition idiomatic: sentinel errors with `%w`, `errors.Is`/`errors.As`, constructors and explicit wiring, and `errgroup` only for real fan-out. `IBM/fp-go` was evaluated as the closest Effect-style runtime and rejected on 2026-12-19; `samber/mo` was not adopted either, so the FP direction is dropped wholesale and the idiomatic patterns above replace the framework.
- **Why** — fp-go at the evaluated revision had roughly 14 importing modules (mostly the maintainer's own), a bus factor of about one (736 of roughly 880 commits by one author), a `Result` error type fixed to plain `error` (no typed error channel beyond `%w` plus `errors.Is`/`errors.As`), `%w` context lost at `R.Unwrap` boundaries, a Go 1.24 floor against this module's `go 1.23.1`, and it pulls `urfave/cli/v3` into the module graph; community sentiment on X, HN and Reddit was predominantly negative ("code is no longer Go"), with no production case studies found.
- **Precedent** — `internal/config/types.go` carries the sentinel error set and `%w` wrapping, `internal/wg/routes/routes_ip.go` and `internal/wg/server.go` carry `errors.Join`, and `internal/coord/client.go` carries the hand-written `sleepContext` retry loop; `go.mod` pins `go 1.23.1`.
- **Anti-pattern** — Re-litigating the 2026-12-19 rejection without a change in the flip conditions below, adopting an FP framework in a side package, or wrapping `third_party/wireguard-go` with `Effect`/`Option` pipelines.

| Candidate | Verdict (2026-12-19) | Flip condition |
|---|---|---|
| `IBM/fp-go` | Rejected: no typed-error gain over sentinels, Go 1.24 floor, `urfave/cli/v3` in the module graph, bus factor ~1 | Flip if the control plane grows into a service with many injected collaborators, retries, timeouts and clock-driven tests composed in one place, and a second maintainer will read `F.Flow`/`Effect[C, A]` code; even then prefer `errgroup` + backoff or retry-go + a hand-rolled clock |
| `samber/mo` | Not adopted: FP direction dropped wholesale; cross-type `Map`/`FlatMap` live in subpackages, and this module pins Go 1.23 | Flip only if a single pure parser would visibly simplify and the FP direction is reopened |
| `golang.org/x/sync/errgroup` | Approved for a real fan-out; currently indirect in `go.mod` | Flip from indirect to direct when a real fan-out appears, with a `-race` test that the first error cancels siblings |
| `avast/retry-go` and `cenkalti/backoff` | Deferred: the hand-written `sleepContext` loop is enough for current call sites | Flip at three or more call sites needing the same retry behavior (both MIT) |
| `go-ozzo/ozzo-validation` | Deferred: hand-written constructors cover current config validation; no struct-tag validator by default | Flip at the third repetition of config-validation logic (MIT) |

### 10. Layering pointer

- **Rule** — The eight `depguard` rules in `.golangci.yml` (`internal-no-cmd`, `config-is-leaf`, `coord-is-leaf`, `api-is-leaf`, `rules-layer`, `dns-layer`, `wg-layer`, `cmd-direct-set`) are the executable freeze of the first-party import DAG. A new import edge requires a `depguard` change in the same PR, reviewed before the code edge lands.
- **Why** — Encoding the allowed layer direction in lint makes forbidden edges fail in CI instead of surviving in prose; the rule names carry the rationale in their `desc` fields.
- **Precedent** — `.golangci.yml` defines the eight rules; `scripts/check.sh` runs host and Linux `golangci-lint`, including `GOOS=linux golangci-lint run`; the current DAG leaves `internal/config`, `internal/coord` and `internal/api` as leaves composed in `cmd`.
- **Anti-pattern** — Adding an import edge first and updating `depguard` later, weakening a rule to make a feature compile, or bypassing the layer boundary with an `experiments/` copy that later becomes production code.

## Google baseline

The baseline is the [Google Go Style Guide](https://google.github.io/styleguide/go/), with rule detail on the [Decisions](https://google.github.io/styleguide/go/decisions) page where a rule below cites it. Only the machine-checkable subset is enforced here; each row names the tool that enforces it.

| Area | Adopted rule | Enforced by |
|---|---|---|
| Formatting | gofumpt formatting and gci import grouping (`standard`, `default`, `localmodule`; `third_party` excluded) | `golangci-lint fmt --diff cmd internal experiments` in `scripts/check.sh` and CI `lint` |
| Naming and initialisms | revive `var-naming` and `receiver-naming`, plus staticcheck `all` minus the four disabled doc-comment checks | `golangci-lint run` (config `.golangci.yml`) |
| Import grouping | gci sections `[standard, default, localmodule]` | `golangci-lint fmt --diff cmd internal experiments` |
| Error strings | lowercase error strings without terminal punctuation | revive `error-strings` and staticcheck ST1005 |
| Error-return placement | return the error last and avoid else after return | revive `error-return` and `indent-error-flow` |

## House deviations

- **Zero comments** — `scripts/nocomments` is an AST gate over `cmd` and `internal`, run in hard mode by `go run woobeat/scripts/nocomments` in `scripts/check.sh`. Its allowlist is limited to build tags (`// +build `), `//go:` directives, the cgo preamble, generated-code skip (`// Code generated ... DO NOT EDIT.`), and single-line `// Copyright ` or `// SPDX-License-Identifier:` headers. Exported-symbol documentation lives in `README.md` and `docs/` rather than godoc.
- **No line-length gate** — `lll` is not enabled; Google sets no fixed line length.
- **Doc-comment linters off by name** — staticcheck ST1000, ST1020, ST1021 and ST1022 are disabled, and revive `exported`, `package-comments` and `comment-spacings` are not enabled.

## Gate commands

`bash scripts/check.sh` is the fact-standard local gate; `just check` is a thin wrapper for it. `golangci-lint` is required locally and pinned to v2.16.0: when it is absent, `scripts/check.sh` fails hard with the install hint `go install github.com/golangci/golangci-lint/v2/cmd/golangci-lint@v2.16.0`.

`justfile` recipes are thin definitions: `check` runs `bash scripts/check.sh`, `fmt` runs `golangci-lint fmt cmd internal experiments`, and `lint` runs `golangci-lint run`.

| Command | Where enforced |
|---|---|
| `golangci-lint fmt --diff cmd internal experiments` | `scripts/check.sh` first step (fmt gate); CI `lint` job |
| `go run woobeat/scripts/nocomments` | `scripts/check.sh` hard nocomments gate over `cmd` and `internal` |
| `go vet ./...` | `scripts/check.sh` host vet |
| `GOOS=$os GOARCH=amd64 go build ./...` | `scripts/check.sh` cross build in the `for os in linux darwin windows; do` loop |
| `GOOS=$os GOARCH=amd64 go vet ./...` | `scripts/check.sh` cross vet in the same loop |
| `go test ./... -count=1` | `scripts/check.sh`; `just test`; CI `test` job |
| `bash -n scripts/*.sh` | `scripts/check.sh` |
| `golangci-lint run` | `scripts/check.sh` host lint; `just lint`; CI `lint` job |
| `GOOS=linux golangci-lint run` | `scripts/check.sh` |
| `bash scripts/check.sh` | `just check` recipe (thin wrapper for `scripts/check.sh`) |
| `golangci-lint fmt cmd internal experiments` | `just fmt` recipe |
| `go install github.com/golangci/golangci-lint/v2/cmd/golangci-lint@v2.16.0` | `scripts/check.sh` hard-fail install hint when `golangci-lint` is absent (required, pinned v2.16.0) |
| `GOOS=${{ matrix.goos }} GOARCH=amd64 go vet ./...` | CI `vet-build` matrix (`linux`, `darwin`, `windows`) |
| `GOOS=${{ matrix.goos }} GOARCH=amd64 go build ./...` | CI `vet-build` matrix (`linux`, `darwin`, `windows`) |
| `go run golang.org/x/vuln/cmd/govulncheck@latest ./...` | CI `govulncheck` job (schedule or workflow_dispatch only) |

CI (`.github/workflows/ci.yml`) runs `test` (`go test ./... -count=1`), the `vet-build` matrix over `linux`, `darwin` and `windows` (`GOOS=${{ matrix.goos }} GOARCH=amd64 go vet ./...`, then `GOOS=${{ matrix.goos }} GOARCH=amd64 go build ./...`), and `lint` (including `golangci-lint fmt --diff cmd internal experiments` with pinned `v2.16.0`). `govulncheck` runs `go run golang.org/x/vuln/cmd/govulncheck@latest ./...` only for `schedule` or `workflow_dispatch`.

## Baselines shrink-only

`.golangci.yml` exclusions are the single source of truth; this section keeps only the category counts and the exact commands that reproduce them. Baselines are shrink-only: anchored exact paths only, no new baselines in feature PRs, touching a baselined file must not increase its hits, and `_test.go` exemptions stay as configured (funlen and mnd exempt test files).

| Category | Count | Counting command |
|---|---|---|
| `cyclop` exclusions | 72 | `grep -c 'linters: \[cyclop\]' .golangci.yml` |
| `funlen` exclusions | 21 | `grep -c 'linters: \[funlen\]' .golangci.yml` plus the one `[funlen, mnd]` combo entry |
| `mnd` exclusions | 24 | `grep -c 'linters: \[mnd\]' .golangci.yml` plus the one `[funlen, mnd]` combo entry |
| `G3 nolint migration` exclusions | 18 | `grep -c 'G3 nolint migration' .golangci.yml` |

## Layer graph

The measured first-party DAG is the six internal edges below plus the four-package direct set composed by `cmd/labctl`. Reproduce the raw list with `go list -f '{{.ImportPath}}|{{join .Imports ","}}' ./cmd/... ./internal/...`, then filter imports to `woobeat/internal`:

| From | To |
|---|---|
| `rules` | `config` |
| `dns` | `config` |
| `dns` | `rules` |
| `wg` | `config` |
| `wg` | `dns` |
| `wg` | `rules` |

- **Command-layer direct set** — `cmd/labctl` → `{api, config, coord, wg}` (4 direct internal imports; `dns` and `rules` are reached through `wg`).
- **Leaves** — `config`, `coord` and `api` import no first-party package.
- **Depguard rules (8)** — `internal-no-cmd`, `config-is-leaf`, `coord-is-leaf`, `api-is-leaf`, `rules-layer`, `dns-layer`, `wg-layer`, `cmd-direct-set`. A new import edge needs a `depguard` change in the same PR, reviewed before the code edge lands (see pattern 10).

## Scope exclusions

- **`third_party/wireguard-go`** — verbatim fork; its contract lives in [UPSTREAM.md](../third_party/wireguard-go/UPSTREAM.md). `third_party` is excluded from the formatters.
- **`experiments/`** — inside the fmt gate (`cmd internal experiments`) with 1 Go file, but outside the nocomments roots (`cmd` and `internal`).
- **`scripts/nocomments`** — outside its own gate roots: the gate scans `cmd` and `internal`, so the checker is scoped by the gate run rather than by self-scan.
