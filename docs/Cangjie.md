# Cangjie

Load the Cangjie SDK environment and invoke sccache as a wrapper.

```sh
sccache cjc -p src --output-type=staticlib
sccache --show-stats --stats-format=json
```

sccache recognizes `cjc` and `cjc-stage0`, including the Windows `.exe`
names. It caches supported native library, object, CHIR, bitcode and macro
builds. A cache entry includes the primary product and its `.cjo` interface.
The self-hosted `cjcj` backend can embed absolute source paths even in optimized
archives, so its entries retain the working directory and argument spelling.
With `cjnative`, paths under the working directory can share entries across
relocated trees. Debug builds retain path identity unless `--trimpath` covers them.

Package builds take top-level `.cj` sources from the package directory,
including symlinks to source files.
`--test` includes the test files and `--test-only` selects them. For explicit
source arguments, sccache scans an isolated copy of the named sources.
`@response` arguments use UTF-8 with Windows command-line quoting on Windows
and shell-style quoting on Unix. sccache expands them before invoking the
compiler and includes their contents in the cache key.

The key covers the driver, frontend, runtime, resolved transitive `.cjo`
interfaces and `cfg.toml` in `--cfg` and default search directories.
Shared and macro builds also track the native libraries associated
with imported packages. Native macro dependencies are tracked on Linux. Macro
expansion must derive its output from the tracked files and compilation environment.

For static libraries, objects, CHIR and bitcode, sccache keys `-l`/`--library`,
`--link-option` and `--link-options` forwarded by cjpm. These products do not
link the named libraries. Positional versioned libraries such as `libfoo.so.1`
are validated and hashed as files for these products only.
Shared and macro builds with external linker flags, final
executable links, compiler queries, `--incremental-compile` and invocations with
unrecognized or unresolved inputs run the compiler directly.
Shared builds on macOS require an explicit `SDKROOT`. Debug and LTO
shared builds on macOS run directly because they can publish additional files.
Advanced statistics report the compiler as `cangjie`.
