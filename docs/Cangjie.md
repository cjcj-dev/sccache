# Cangjie

Load the Cangjie SDK environment and invoke sccache as a wrapper.

```sh
sccache cjc -p src --output-type=staticlib
sccache --show-stats --stats-format=json
```

sccache recognizes `cjc` and `cjc-stage0`, including the Windows `.exe`
names. It caches supported native library, object, CHIR, bitcode and macro
builds. A cache entry includes the primary product and its `.cjo` interface.
Absolute paths inside the working directory can share entries across relocated
trees. Debug builds retain path identity unless `--trimpath` covers the paths.

Package builds take top-level `.cj` sources from the package directory,
including symlinks to source files.
`--test` includes the test files and `--test-only` selects them. For explicit
source arguments, sccache scans an isolated copy of the named sources.
`@response` arguments use UTF-8 with Windows command-line quoting on Windows
and shell-style quoting on Unix. sccache expands them before invoking the
compiler and includes their contents in the cache key.

The key covers the driver, frontend, runtime, and resolved transitive `.cjo`
interfaces. Shared and macro builds also track the native libraries associated
with imported packages. Native macro dependencies are tracked on Linux. Macro
expansion must derive its output from the tracked files and compilation environment.

Compiler queries, final executable links, arbitrary linker options, incremental
builds, and invocations with unrecognized or unresolved inputs run the compiler
directly. Shared builds on macOS require an explicit `SDKROOT`. Debug and LTO
shared builds on macOS run directly because they can publish additional files.
Advanced statistics report the compiler as `cangjie`.
