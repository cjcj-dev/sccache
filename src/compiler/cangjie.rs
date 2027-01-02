// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

use super::msvc::SplitMsvcResponseFileArgs;
use super::{
    CCompileCommand, CacheControl, Cacheable, ColorMode, Compilation, CompileCommand, Compiler,
    CompilerArguments, CompilerHasher, CompilerKind, DirectCacheType, HashResult, Language,
    SingleCompileCommand,
};
use crate::cache::{FileObjectSource, Storage};
use crate::dist;
use crate::errors::*;
use crate::mock_command::{CommandCreatorSync, RunCommand};
use crate::util::{Digest, HashToDigest, run_input_output};
use async_trait::async_trait;
use filetime::FileTime;
use fs_err as fs;
use serde::Deserialize;
use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::env;
use std::ffi::{OsStr, OsString};
use std::hash::Hash;
use std::path::{Path, PathBuf};
use std::sync::{Arc, LazyLock, Mutex};
use tempfile::TempDir;

type Environment = [(OsString, OsString)];

#[derive(Debug)]
struct CannotCacheError {
    reason: &'static str,
    detail: String,
}

impl std::fmt::Display for CannotCacheError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.detail)
    }
}

impl std::error::Error for CannotCacheError {}

fn cannot_cache(reason: &'static str, detail: impl Into<String>) -> anyhow::Error {
    anyhow::Error::new(CannotCacheError {
        reason,
        detail: detail.into(),
    })
}

#[derive(Clone, Debug)]
pub(super) struct Cangjie {
    executable: PathBuf,
    version: String,
    host: String,
    digests: Arc<Mutex<HashMap<PathBuf, (FileStamp, String)>>>,
    scans: Arc<Mutex<HashMap<(String, String), Package>>>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct FileStamp {
    len: u64,
    modified: FileTime,
    #[cfg(unix)]
    identity: (u64, u64, i64, i64),
}

impl FileStamp {
    fn new(metadata: &std::fs::Metadata) -> Self {
        #[cfg(unix)]
        use std::os::unix::fs::MetadataExt;

        Self {
            len: metadata.len(),
            modified: FileTime::from_last_modification_time(metadata),
            #[cfg(unix)]
            identity: (
                metadata.dev(),
                metadata.ino(),
                metadata.ctime(),
                metadata.ctime_nsec(),
            ),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Product {
    Static,
    Shared,
    Object,
    Chir,
    Bitcode,
    Macro,
}

#[derive(Clone, Debug)]
struct Arguments {
    command: Vec<OsString>,
    key_args: Vec<OsString>,
    scan_args: Vec<OsString>,
    responses: Vec<String>,
    package: Option<PathBuf>,
    sources: Vec<PathBuf>,
    extra_inputs: Vec<PathBuf>,
    pgo_profile: Option<PathBuf>,
    toolchain_dirs: Vec<PathBuf>,
    cfg_dirs: Vec<PathBuf>,
    macro_libs: Vec<PathBuf>,
    imports: Vec<PathBuf>,
    libraries: Vec<PathBuf>,
    output_dir: Option<PathBuf>,
    output: Option<PathBuf>,
    target: Option<String>,
    product: Product,
    lto: bool,
    native_lto: bool,
    freestanding: bool,
    debug: bool,
    trimpath: Option<PathBuf>,
    test: bool,
    test_only: bool,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Package {
    package: String,
    is_macro: bool,
    dependencies: Vec<Dependency>,
    #[serde(rename = "std-dependencies")]
    std_dependencies: Vec<BTreeMap<String, Vec<String>>>,
    product: bool,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Dependency {
    package: String,
    or_package: Option<String>,
}

#[derive(Clone)]
struct Prepared {
    key: String,
    outputs: Vec<FileObjectSource>,
    previous_outputs: Vec<Option<FileStamp>>,
    forbidden_sidecars: Vec<PathBuf>,
    inputs: BTreeMap<PathBuf, FileStamp>,
    missing_inputs: BTreeSet<PathBuf>,
    sources: Vec<PathBuf>,
}

#[derive(Clone)]
struct Hasher {
    compiler: Cangjie,
    args: Arguments,
    prepared: Option<Prepared>,
}

impl std::fmt::Debug for Hasher {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Cangjie")
            .field("args", &self.args.command)
            .finish()
    }
}

struct CangjieCompilation {
    executable: PathBuf,
    args: Arguments,
    cwd: PathBuf,
    cwd_in_key: bool,
    env: Vec<(OsString, OsString)>,
    outputs: Vec<FileObjectSource>,
    previous_outputs: Vec<Option<FileStamp>>,
    forbidden_sidecars: Vec<PathBuf>,
    inputs: BTreeMap<PathBuf, FileStamp>,
    missing_inputs: BTreeSet<PathBuf>,
    sources: Vec<PathBuf>,
}

impl Cangjie {
    fn backend(&self) -> Option<&str> {
        self.version.lines().find_map(|line| {
            let version = line.strip_prefix("Cangjie Compiler: ")?;
            version.rsplit_once(" (")?.1.strip_suffix(')')
        })
    }

    pub(super) fn is_executable(path: &Path) -> bool {
        path.file_name()
            .and_then(OsStr::to_str)
            .is_some_and(|name| {
                matches!(
                    name.to_ascii_lowercase().as_str(),
                    "cjc" | "cjc.exe" | "cjc-stage0" | "cjc-stage0.exe"
                )
            })
    }

    pub(super) async fn detect<T: CommandCreatorSync>(
        creator: &T,
        executable: &Path,
        cwd: &Path,
        env: &Environment,
    ) -> Result<Self> {
        let output = invoke(creator, executable, [OsStr::new("--version")], cwd, env).await?;
        let version = String::from_utf8(output)?;
        let host = version
            .lines()
            .find_map(|line| line.strip_prefix("Target: "))
            .context("missing Cangjie target in --version output")?;
        if !version.lines().any(|line| {
            line.strip_prefix("Cangjie Compiler: ")
                .is_some_and(|version| version.starts_with(|c: char| c.is_ascii_digit()))
        }) {
            bail!("unrecognized Cangjie --version output");
        }
        Ok(Self {
            executable: executable.to_owned(),
            host: host.trim().to_owned(),
            version,
            digests: Arc::default(),
            scans: Arc::default(),
        })
    }

    fn tool_digest(&self, path: &Path) -> Result<String> {
        // On Unix ctime and inode also detect replacements that preserve mtime.
        // Windows has no corresponding portable change-time check.
        if !cfg!(unix) {
            return digest_file(path);
        }
        let file = fs::File::open(path)?;
        let stamp = FileStamp::new(&file.metadata()?);
        if let Some((previous, digest)) = self.digests.lock().unwrap().get(path)
            && *previous == stamp
        {
            return Ok(digest.clone());
        }
        let digest = Digest::reader_sync(file)?;
        if stamp != FileStamp::new(&fs::metadata(path)?) {
            bail!("toolchain file changed while hashing {}", path.display());
        }
        let mut digests = self.digests.lock().unwrap();
        if digests.len() >= 4096 {
            digests.clear();
        }
        digests.insert(path.to_owned(), (stamp, digest.clone()));
        Ok(digest)
    }

    fn fingerprint(
        &self,
        sdk: &Sdk,
        paths: &[PathBuf],
        loader_paths: &[PathBuf],
        toolchain_dirs: &[PathBuf],
    ) -> Result<String> {
        let mut files = BTreeSet::from([self.executable.clone()]);
        let frontend = if cfg!(windows) {
            "cjc-frontend.exe"
        } else {
            "cjc-frontend"
        };
        for root in [&sdk.compiler_root, &sdk.home] {
            add_file(&mut files, root.join("bin").join(frontend))?;
            for tuple in [&sdk.host.tuple, &sdk.target.tuple] {
                let runtime = root.join("runtime/lib").join(tuple);
                for name in [
                    "libcangjie-runtime.so",
                    "libcangjie-runtime.dylib",
                    "libcangjie-runtime.dll",
                    "cangjie-runtime.dll",
                ] {
                    for directory in [&runtime, root, &root.join("bin")] {
                        add_file(&mut files, directory.join(name))?;
                    }
                }
            }
        }
        if let Some(parent) = self.executable.parent() {
            add_file(&mut files, parent.join(frontend))?;
        }
        for directory in loader_paths {
            collect_files(directory, &mut files, |name| {
                (name.starts_with("libcangjie-")
                    || name.starts_with("cangjie-runtime")
                    || name.starts_with("libLLVM")
                    || name.starts_with("libLTO")
                    || name.starts_with("libboundscheck"))
                    && native_library_name(name)
            })?;
        }
        for root in [&sdk.home, &sdk.compiler_root] {
            let llvm = root.join("third_party/llvm");
            for name in [
                "opt",
                "llc",
                "llvm-ar",
                "llvm-link",
                "llvm-objcopy",
                "ld.lld",
                "ld64.lld",
                "wasm-ld",
            ] {
                add_file(
                    &mut files,
                    llvm.join("bin")
                        .join(format!("{name}{}", env::consts::EXE_SUFFIX)),
                )?;
            }
            collect_files(&llvm.join("lib"), &mut files, native_library_name)?;
        }
        let mut path_tools = vec![
            Cow::Borrowed("ar"),
            Cow::Borrowed("llvm-ar"),
            Cow::Borrowed("ld"),
            Cow::Borrowed("libtool"),
            Cow::Borrowed("strip"),
        ];
        if matches!(sdk.target.os, "darwin" | "ios") && sdk.host.os != "darwin" {
            for major in (14..=30).rev() {
                path_tools.push(Cow::Owned(format!("llvm-ar-{major}")));
            }
        }
        let mut toolchain_names = vec![
            Cow::Borrowed("ar"),
            Cow::Borrowed("llvm-ar"),
            Cow::Borrowed("ld"),
            Cow::Borrowed("ld.lld"),
            Cow::Borrowed("ld64.lld"),
            Cow::Borrowed("wasm-ld"),
            Cow::Borrowed("libtool"),
            Cow::Borrowed("strip"),
        ];
        if sdk.is_cross() && !sdk.target.effective_triple.is_empty() {
            for suffix in ["ar", "ld"] {
                let prefixed = format!("{}-{suffix}", sdk.target.effective_triple);
                path_tools.push(Cow::Owned(prefixed.clone()));
                toolchain_names.push(Cow::Owned(prefixed));
            }
        }
        for name in &path_tools {
            if let Some(path) = find_program(paths, name) {
                files.insert(path);
            }
        }
        // Hash -B/--toolchain overrides separately from PATH because the driver
        // checks -B before bundled LLVM tools (e.g. MachO selects -B/ar over llvm-ar).
        let mut toolchain_tools = Vec::new();
        if !toolchain_dirs.is_empty() {
            for name in &toolchain_names {
                if let Some(path) = find_program(toolchain_dirs, name) {
                    toolchain_tools.push((name.as_ref().to_owned(), path));
                }
            }
        }

        let mut key = Digest::new();
        (&self.version, &self.executable, &sdk.compiler_root)
            .hash(&mut HashToDigest { digest: &mut key });
        for path in files {
            (path.file_name(), self.tool_digest(&path)?)
                .hash(&mut HashToDigest { digest: &mut key });
        }
        for (name, path) in toolchain_tools {
            ("toolchain", name, self.tool_digest(&path)?)
                .hash(&mut HashToDigest { digest: &mut key });
        }
        Ok(key.finish())
    }
}

async fn invoke<T: CommandCreatorSync>(
    creator: &T,
    executable: &Path,
    args: impl IntoIterator<Item = &OsStr>,
    cwd: &Path,
    env: &Environment,
) -> Result<Vec<u8>> {
    let mut command = creator
        .clone()
        .new_command_with_env(executable, env.iter().cloned());
    command
        .args(&args.into_iter().collect::<Vec<_>>())
        .current_dir(cwd);
    Ok(run_input_output(command, None).await?.stdout)
}

fn env_value<'a>(env: &'a Environment, key: &str) -> Option<&'a OsStr> {
    env.iter()
        .rev()
        .find(|(name, _)| {
            if cfg!(windows) {
                name.eq_ignore_ascii_case(key)
            } else {
                name == key
            }
        })
        .map(|(_, value)| value.as_os_str())
}

fn key_environment(env: &Environment, macros: bool) -> Vec<&(OsString, OsString)> {
    let mut variables = env
        .iter()
        .filter(|(name, _)| {
            let name = name.to_string_lossy();
            let name = if cfg!(windows) {
                Cow::Owned(name.to_ascii_uppercase())
            } else {
                name
            };
            // The command runner removes jobserver flags before spawning cjc,
            // so even macros cannot observe cjpm's per-build FIFO path.
            if name.starts_with("SCCACHE_")
                || matches!(
                    name.as_ref(),
                    "PWD" | "OLDPWD" | "SHLVL" | "_" | "MAKEFLAGS" | "MFLAGS" | "CARGO_MAKEFLAGS"
                )
            {
                return false;
            }
            macros
                || name.starts_with("CANGJIE")
                || name.starts_with("CJC")
                || name.starts_with("LC_")
                || name.starts_with("LD_")
                || name.starts_with("DYLD_")
                || matches!(
                    name.as_ref(),
                    "PATH"
                        | "CJPM_JOBSERVER"
                        | "PATHEXT"
                        | "LIBRARY_PATH"
                        | "COMPILER_PATH"
                        | "GCC_EXEC_PREFIX"
                        | "LIB"
                        | "LIBPATH"
                        | "INCLUDE"
                        | "SYSTEMROOT"
                        | "SDKROOT"
                        | "DEVELOPER_DIR"
                        | "MACOSX_DEPLOYMENT_TARGET"
                        | "SOURCE_DATE_EPOCH"
                        | "ZERO_AR_DATE"
                        | "LANG"
                        | "LANGUAGE"
                        | "TZ"
                        | "TERM"
                        | "NO_COLOR"
                        | "CLICOLOR"
                        | "CLICOLOR_FORCE"
                )
        })
        .collect::<Vec<_>>();
    variables.sort();
    variables
}

fn env_paths(env: &Environment, key: &str, cwd: &Path) -> Vec<PathBuf> {
    env_value(env, key)
        .into_iter()
        .flat_map(env::split_paths)
        .map(|path| cwd.join(path))
        .collect()
}

fn relative(path: &Path, cwd: &Path) -> PathBuf {
    path.strip_prefix(cwd)
        .unwrap_or(path)
        .components()
        .collect()
}

pub(crate) fn expand_local_response_files(
    executable: &Path,
    arguments: Vec<OsString>,
    cwd: &Path,
) -> Vec<OsString> {
    if Cangjie::is_executable(executable)
        && arguments
            .iter()
            .any(|arg| arg.as_encoded_bytes().starts_with(b"@"))
    {
        let mut expanded = Vec::new();
        if expand_response_files(
            &arguments,
            cwd,
            cfg!(windows),
            0,
            &mut expanded,
            &mut Vec::new(),
        )
        .is_ok()
        {
            return expanded;
        }
    }
    arguments
}

fn expand_response_files(
    arguments: &[OsString],
    cwd: &Path,
    windows: bool,
    depth: usize,
    expanded: &mut Vec<OsString>,
    responses: &mut Vec<String>,
) -> Result<()> {
    if depth > 16 {
        bail!("nested Cangjie response files exceed the depth limit");
    }
    for arg in arguments {
        if let Some(path) = arg.to_str().and_then(|arg| arg.strip_prefix('@')) {
            let path = cwd.join(path);
            let metadata = fs::metadata(&path)?;
            if !metadata.is_file() || metadata.len() > 8 * 1024 * 1024 || responses.len() >= 128 {
                bail!("unsupported Cangjie response file {}", path.display());
            }
            let bytes = fs::read(path)?;
            let contents = std::str::from_utf8(&bytes)?.trim_start_matches('\u{feff}');
            let args = if windows {
                SplitMsvcResponseFileArgs::new(contents).collect()
            } else {
                shlex::split(contents).context("invalid quoting in Cangjie response file")?
            };
            let args = args.into_iter().map(OsString::from).collect::<Vec<_>>();
            responses.push(Digest::reader_sync(bytes.as_slice())?);
            expand_response_files(&args, cwd, windows, depth + 1, expanded, responses)?;
        } else {
            expanded.push(arg.clone());
        }
    }
    Ok(())
}

fn parse_arguments(arguments: &[OsString], cwd: &Path) -> anyhow::Result<Arguments, &'static str> {
    let mut command = Vec::new();
    let mut responses = Vec::new();
    expand_response_files(
        arguments,
        cwd,
        cfg!(windows),
        0,
        &mut command,
        &mut responses,
    )
    .map_err(|_| "Cangjie response file")?;

    let mut parsed = Arguments {
        command: Vec::new(),
        key_args: Vec::new(),
        scan_args: Vec::new(),
        responses,
        package: None,
        sources: Vec::new(),
        extra_inputs: Vec::new(),
        pgo_profile: None,
        toolchain_dirs: Vec::new(),
        cfg_dirs: Vec::new(),
        macro_libs: Vec::new(),
        imports: Vec::new(),
        libraries: Vec::new(),
        output_dir: None,
        output: None,
        target: None,
        product: Product::Static,
        lto: false,
        native_lto: false,
        freestanding: false,
        debug: false,
        trimpath: None,
        test: false,
        test_only: false,
    };
    let mut product = None;
    let mut macro_build = false;
    let mut requires_non_linking = false;
    let mut args = command.iter();
    while let Some(arg) = args.next() {
        let arg = arg.to_str().ok_or("Cangjie non-UTF-8 argument")?;
        // cjc ignores empty standalone argv entries (e.g. from CMake generator expressions).
        if arg.is_empty() {
            continue;
        }
        let (option, inline_value) = arg
            .split_once('=')
            .map_or((arg, None), |(k, v)| (k, Some(v)));
        let (option, inline_value) =
            if inline_value.is_none() && option.starts_with('-') && !option.starts_with("--") {
                ["-L", "-l", "-o", "-j", "-B"]
                    .into_iter()
                    .find_map(|prefix| {
                        option
                            .strip_prefix(prefix)
                            .filter(|v| !v.is_empty())
                            .map(|v| (prefix, Some(v)))
                    })
                    .unwrap_or((option, inline_value))
            } else {
                (option, inline_value)
            };
        let mut value = || {
            inline_value
                .or_else(|| args.next().and_then(|value| value.to_str()))
                .filter(|value| !value.is_empty() && !value.starts_with('-'))
                .ok_or("Cangjie missing option value")
        };

        match option {
            "--version" | "-v" | "--help" | "-h" | "--scan-dependency" | "--parse-ast" => {
                return Err("Cangjie compiler query");
            }
            option if option.starts_with("--dump-") || option.starts_with("--print-") => {
                return Err("Cangjie compiler query");
            }
            "-l" | "--library" | "--link-option" | "--link-options" => {
                requires_non_linking = true;
                let name = if option == "--library" { "-l" } else { option };
                // Linker arguments are opaque, including leading dashes and spaces.
                let value = inline_value
                    .or_else(|| args.next().and_then(|value| value.to_str()))
                    .filter(|value| !value.is_empty())
                    .ok_or("Cangjie missing option value")?;
                parsed.key_args.extend([name.into(), value.into()]);
            }
            "--incremental-compile"
            | "--save-temps"
            | "--plugin"
            | "--verbose"
            | "-V"
            | "--debug-macro" => return Err("Cangjie compiler side effects"),
            "--pgo-instr-gen" | "--pgo-gen" | "--fprofile-generate" => {
                return Err("Cangjie PGO instrumentation");
            }
            "--pgo-instr-use" | "--pgo-use" => {
                let value = value()?;
                let path = PathBuf::from(value);
                if path.extension() != Some(OsStr::new("profdata")) {
                    return Err("Cangjie unsupported PGO profile");
                }
                if parsed.pgo_profile.replace(path).is_some() {
                    return Err("Cangjie repeated PGO profile");
                }
                parsed.key_args.push("--pgo-instr-use".into());
            }
            "-B" | "--toolchain" => {
                let value = value()?;
                parsed.toolchain_dirs.push(PathBuf::from(value));
                parsed.key_args.push("-B".into());
            }
            "--output-type" => {
                let kind = match value()? {
                    "staticlib" => Product::Static,
                    "dylib" => Product::Shared,
                    "obj" => Product::Object,
                    "chir" => Product::Chir,
                    "bc" => Product::Bitcode,
                    "exe" => return Err("Cangjie executable linking"),
                    _ => return Err("Cangjie output type"),
                };
                if product.replace(kind).is_some() {
                    return Err("Cangjie repeated output type");
                }
                parsed
                    .key_args
                    .extend([option.into(), value_for_product(kind).into()]);
            }
            "--compile-macro" if inline_value.is_none() => {
                macro_build = true;
                parsed.key_args.push(option.into());
            }
            "-p" | "--package" | "-o" | "--output" | "--output-dir" | "--import-path" | "-L"
            | "--library-path" | "--macro-lib" | "--trimpath" | "--debug-prefix-map" => {
                let value = value()?;
                let path = PathBuf::from(value);
                let name = match option {
                    "-p" | "--package" => {
                        if inline_value.is_some() {
                            return Err("Cangjie package option requires a separate argument");
                        }
                        if parsed.package.replace(path.clone()).is_some() {
                            return Err("Cangjie repeated package directory");
                        }
                        "-p"
                    }
                    "-o" | "--output" => {
                        if parsed.output.replace(path.clone()).is_some() {
                            return Err("Cangjie repeated output path");
                        }
                        "-o"
                    }
                    "--output-dir" => {
                        if parsed.output_dir.replace(path.clone()).is_some() {
                            return Err("Cangjie repeated output directory");
                        }
                        option
                    }
                    "--import-path" => {
                        parsed.imports.push(path.clone());
                        parsed.scan_args.extend([option.into(), value.into()]);
                        option
                    }
                    "-L" | "--library-path" => {
                        parsed.libraries.push(path.clone());
                        "-L"
                    }
                    "--macro-lib" => {
                        parsed.macro_libs.push(path.clone());
                        option
                    }
                    "--trimpath" => {
                        if parsed.trimpath.replace(path.clone()).is_some() {
                            return Err("Cangjie repeated trimpath");
                        }
                        option
                    }
                    // Only --trimpath is used to establish that a debug build is relocatable.
                    "--debug-prefix-map" => option,
                    _ => unreachable!(),
                };
                parsed
                    .key_args
                    .extend([name.into(), relative(&cwd.join(path), cwd).into_os_string()]);
            }
            "--cfg"
            | "--runtime-abi"
            | "--module-name"
            | "--target"
            | "--compile-target"
            | "--lto"
            | "--lto-staticlib-format"
            | "--lto-keep-pkg-visibility"
            | "--target-cpu"
            | "--int-overflow"
            | "--diagnostic-format"
            | "--error-count-limit"
            | "--mock"
            | "-Won"
            | "-Woff"
            | "--warn-on"
            | "--warn-off"
            | "-j"
            | "--jobs"
            | "--apc-split-num" => {
                let value = if option == "--lto-keep-pkg-visibility" {
                    inline_value
                        .or_else(|| args.next().and_then(|value| value.to_str()))
                        .ok_or("Cangjie missing option value")?
                } else {
                    value()?
                };
                match option {
                    "--runtime-abi" if !matches!(value, "legacy-c" | "cangjie") => {
                        return Err("Cangjie runtime ABI");
                    }
                    "--target" => parsed.target = Some(value.to_owned()),
                    "--lto" => parsed.lto = true,
                    "--lto-staticlib-format" => parsed.native_lto = value == "native",
                    "--cfg" if !value.contains('=') => parsed.cfg_dirs.push(PathBuf::from(value)),
                    "--target-cpu" if value == "native" => return Err("Cangjie host CPU tuning"),
                    _ => {}
                }
                if matches!(
                    option,
                    "--cfg"
                        | "--runtime-abi"
                        | "--module-name"
                        | "--target"
                        | "--mock"
                        | "--target-cpu"
                        | "--lto"
                ) {
                    parsed.scan_args.extend([option.into(), value.into()]);
                }
                let value = if option == "--cfg" && !value.contains('=') {
                    relative(&cwd.join(value), cwd).into_os_string()
                } else {
                    value.into()
                };
                parsed.key_args.extend([option.into(), value]);
            }
            "--apc" | "--aggressive-parallel-compile" => {
                // cjc limits explicit job counts to nine decimal digits.
                if inline_value.is_some_and(|value| {
                    value.is_empty()
                        || value.len() > 9
                        || !value.bytes().all(|b| b.is_ascii_digit())
                }) {
                    return Err("Cangjie invalid aggressive parallel compile count");
                }
                parsed.key_args.push(arg.into());
            }
            "-g"
            | "--test"
            | "--test-only"
            | "--no-sub-pkg"
            | "--no-prelude"
            | "--freestanding"
            | "--fno-chir-devirtualization"
            | "--export-for-test"
            | "--experimental"
            | "--enable-eh"
            | "--enable-local-mode"
            | "--fast-math"
            | "--static-std"
            | "--dy-std"
            | "--static-libs"
            | "--dy-libs"
            | "--static"
            | "-s"
            | "--strip-all"
            | "--compile-as-exe"
            | "--set-runtime-rpath"
            | "--disable-reflection"
            | "--discard-eh-frame"
            | "--parallel-macro-expansion"
            | "--wasm-threads"
            | "--wasm-async"
            | "--wasm-tail-call"
            | "--wasm-relaxed-simd"
            | "--wasm-jspi"
            | "--wasm-stack-switching"
            | "--wasm-wide-arithmetic"
            | "--wasm-fp16"
            | "-O"
            | "-O0"
            | "-O1"
            | "-O2"
            | "-O3"
            | "-Os"
            | "-Oz"
                if inline_value.is_none() =>
            {
                match option {
                    "-g" => parsed.debug = true,
                    "--freestanding" => parsed.freestanding = true,
                    "--test" => parsed.test = true,
                    "--test-only" => parsed.test_only = true,
                    _ => {}
                }
                if matches!(
                    option,
                    "-g" | "--test"
                        | "--test-only"
                        | "--no-sub-pkg"
                        | "--no-prelude"
                        | "--freestanding"
                        | "--experimental"
                        | "--enable-eh"
                        | "--enable-local-mode"
                        | "--export-for-test"
                        | "--wasm-stack-switching"
                ) {
                    parsed.scan_args.push(option.into());
                }
                parsed.key_args.push(arg.into());
            }
            "--emit-chir" if inline_value.is_none_or(|value| matches!(value, "raw" | "opt")) => {
                if product.replace(Product::Chir).is_some() {
                    return Err("Cangjie repeated output type");
                }
                parsed.key_args.push(arg.into());
            }
            option if !option.starts_with('-') => {
                let path = PathBuf::from(arg);
                match path.extension().and_then(OsStr::to_str) {
                    Some("cj") => parsed.sources.push(path.clone()),
                    Some("o" | "obj" | "a" | "so" | "dylib" | "dll" | "lib" | "bc") => {
                        parsed.extra_inputs.push(path.clone());
                    }
                    _ if is_versioned_shared_library(&path) => {
                        requires_non_linking = true;
                        parsed.extra_inputs.push(path.clone());
                    }
                    _ => return Err("Cangjie unsupported input"),
                }
                parsed
                    .key_args
                    .push(relative(&cwd.join(path), cwd).into_os_string());
            }
            _ => return Err("Cangjie unsupported option"),
        }
    }

    parsed.product = match (macro_build, product) {
        (true, None) => Product::Macro,
        (false, Some(product)) => product,
        (true, Some(_)) => return Err("Cangjie incompatible output type"),
        (false, None) => return Err("Cangjie executable linking"),
    };
    // cjpm forwards link flags even when the driver stops before linking.
    if requires_non_linking && matches!(parsed.product, Product::Shared | Product::Macro) {
        return Err("Cangjie external linker options");
    }
    if parsed.package.is_some() != parsed.sources.is_empty() {
        return Err("Cangjie package or source files required");
    }
    if parsed.output.is_some() && matches!(parsed.product, Product::Macro | Product::Chir) {
        return Err("Cangjie output name for macro or CHIR");
    }
    if parsed.debug && parsed.product == Product::Chir {
        return Err("Cangjie debug CHIR");
    }
    if parsed.output_dir.is_some()
        && parsed
            .output
            .as_ref()
            .is_some_and(|path| path.is_absolute())
    {
        return Err("Cangjie absolute -o with --output-dir");
    }
    // cjc falls back to the package directory (cwd for explicit source files).
    parsed
        .cfg_dirs
        .push(parsed.package.clone().unwrap_or_default());
    parsed.command = command;
    Ok(parsed)
}

fn value_for_product(product: Product) -> &'static str {
    match product {
        Product::Static => "staticlib",
        Product::Shared => "dylib",
        Product::Object => "obj",
        Product::Chir => "chir",
        Product::Bitcode => "bc",
        Product::Macro => unreachable!(),
    }
}

impl Arguments {
    fn source_files(&self, cwd: &Path) -> Result<Vec<PathBuf>> {
        let Some(package) = &self.package else {
            return Ok(self.sources.iter().map(|path| cwd.join(path)).collect());
        };

        let mut sources = Vec::new();
        for entry in fs::read_dir(cwd.join(package))? {
            let entry = entry?;
            let name = entry.file_name();
            let path = entry.path();
            let is_test = name.to_str().is_some_and(|name| name.ends_with("_test.cj"));
            if Path::new(&name).extension() == Some(OsStr::new("cj"))
                && (!is_test || self.test || self.test_only)
                && (!self.test_only || is_test)
                && fs::metadata(&path)?.is_file()
            {
                sources.push(path);
            }
        }
        sources.sort();
        if sources.is_empty() {
            bail!("no Cangjie source files selected");
        }
        Ok(sources)
    }

    fn source_scan(
        &self,
        sources: &[PathBuf],
        cwd: &Path,
        env: &Environment,
    ) -> Result<(Option<TempDir>, Vec<OsString>)> {
        let mut args = self.scan_args.clone();
        let temporary;
        let package = if let Some(package) = &self.package {
            temporary = None;
            package.clone()
        } else {
            // The driver only accepts a package directory or a .cjo in scan mode.
            // Copy the explicit inputs into an isolated package, preserving basenames.
            let root = env_value(env, "TMPDIR").map_or_else(env::temp_dir, |path| cwd.join(path));
            let staging = tempfile::Builder::new()
                .prefix("sccache-cjc-scan-")
                .tempdir_in(root)?;
            let config = cwd.join("cfg.toml");
            if is_file(&config)? {
                fs::copy(config, staging.path().join("cfg.toml"))?;
            }
            let mut copied = BTreeSet::new();
            for (path, original) in sources.iter().zip(&self.sources) {
                let name = path.file_name().context("source has no filename")?;
                if !copied.insert(name) {
                    bail!("duplicate Cangjie source basename {}", original.display());
                }
                if !self.test && !self.test_only && name.to_string_lossy().ends_with("_test.cj") {
                    // Explicit test-named sources are compiled even outside --test.
                    bail!("explicit test source requires a different dependency scan");
                }
                fs::copy(path, staging.path().join(name))?;
            }
            let path = staging.path().to_owned();
            temporary = Some(staging);
            path
        };
        args.extend([
            "--scan-dependency".into(),
            "-p".into(),
            package.into_os_string(),
        ]);
        Ok((temporary, args))
    }

    fn output_files(
        &self,
        package: &Package,
        target: &Target,
        cwd: &Path,
    ) -> Result<Vec<FileObjectSource>> {
        let (name, org) = package_name(&package.package)?;
        if self.product == Product::Chir && org.is_some() {
            bail!("org-scoped Cangjie CHIR output is not cacheable");
        }
        let name = if self.test_only {
            Cow::Owned(format!("{name}$test"))
        } else {
            Cow::Borrowed(name)
        };
        let name = package_stem(&name, org);
        let name = name.as_ref();
        let stem = if name == "default" && self.package.is_none() {
            self.sources[0]
                .file_stem()
                .and_then(OsStr::to_str)
                .context("invalid source basename")?
        } else {
            name
        };
        let base = self
            .output_dir
            .as_ref()
            .map_or(cwd.to_owned(), |dir| cwd.join(dir));
        if !base.is_dir() {
            bail!(
                "Cangjie output directory does not exist: {}",
                base.display()
            );
        }
        let filename = match self.product {
            Product::Static if self.lto && !self.native_lto => format!("lib{stem}.bc"),
            Product::Static => format!("lib{stem}.a"),
            Product::Shared => format!("lib{stem}.{}", target.shared_extension()),
            Product::Macro => format!("lib-macro_{stem}.{}", target.shared_extension()),
            Product::Object => format!("{stem}.{}", target.object_extension()),
            Product::Chir => format!("{name}.chir"),
            Product::Bitcode => format!("{stem}.bc"),
        };
        let (directory, product) = match &self.output {
            Some(output) if base.join(output).is_dir() => {
                let dir = base.join(output);
                let product = dir.join(filename);
                (dir, product)
            }
            Some(output) => {
                if output.as_os_str().to_string_lossy().ends_with(['/', '\\']) {
                    bail!("Cangjie -o directory does not exist");
                }
                let path = base.join(output);
                let dir = path
                    .parent()
                    .context("Cangjie output has no parent")?
                    .to_owned();
                if !dir.is_dir() {
                    bail!("Cangjie -o parent does not exist: {}", dir.display());
                }
                (dir, path)
            }
            None => (base.clone(), base.join(filename)),
        };
        let interface_dir = if self.output_dir.is_some() {
            &base
        } else {
            &directory
        };
        let interface = interface_dir.join(format!("{name}.cjo"));
        if product == interface {
            bail!("Cangjie product overlaps its .cjo output");
        }

        let mut outputs = vec![FileObjectSource {
            key: "product".into(),
            path: product,
            optional: false,
        }];
        if target.os == "windows" && matches!(self.product, Product::Shared | Product::Macro) {
            let library = directory.join(format!("{stem}.lib"));
            if outputs[0].path != library {
                outputs.push(FileObjectSource {
                    key: "import-library".into(),
                    path: library,
                    optional: true,
                });
            }
        }
        if target.os == "js" && self.product == Product::Static && !self.lto {
            let mut exports_name = outputs[0].path.as_os_str().to_os_string();
            exports_name.push(".wasm-js-exports");
            let exports_path = PathBuf::from(exports_name);
            if outputs[0].path != exports_path && interface != exports_path {
                outputs.push(FileObjectSource {
                    key: "wasm-js-exports".into(),
                    path: exports_path,
                    optional: false,
                });
            }
        }
        // Publish the interface last so consumers that discover the package by
        // its .cjo also see the accompanying product.
        outputs.push(FileObjectSource {
            key: "interface".into(),
            path: interface,
            optional: false,
        });
        for output in &outputs {
            match fs::symlink_metadata(&output.path) {
                Ok(metadata) if !metadata.is_file() => bail!(
                    "Cangjie output is not a regular file: {}",
                    output.path.display()
                ),
                Ok(_) => {}
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => return Err(error.into()),
            }
        }
        Ok(outputs)
    }

    fn forbidden_sidecars(&self, outputs: &[FileObjectSource], target: &Target) -> Vec<PathBuf> {
        // wasm32-js archives with relative JS provider assets emit a directory sidecar
        // (`<stem>.providers/`). Refuse to cache compilations that publish one.
        if target.os == "js"
            && self.product == Product::Static
            && !self.lto
            && let Some(product) = outputs.first()
            && let Some(file_name) = product.path.file_name().and_then(OsStr::to_str)
        {
            let stem = file_name.strip_suffix(".wasm").unwrap_or(file_name);
            return vec![product.path.with_file_name(format!("{stem}.providers"))];
        }
        Vec::new()
    }

    fn key_path<'a>(&'a self, path: &'a Path, cwd: &'a Path) -> PathBuf {
        if self.debug {
            if let Some(trimpath) = &self.trimpath
                && trimpath.is_absolute()
                && let Ok(path) = path.strip_prefix(trimpath)
            {
                return path.to_owned();
            }
            return path.to_owned();
        }
        relative(path, cwd)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Target {
    os: &'static str,
    arch: &'static str,
    tuple: String,
    effective_triple: String,
}

fn is_valid_ios_version(version: &str) -> bool {
    if version.is_empty() {
        return true;
    }
    let mut saw_dot = false;
    let mut saw_digit_in_segment = false;
    for byte in version.bytes() {
        if byte.is_ascii_digit() {
            saw_digit_in_segment = true;
        } else if byte == b'.' && !saw_dot && saw_digit_in_segment {
            saw_dot = true;
            saw_digit_in_segment = false;
        } else {
            return false;
        }
    }
    saw_digit_in_segment
}

fn parse_android_api(env: &str) -> Option<&str> {
    if env == "android" {
        return Some("23");
    }
    let api = env.strip_prefix("android")?;
    if api.is_empty() || !api.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let level: u32 = api.parse().ok()?;
    (23..=10000).contains(&level).then_some(api)
}

impl Target {
    #[cfg(test)]
    fn new(triple: &str, home: &Path) -> Result<Self> {
        Self::resolve(triple, home, true)
    }

    fn resolve(triple: &str, home: &Path, require_modules: bool) -> Result<Self> {
        let parts: Vec<&str> = triple.split('-').collect();
        let (os, arch, candidates, effective_triple) = if parts.first() == Some(&"wasm32") {
            let vendor_ok = parts.len() == 2 || (parts.len() == 3 && parts[1] == "unknown");
            let sys = *parts.last().unwrap();
            if !vendor_ok {
                return Err(cannot_cache(
                    "Cangjie unsupported target",
                    format!("unsupported Cangjie target {triple}"),
                ));
            }
            match sys {
                "wasi" | "wasip1" => (
                    "wasi",
                    "wasm32",
                    vec!["wasm32_wasi_cjnative".to_owned()],
                    "wasm32-unknown-wasi".to_owned(),
                ),
                "wasip2" => (
                    "wasip2",
                    "wasm32",
                    vec!["wasm32_wasip2_cjnative".to_owned()],
                    "wasm32-unknown-wasip2".to_owned(),
                ),
                "wasip3" => (
                    "wasip3",
                    "wasm32",
                    vec!["wasm32_wasip3_cjnative".to_owned()],
                    "wasm32-unknown-wasip2".to_owned(),
                ),
                "js" => (
                    "js",
                    "wasm32",
                    vec!["wasm32_js_cjnative".to_owned()],
                    "wasm32-unknown-unknown".to_owned(),
                ),
                _ => {
                    return Err(cannot_cache(
                        "Cangjie unsupported target",
                        format!("unsupported Cangjie target {triple}"),
                    ));
                }
            }
        } else {
            if parts.len() != 3 && parts.len() != 4 {
                return Err(cannot_cache(
                    "Cangjie unsupported target",
                    format!("unsupported Cangjie target {triple}"),
                ));
            }
            let arch = match parts[0] {
                "x86_64" => "x86_64",
                "aarch64" | "arm64" => "aarch64",
                "arm" => "arm",
                _ => {
                    return Err(cannot_cache(
                        "Cangjie unsupported target",
                        format!("unsupported Cangjie target architecture {triple}"),
                    ));
                }
            };
            if parts[1] == "apple" {
                if arch == "arm" {
                    return Err(cannot_cache(
                        "Cangjie unsupported target",
                        format!("unsupported Cangjie target {triple}"),
                    ));
                }
                if parts.len() == 3 && parts[2] == "darwin" {
                    (
                        "darwin",
                        arch,
                        vec![
                            format!("darwin_{arch}_cjnative"),
                            format!("macos_{arch}_cjnative"),
                        ],
                        format!("{arch}-apple-darwin"),
                    )
                } else if let Some(ver) = parts[2].strip_prefix("ios")
                    && is_valid_ios_version(ver)
                {
                    let ver = if ver.is_empty() { "11" } else { ver };
                    if parts.len() == 3 {
                        (
                            "ios",
                            arch,
                            vec![format!("ios_{arch}_cjnative")],
                            format!("{arch}-apple-ios{ver}"),
                        )
                    } else if parts.len() == 4 && parts[3] == "simulator" {
                        (
                            "ios",
                            arch,
                            vec![format!("ios_simulator_{arch}_cjnative")],
                            format!("{arch}-apple-ios{ver}-simulator"),
                        )
                    } else {
                        return Err(cannot_cache(
                            "Cangjie unsupported target",
                            format!("unsupported Cangjie target {triple}"),
                        ));
                    }
                } else {
                    return Err(cannot_cache(
                        "Cangjie unsupported target",
                        format!("unsupported Cangjie target {triple}"),
                    ));
                }
            } else {
                let os_str = parts[parts.len() - 2];
                let env_str = parts[parts.len() - 1];
                match (os_str, env_str) {
                    ("linux", "gnu") => (
                        "linux",
                        arch,
                        vec![format!("linux_{arch}_cjnative")],
                        format!("{arch}-linux-gnu"),
                    ),
                    ("linux", "ohos") => {
                        let effective = match arch {
                            "aarch64" => "aarch64-linux-gnu".to_owned(),
                            "arm" => "armv7a-linux-gnu".to_owned(),
                            _ => format!("{arch}-linux-ohos"),
                        };
                        (
                            "linux",
                            arch,
                            vec![format!("linux_ohos_{arch}_cjnative")],
                            effective,
                        )
                    }
                    ("linux", env) if env.starts_with("android") => {
                        let api = parse_android_api(env).ok_or_else(|| {
                            cannot_cache(
                                "Cangjie unsupported target",
                                format!("unsupported Cangjie target {triple}"),
                            )
                        })?;
                        let candidates = if arch == "arm" {
                            vec![
                                format!("linux_android{api}_arm_cjnative"),
                                "linux_android_arm_cjnative".to_owned(),
                            ]
                        } else {
                            vec![
                                format!("linux_android_{arch}_cjnative"),
                                format!("linux_android{api}_{arch}_cjnative"),
                            ]
                        };
                        let effective = if arch == "arm" {
                            format!("armv7a-linux-androideabi{api}")
                        } else {
                            format!("{arch}-linux-android{api}")
                        };
                        ("linux", arch, candidates, effective)
                    }
                    ("windows" | "w64", "gnu" | "mingw32") if arch != "arm" => {
                        let effective = if arch == "x86_64" {
                            "x86_64-w64-mingw32".to_owned()
                        } else {
                            format!("{arch}-windows-gnu")
                        };
                        (
                            "windows",
                            arch,
                            vec![format!("windows_{arch}_cjnative")],
                            effective,
                        )
                    }
                    ("ios", "simulator") if arch != "arm" => {
                        let effective = if arch == "aarch64" {
                            "arm64-apple-ios17.5-simulator".to_owned()
                        } else {
                            format!("{arch}-ios-simulator")
                        };
                        (
                            "ios",
                            arch,
                            vec![format!("ios_simulator_{arch}_cjnative")],
                            effective,
                        )
                    }
                    _ => {
                        return Err(cannot_cache(
                            "Cangjie unsupported target",
                            format!("unsupported Cangjie target {triple}"),
                        ));
                    }
                }
            }
        };

        let tuple = candidates
            .iter()
            .find(|tuple| home.join("modules").join(tuple).is_dir())
            .cloned()
            .or_else(|| (!require_modules).then(|| candidates[0].clone()))
            .ok_or_else(|| {
                cannot_cache(
                    "Cangjie missing target modules",
                    format!("Cangjie modules for {triple} are missing"),
                )
            })?;
        Ok(Self {
            os,
            arch,
            tuple,
            effective_triple,
        })
    }

    fn object_extension(&self) -> &'static str {
        if self.os == "windows" { "obj" } else { "o" }
    }

    fn shared_extension(&self) -> &'static str {
        match self.os {
            "windows" => "dll",
            "darwin" | "ios" => "dylib",
            "wasi" | "wasip2" | "wasip3" | "js" => "a",
            _ => "so",
        }
    }

    fn linux_system_dirs(&self) -> Vec<PathBuf> {
        let multiarch = format!("{}-linux-gnu", self.arch);
        [
            format!("/lib/{multiarch}"),
            format!("/usr/lib/{multiarch}"),
            format!("/usr/local/lib/{multiarch}"),
            format!("/usr/{multiarch}/lib"),
            format!("/usr/{multiarch}/lib64"),
            format!("/usr/lib/{multiarch}64"),
            "/usr/local/lib".into(),
            "/usr/local/lib64".into(),
            "/lib".into(),
            "/lib64".into(),
            "/usr/lib".into(),
            "/usr/lib64".into(),
        ]
        .into_iter()
        .map(PathBuf::from)
        .collect()
    }
}

#[derive(Clone)]
struct Sdk {
    compiler_root: PathBuf,
    home: PathBuf,
    host: Target,
    target: Target,
}

impl Sdk {
    fn new(compiler: &Cangjie, args: &Arguments, cwd: &Path, env: &Environment) -> Result<Self> {
        let real_exe = fs::canonicalize(&compiler.executable)?;
        let compiler_root = real_exe
            .parent()
            .and_then(Path::parent)
            .context("Cangjie compiler has no installation root")?
            .to_owned();
        let home = env_value(env, "CANGJIE_HOME")
            .map_or_else(|| compiler_root.clone(), |path| cwd.join(path));
        let host = Target::resolve(&compiler.host, &home, false)?;
        let target = Target::resolve(
            args.target.as_deref().unwrap_or(&compiler.host),
            &home,
            !args.freestanding,
        )?;
        let cross = target.tuple != host.tuple;
        let linking = matches!(args.product, Product::Shared | Product::Macro);
        if cross && linking {
            return Err(cannot_cache(
                "Cangjie cross-compilation linking",
                format!(
                    "Cangjie cross-compilation linking from {} to {} is not cacheable",
                    host.tuple, target.tuple
                ),
            ));
        }
        if linking && !args.toolchain_dirs.is_empty() {
            return Err(cannot_cache(
                "Cangjie external toolchain options",
                "Cangjie linking build with -B/--toolchain is not cacheable",
            ));
        }
        if cross && args.lto && args.native_lto && matches!(target.os, "darwin" | "ios") {
            return Err(cannot_cache(
                "Cangjie cross-compilation native LTO",
                format!(
                    "Cangjie cross-compilation native LTO archive for {} is not cacheable",
                    target.tuple
                ),
            ));
        }
        Ok(Self {
            compiler_root,
            home,
            host,
            target,
        })
    }

    fn is_cross(&self) -> bool {
        self.target.tuple != self.host.tuple
    }

    fn host_module_dir(&self) -> PathBuf {
        self.home.join("modules").join(&self.host.tuple)
    }

    fn module_dirs(&self) -> [PathBuf; 2] {
        [
            self.home.join("modules").join(&self.target.tuple),
            self.home.join("third_party/flatbuffers/modules"),
        ]
    }

    fn import_dirs(&self, args: &Arguments, cwd: &Path, env: &Environment) -> Vec<PathBuf> {
        let mut dirs: Vec<PathBuf> = args
            .imports
            .iter()
            .map(|path| cwd.join(path))
            .chain([cwd.to_owned()])
            .chain(env_paths(env, "CANGJIE_PATH", cwd))
            .collect();
        if !args.freestanding {
            dirs.extend(self.module_dirs());
        }
        dirs
    }

    fn native_inputs(
        &self,
        args: &Arguments,
        cwd: &Path,
        env: &Environment,
    ) -> Result<BTreeSet<PathBuf>> {
        let mut files = BTreeSet::new();
        let library = self.home.join("lib").join(&self.target.tuple);
        let runtime = self.home.join("runtime/lib").join(&self.target.tuple);
        for path in [&library, &runtime] {
            collect_files(path, &mut files, |name| {
                native_library_name(name) || name.ends_with(".lds")
            })?;
        }
        if args.lto {
            let std = self
                .home
                .join("modules")
                .join(&self.target.tuple)
                .join("std");
            collect_files(&std, &mut files, |name| name.ends_with(".bc"))?;
        }
        if !matches!(args.product, Product::Shared | Product::Macro) {
            return Ok(files);
        }

        for directory in args
            .libraries
            .iter()
            .map(|path| cwd.join(path))
            .chain(env_paths(env, "LIBRARY_PATH", cwd))
        {
            let mut explicit = BTreeSet::new();
            collect_files(&directory, &mut explicit, native_library_name)?;
            for path in explicit {
                validate_link_input(&path)?;
                files.insert(path);
            }
        }

        match self.target.os {
            "linux" => self.linux_link_inputs(args, cwd, env, &library, &mut files)?,
            "windows" => {
                collect_files(
                    &self.home.join("third_party/mingw/lib"),
                    &mut files,
                    native_library_name,
                )?;
                if let Some(gcc) =
                    find_program(&env_paths(env, "PATH", cwd), "x86_64-w64-mingw32-gcc")
                {
                    let root = gcc
                        .parent()
                        .and_then(Path::parent)
                        .context("missing MinGW root")?;
                    for path in ["lib", "x86_64-w64-mingw32/lib"] {
                        collect_files(&root.join(path), &mut files, native_library_name)?;
                    }
                }
            }
            "darwin" => {
                if args.debug || args.lto {
                    return Err(cannot_cache(
                        "Cangjie Darwin shared build",
                        "Cangjie shared build can produce a dSYM or a linker cache",
                    ));
                }
                let root = env_value(env, "SDKROOT")
                    .filter(|path| Path::new(path).is_absolute())
                    .ok_or_else(|| {
                        cannot_cache(
                            "Cangjie Darwin shared build",
                            "Cangjie shared builds on Darwin require an explicit SDKROOT",
                        )
                    })?;
                let lib = Path::new(root).join("usr/lib");
                if !lib.is_dir() {
                    return Err(cannot_cache(
                        "Cangjie Darwin shared build",
                        "missing Darwin SDK libraries",
                    ));
                }
                collect_files(&lib, &mut files, |name| {
                    native_library_name(name) || name.ends_with(".tbd")
                })?;
                collect_files(&lib.join("system"), &mut files, |name| {
                    native_library_name(name) || name.ends_with(".tbd")
                })?;
                add_file(&mut files, Path::new(root).join("SDKSettings.json"))?;
            }
            _ => unreachable!(),
        }
        Ok(files)
    }

    fn linux_link_inputs(
        &self,
        args: &Arguments,
        cwd: &Path,
        env: &Environment,
        library: &Path,
        files: &mut BTreeSet<PathBuf>,
    ) -> Result<()> {
        let mut system_dirs = self.target.linux_system_dirs();
        if !args.lto {
            let ld =
                find_program(&env_paths(env, "PATH", cwd), "ld").context("missing GNU linker")?;
            validate_link_input(&ld)?;
            let mut command = std::process::Command::new(ld);
            command
                .env_clear()
                .envs(env.iter().cloned())
                .current_dir(cwd)
                .args([
                    "--verbose",
                    "-m",
                    if self.target.arch == "aarch64" {
                        "aarch64linux"
                    } else {
                        "elf_x86_64"
                    },
                ]);
            let output = command.output()?;
            if !output.status.success() || !output.stdout.starts_with(b"GNU ld ") {
                bail!("unrecognized Cangjie system linker");
            }
            system_dirs.extend(link_search_dirs(std::str::from_utf8(&output.stdout)?)?);
        }
        for name in ["cjld.shared.lds", "discard_eh_frame.lds"] {
            let script = library.join(name);
            if is_file(&script)? {
                let contents = fs::read_to_string(script)?;
                static FILE_DIRECTIVES: LazyLock<regex::Regex> = LazyLock::new(|| {
                    regex::Regex::new(r"\b(?:INCLUDE|INPUT|GROUP|STARTUP)[\s(]").unwrap()
                });
                if FILE_DIRECTIVES.is_match(&contents) {
                    bail!("Cangjie SDK linker script references additional files");
                }
                system_dirs.extend(link_search_dirs(&contents)?);
            }
        }
        // Some driver versions use the bare startup filenames as a fallback.
        system_dirs.push(cwd.to_owned());
        system_dirs.sort();
        system_dirs.dedup();
        let mut system = BTreeSet::new();
        for directory in system_dirs {
            collect_files(&directory, &mut system, |name| {
                name.starts_with("crt") && name.ends_with(".o")
                    || [
                        "libc.",
                        "libm.",
                        "libmvec.",
                        "libdl.",
                        "libpthread.",
                        "libgcc",
                        "libstdc++.",
                        "libc_nonshared.",
                        "libboundscheck.",
                        "libclang_rt-builtins.",
                        "libcangjie-",
                        "ld-linux-",
                    ]
                    .iter()
                    .any(|prefix| name.starts_with(prefix))
            })?;
            for arch in directories(&directory.join("gcc"))? {
                if arch
                    .file_name()
                    .is_some_and(|name| name.to_string_lossy().starts_with(self.target.arch))
                {
                    for version in directories(&arch)? {
                        collect_files(&version, &mut system, |name| {
                            name.starts_with("crt")
                                || name.starts_with("libgcc")
                                || name.starts_with("libstdc++.")
                        })?;
                    }
                }
            }
        }
        for path in &system {
            if path
                .file_name()
                .is_some_and(|name| name == "libc.so" || name == "libm.so")
            {
                glibc_link_inputs(path, files)?;
            }
        }
        files.extend(system);
        Ok(())
    }
}

fn link_search_dirs(contents: &str) -> Result<Vec<PathBuf>> {
    static SEARCH_DIR: LazyLock<regex::Regex> =
        LazyLock::new(|| regex::Regex::new(r#"SEARCH_DIR\s*\(\s*"([^"]+)"\s*\)"#).unwrap());
    SEARCH_DIR
        .captures_iter(contents)
        .map(|entry| {
            let path = entry[1].strip_prefix('=').unwrap_or(&entry[1]);
            let path = PathBuf::from(path);
            if !path.is_absolute() {
                bail!("relative path in Cangjie linker search script");
            }
            Ok(path)
        })
        .collect()
}

fn glibc_link_inputs(path: &Path, files: &mut BTreeSet<PathBuf>) -> Result<()> {
    if validate_link_input(path).is_ok() {
        return Ok(());
    }
    let script = fs::read_to_string(path)?;
    static COMMENTS: LazyLock<regex::Regex> =
        LazyLock::new(|| regex::Regex::new(r"(?s)/\*.*?\*/").unwrap());
    let script = COMMENTS.replace_all(&script, "");
    for word in script.split(|c: char| c.is_whitespace() || matches!(c, '(' | ')' | ';' | ',')) {
        if matches!(word, "" | "OUTPUT_FORMAT" | "GROUP" | "AS_NEEDED" | "INPUT")
            || word.starts_with("elf64-")
        {
            continue;
        }
        let path = PathBuf::from(word);
        if !path.is_absolute() {
            bail!("unresolved input in Cangjie system linker script");
        }
        validate_link_input(&path)?;
        files.insert(path);
    }
    Ok(())
}

fn directories(dir: &Path) -> Result<Vec<PathBuf>> {
    let mut paths = Vec::new();
    for entry in read_dir(dir)?.into_iter().flatten() {
        let entry = entry?;
        if entry.path().is_dir() {
            paths.push(entry.path());
        }
    }
    Ok(paths)
}

fn is_versioned_shared_library(path: &Path) -> bool {
    path.file_name()
        .and_then(OsStr::to_str)
        .and_then(|name| name.rsplit_once(".so."))
        .is_some_and(|(stem, version)| {
            !stem.is_empty()
                && version
                    .split('.')
                    .all(|part| !part.is_empty() && part.bytes().all(|byte| byte.is_ascii_digit()))
        })
}

fn native_library_name(name: &str) -> bool {
    [".a", ".bc", ".o", ".obj", ".lib", ".so", ".dylib", ".dll"]
        .iter()
        .any(|suffix| name.ends_with(suffix))
        || name.contains(".so.")
}

fn read_dir(dir: &Path) -> Result<Option<fs::ReadDir>> {
    match fs::read_dir(dir) {
        Ok(entries) => Ok(Some(entries)),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error.into()),
    }
}

fn collect_files(
    dir: &Path,
    files: &mut BTreeSet<PathBuf>,
    matches: impl Fn(&str) -> bool,
) -> Result<()> {
    for entry in read_dir(dir)?.into_iter().flatten() {
        let entry = entry?;
        if entry.file_name().to_str().is_some_and(&matches) {
            let path = entry.path();
            if !path.is_dir() {
                add_file(files, path)?;
            }
        }
    }
    Ok(())
}

fn add_file(files: &mut BTreeSet<PathBuf>, path: PathBuf) -> Result<()> {
    if is_file(&path)? {
        files.insert(path);
    }
    Ok(())
}

fn is_file(path: &Path) -> Result<bool> {
    match fs::metadata(path) {
        Ok(metadata) => Ok(metadata.is_file()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error.into()),
    }
}

fn find_program(dirs: &[PathBuf], name: &str) -> Option<PathBuf> {
    dirs.iter()
        .map(|dir| dir.join(format!("{name}{}", env::consts::EXE_SUFFIX)))
        .find(|path| {
            fs::metadata(path).is_ok_and(|metadata| {
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    metadata.is_file() && metadata.permissions().mode() & 0o111 != 0
                }
                #[cfg(not(unix))]
                metadata.is_file()
            })
        })
}

fn file_stamp(path: &Path) -> Result<FileStamp> {
    let metadata = fs::metadata(path)?;
    if !metadata.is_file() {
        bail!("Cangjie input is not a file: {}", path.display());
    }
    Ok(FileStamp::new(&metadata))
}

fn inputs_unchanged(
    inputs: &BTreeMap<PathBuf, FileStamp>,
    missing_inputs: &BTreeSet<PathBuf>,
) -> bool {
    inputs
        .iter()
        .all(|(path, stamp)| file_stamp(path).is_ok_and(|now| now == *stamp))
        && missing_inputs.iter().all(|path| {
            fs::symlink_metadata(path).is_err_and(|err| err.kind() == std::io::ErrorKind::NotFound)
        })
}

fn digest_file(path: &Path) -> Result<String> {
    if !is_file(path)? {
        bail!("Cangjie input is not a readable file: {}", path.display());
    }
    Digest::reader_sync(fs::File::open(path)?)
}

fn validate_link_input(path: &Path) -> Result<()> {
    use std::io::Read;

    let mut header = [0; 16];
    let count = fs::File::open(path)?.read(&mut header)?;
    let header = &header[..count];
    if header.starts_with(b"!<arch>\n")
        || header.starts_with(b"BC\xc0\xde")
        || header.starts_with(b"\xde\xc0\x17\x0b")
        || (object::FileKind::parse(header).is_ok() && !header.starts_with(b"!<thin>\n"))
    {
        return Ok(());
    }
    bail!(
        "Cangjie linker input can name external files: {}",
        path.display()
    );
}

fn package_name(name: &str) -> Result<(&str, Option<&str>)> {
    let (package, org) = if let Some((org, package)) = name.split_once("::") {
        (package, Some(org))
    } else if let Some((package, org)) = name.split_once('@') {
        (package, Some(org))
    } else {
        (name, None)
    };
    let valid_identifier =
        |part: &str| !part.is_empty() && part.chars().all(|c| c.is_alphanumeric() || c == '_');
    if !package.split('.').all(valid_identifier) || !org.is_none_or(valid_identifier) {
        bail!("invalid package name in Cangjie dependency scan: {name}");
    }
    Ok((package, org))
}

fn canonical_package_name(name: &str) -> Result<Cow<'_, str>> {
    let (package, org) = package_name(name)?;
    Ok(match org {
        Some(org) if name.contains('@') => Cow::Owned(format!("{org}::{package}")),
        _ => Cow::Borrowed(name),
    })
}

fn package_stem<'a>(package: &'a str, org: Option<&str>) -> Cow<'a, str> {
    match org {
        Some(org) => Cow::Owned(format!("{package}@{org}")),
        None => Cow::Borrowed(package),
    }
}

fn resolve_cjo(name: &str, directories: &[PathBuf]) -> Result<Option<PathBuf>> {
    let (package, org) = package_name(name)?;
    let file = format!("{}.cjo", package_stem(package, org));
    let module = package_stem(package.split('.').next().unwrap(), org);
    // cjc searches all module directories before trying flat paths.
    for candidate in [Path::new(module.as_ref()).join(&file), PathBuf::from(file)] {
        for directory in directories {
            let path = directory.join(&candidate);
            if is_file(&path)? {
                return Ok(Some(path));
            }
        }
    }
    Ok(None)
}

fn resolve_imported_libraries(
    name: &str,
    cjo: &Path,
    search: &[PathBuf],
    lto: bool,
    missing: &mut BTreeSet<PathBuf>,
) -> Result<Vec<(PathBuf, FileStamp)>> {
    let (package, org) = package_name(name)?;
    let module = package_stem(package.split('.').next().unwrap(), org);
    let stem = package_stem(package, org);
    let mut names = ["a", "so", "dylib", "dll", "dll.a"]
        .map(|ext| format!("lib{stem}.{ext}"))
        .to_vec();
    names.extend([format!("{stem}.lib"), format!("{stem}.dll.a")]);
    if lto {
        names.push(format!("lib{stem}.bc"));
    }
    let parent = cjo.parent().context("Cangjie interface has no parent")?;
    let candidates: BTreeSet<_> = search
        .iter()
        .flat_map(|dir| [dir.clone(), dir.join(module.as_ref())])
        .chain([parent.to_owned()])
        .flat_map(|dir| names.iter().map(move |file| dir.join(file)))
        .collect();

    let mut libraries = Vec::new();
    for path in candidates {
        match fs::symlink_metadata(&path) {
            Ok(_) => {
                let stamp = file_stamp(&path)?;
                validate_link_input(&path)?;
                libraries.push((path, stamp));
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                // Another candidate appearing before cache lookup or publication invalidates the resolution.
                missing.insert(path);
            }
            Err(err) => return Err(err.into()),
        }
    }
    if libraries.is_empty() {
        bail!("unresolved Cangjie native library for {name}");
    }
    Ok(libraries)
}

fn package_scan(output: &[u8]) -> Result<Package> {
    let mut packages = serde_json::Deserializer::from_slice(output).into_iter::<Package>();
    let package = packages.next().context("empty Cangjie dependency scan")??;
    package_name(&package.package)?;
    if packages.next().is_some() {
        bail!("expected a single package in Cangjie dependency scan");
    }
    Ok(package)
}

fn is_std_macro_package(name: &str) -> bool {
    matches!(
        name,
        "std.unittest.testmacro" | "std.unittest.mock.mockmacro" | "std.deriving"
    )
}

fn resolve_cjo_with_host_fallback(
    name: &str,
    directories: &[PathBuf],
    host_module_dir: Option<&Path>,
    allow_host_fallback: bool,
    allow_std_macro_host_fallback: bool,
) -> Result<Option<(PathBuf, bool)>> {
    if let Some(path) = resolve_cjo(name, directories)? {
        return Ok(Some((path, false)));
    }
    if let Some(host_dir) = host_module_dir
        && (allow_host_fallback || (allow_std_macro_host_fallback && is_std_macro_package(name)))
        && let Some(path) = resolve_cjo(name, &[host_dir.to_owned()])?
    {
        return Ok(Some((path, true)));
    }
    Ok(None)
}

#[cfg(test)]
fn candidate_cjos(package: &Package, directories: &[PathBuf]) -> Result<BTreeMap<String, PathBuf>> {
    Ok(
        candidate_cjos_with_host(package, directories, None, false, false)?
            .into_iter()
            .map(|(name, (path, _))| (name, path))
            .collect(),
    )
}

fn candidate_cjos_with_host(
    package: &Package,
    directories: &[PathBuf],
    host_module_dir: Option<&Path>,
    allow_host_fallback: bool,
    allow_std_macro_host_fallback: bool,
) -> Result<BTreeMap<String, (PathBuf, bool)>> {
    let local = canonical_package_name(&package.package)?;
    let mut dependencies = BTreeMap::new();
    'dependencies: for dependency in &package.dependencies {
        for name in dependency.or_package.iter().chain([&dependency.package]) {
            let name = canonical_package_name(name)?;
            if name == local || dependencies.contains_key(name.as_ref()) {
                continue 'dependencies;
            }
            if let Some(resolved) = resolve_cjo_with_host_fallback(
                &name,
                directories,
                host_module_dir,
                allow_host_fallback,
                allow_std_macro_host_fallback,
            )? {
                dependencies.insert(name.into_owned(), resolved);
                continue 'dependencies;
            }
        }
        bail!("unresolved Cangjie dependency {}", dependency.package);
    }
    // Real `cjc --scan-dependency` expands std macro transitive deps into the root
    // `std-dependencies` list in sorted order (so `std.ast` appears before `std.deriving`).
    // Compute the std subgraph reachable from std macro keys so only those fall back to host.
    let mut macro_reachable_std = BTreeSet::new();
    if allow_std_macro_host_fallback && !allow_host_fallback && host_module_dir.is_some() {
        let mut std_graph: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for (name, imports) in package.std_dependencies.iter().flatten() {
            let key = canonical_package_name(name)?.into_owned();
            let entry = std_graph.entry(key).or_default();
            for import in imports {
                entry.push(canonical_package_name(import)?.into_owned());
            }
        }
        let mut queue: Vec<String> = std_graph
            .keys()
            .filter(|name| is_std_macro_package(name))
            .cloned()
            .collect();
        while let Some(node) = queue.pop() {
            if !macro_reachable_std.insert(node.clone()) {
                continue;
            }
            if let Some(children) = std_graph.get(&node) {
                queue.extend(children.iter().cloned());
            }
        }
    }
    for (name, imports) in package.std_dependencies.iter().flatten() {
        for name in std::iter::once(name).chain(imports) {
            let key = canonical_package_name(name)?;
            if key == local || dependencies.contains_key(key.as_ref()) {
                continue;
            }
            let allow_fallback = allow_host_fallback || macro_reachable_std.contains(key.as_ref());
            let resolved = resolve_cjo_with_host_fallback(
                &key,
                directories,
                host_module_dir,
                allow_fallback,
                allow_std_macro_host_fallback,
            )?
            .with_context(|| format!("unresolved Cangjie standard dependency {name}"))?;
            dependencies.insert(key.into_owned(), resolved);
        }
    }
    Ok(dependencies)
}

fn macro_library(
    name: &str,
    search: &[PathBuf],
    sdk: &Sdk,
    missing: &mut BTreeSet<PathBuf>,
) -> Result<PathBuf> {
    let extension = sdk.host.shared_extension();
    let (package, org) = package_name(name)?;
    if org.is_none()
        && is_std_macro_package(name)
        && let Some(suffix) = package.strip_prefix("std.")
    {
        let path = sdk
            .compiler_root
            .join("runtime/lib")
            .join(&sdk.host.tuple)
            .join(format!("libcangjie-std-{suffix}.{extension}"));
        if !is_file(&path)? {
            bail!("unresolved Cangjie macro library {}", path.display());
        }
        return Ok(path);
    }
    let lib_name = format!("lib-macro_{}.{extension}", package_stem(package, org));
    let module = package_stem(package.split('.').next().unwrap(), org);
    // Search nested `<module>/lib-macro_<pkg>.<ext>` across searchPath first, then flat
    // `lib-macro_<pkg>.<ext>` across searchPath, matching cjc's MacroCallResolve.
    for candidate in [
        Path::new(module.as_ref()).join(&lib_name),
        PathBuf::from(&lib_name),
    ] {
        for directory in search {
            let path = directory.join(&candidate);
            match fs::symlink_metadata(&path) {
                Ok(_) => {
                    if !is_file(&path)? {
                        bail!("Cangjie macro library is not a file: {}", path.display());
                    }
                    return Ok(path);
                }
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                    missing.insert(path);
                }
                Err(err) => return Err(err.into()),
            }
        }
    }
    bail!("unresolved Cangjie macro library {lib_name}");
}

fn macro_native_inputs(
    macros: BTreeSet<PathBuf>,
    sdk: &Sdk,
    cwd: &Path,
    env: &Environment,
) -> Result<BTreeSet<PathBuf>> {
    if macros.is_empty() {
        return Ok(macros);
    }
    if sdk.host.os != "linux" {
        bail!("Cangjie macro loader search is unsupported on this host");
    }
    use object::read::elf::ElfFile64;

    let cache = std::process::Command::new("/sbin/ldconfig")
        .arg("-p")
        .env_clear()
        .env("LC_ALL", "C")
        .output()
        .context("could not read the system dynamic loader cache")?;
    if !cache.status.success() {
        bail!("could not read the system dynamic loader cache");
    }
    let cache = String::from_utf8(cache.stdout)?;
    let mut cached_paths = BTreeMap::<_, Vec<_>>::new();
    for line in cache.lines() {
        if let Some((entry, path)) = line.split_once(" => ")
            && let Some(name) = entry.split_whitespace().next()
        {
            cached_paths
                .entry(name)
                .or_default()
                .push(PathBuf::from(path));
        }
    }

    let loader_paths = env_paths(env, "LD_LIBRARY_PATH", cwd);
    let compiler_runtime = sdk.compiler_root.join("runtime/lib").join(&sdk.host.tuple);
    let sdk_runtime = sdk.home.join("runtime/lib").join(&sdk.host.tuple);
    let system_paths = sdk.host.linux_system_dirs();
    let mut pending = macros.into_iter().collect::<Vec<_>>();
    let mut files = BTreeSet::new();
    while let Some(path) = pending.pop() {
        if !files.insert(path.clone()) {
            continue;
        }
        let bytes = fs::read(&path)?;
        // The loader cache can include 32-bit libraries with the same SONAME.
        if matches!(
            object::FileKind::parse(bytes.as_slice()),
            Ok(object::FileKind::Elf32)
        ) {
            continue;
        }
        let object = ElfFile64::<object::Endianness>::parse(bytes.as_slice())
            .with_context(|| format!("invalid macro library {}", path.display()))?;
        let dynamic = object
            .elf_section_table()
            .dynamic_table(object.endian(), object.data())?;
        if dynamic.is_empty() {
            bail!("missing dynamic dependency table for {}", path.display());
        }
        let mut search = loader_paths.clone();
        for entry in &dynamic {
            if matches!(entry.tag, object::elf::DT_RPATH | object::elf::DT_RUNPATH) {
                let origin = path
                    .parent()
                    .and_then(Path::to_str)
                    .context("invalid macro origin")?;
                for directory in std::str::from_utf8(dynamic.string(entry)?)?.split(':') {
                    let directory = directory
                        .replace("${ORIGIN}", origin)
                        .replace("$ORIGIN", origin);
                    if directory.contains('$') {
                        bail!("unresolved dynamic loader token in {}", path.display());
                    }
                    search.push(cwd.join(directory));
                }
            }
            if matches!(
                entry.tag,
                object::elf::DT_FILTER
                    | object::elf::DT_AUXILIARY
                    | object::elf::DT_AUDIT
                    | object::elf::DT_DEPAUDIT
            ) {
                bail!("unsupported dynamic dependency in {}", path.display());
            }
        }
        search.push(compiler_runtime.clone());
        if sdk_runtime != compiler_runtime {
            search.push(sdk_runtime.clone());
        }
        search.extend(system_paths.iter().cloned());
        for entry in &dynamic {
            if entry.tag != object::elf::DT_NEEDED {
                continue;
            }
            let needed = std::str::from_utf8(dynamic.string(entry)?)?;
            if needed.contains('/') || needed.contains('$') {
                bail!("nonstandard dynamic dependency {needed}");
            }
            let mut found = false;
            for directory in &search {
                for path in std::iter::once(directory.join(needed)).chain(
                    directories(&directory.join("glibc-hwcaps"))?
                        .into_iter()
                        .map(|dir| dir.join(needed)),
                ) {
                    if is_file(&path)? {
                        found = true;
                        if !files.contains(&path) {
                            pending.push(path);
                        }
                    }
                }
            }
            for path in cached_paths.get(needed).into_iter().flatten() {
                if is_file(path)? {
                    found = true;
                    if !files.contains(path) {
                        pending.push(path.clone());
                    }
                }
            }
            if !found {
                bail!("unresolved Cangjie macro dependency {needed}");
            }
        }
    }
    add_file(&mut files, "/etc/ld.so.cache".into())?;
    Ok(files)
}

impl Hasher {
    async fn prepare<T: CommandCreatorSync>(
        &self,
        creator: &T,
        cwd: &Path,
        env: &Environment,
        pool: &tokio::runtime::Handle,
    ) -> Result<Prepared> {
        for variable in [
            "LD_PRELOAD",
            "LD_AUDIT",
            "LD_DEBUG_OUTPUT",
            "LD_PROFILE",
            "DYLD_INSERT_LIBRARIES",
        ] {
            if env_value(env, variable).is_some_and(|value| !value.is_empty()) {
                return Err(cannot_cache(
                    "Cangjie loader environment",
                    format!("Cangjie compiler uses {variable}"),
                ));
            }
        }
        if !matches!(self.compiler.backend(), Some("cjnative" | "cjcj")) {
            return Err(cannot_cache(
                "Cangjie unsupported backend",
                "unsupported Cangjie compiler backend",
            ));
        }
        let sdk = Sdk::new(&self.compiler, &self.args, cwd, env)?;
        let paths = env_paths(env, "PATH", cwd);
        let loader_paths = [
            "LD_LIBRARY_PATH",
            "DYLD_LIBRARY_PATH",
            "DYLD_FALLBACK_LIBRARY_PATH",
        ]
        .into_iter()
        .flat_map(|name| env_paths(env, name, cwd))
        .chain(if cfg!(windows) {
            paths.clone()
        } else {
            Vec::new()
        })
        .collect::<Vec<_>>();
        let executable = &self.compiler.executable;
        let args = self.args.clone();
        let cwd_owned = cwd.to_owned();
        let env_owned = env.to_owned();
        let (sources, mut stamps, staging, scan_args, fingerprint, pgo_profile) = pool
            .spawn_blocking({
                let compiler = self.compiler.clone();
                let sdk = sdk.clone();
                move || -> Result<_> {
                    let mut toolchain_dirs = Vec::with_capacity(args.toolchain_dirs.len());
                    for dir in &args.toolchain_dirs {
                        let resolved = cwd_owned.join(dir);
                        if !resolved.is_dir() {
                            return Err(cannot_cache(
                                "Cangjie unsupported toolchain directory",
                                format!(
                                    "Cangjie -B/--toolchain directory does not exist: {}",
                                    resolved.display()
                                ),
                            ));
                        }
                        toolchain_dirs.push(resolved);
                    }
                    let sources = args.source_files(&cwd_owned)?;
                    let mut stamps = BTreeMap::new();
                    for path in sources.iter().chain([&compiler.executable]) {
                        stamps.insert(path.clone(), file_stamp(path)?);
                    }
                    let pgo_profile = if let Some(profile) = &args.pgo_profile {
                        let resolved = cwd_owned.join(profile);
                        let canonical = fs::canonicalize(&resolved).map_err(|error| {
                            cannot_cache(
                                "Cangjie missing PGO profile",
                                format!(
                                    "Cangjie PGO profile could not be resolved {}: {error}",
                                    resolved.display()
                                ),
                            )
                        })?;
                        let stamp = file_stamp(&resolved).map_err(|error| {
                            cannot_cache("Cangjie missing PGO profile", error.to_string())
                        })?;
                        stamps.insert(resolved.clone(), stamp);
                        if canonical != resolved {
                            let canonical_stamp = file_stamp(&canonical).map_err(|error| {
                                cannot_cache("Cangjie missing PGO profile", error.to_string())
                            })?;
                            stamps.insert(canonical.clone(), canonical_stamp);
                        }
                        let digest = compiler.tool_digest(&canonical).map_err(|error| {
                            cannot_cache("Cangjie missing PGO profile", error.to_string())
                        })?;
                        Some(digest)
                    } else {
                        None
                    };
                    for dir in &args.cfg_dirs {
                        let path = cwd_owned.join(dir).join("cfg.toml");
                        if is_file(&path)? {
                            stamps.insert(path.clone(), file_stamp(&path)?);
                        }
                    }
                    let (staging, scan_args) =
                        args.source_scan(&sources, &cwd_owned, &env_owned)?;
                    let fingerprint =
                        compiler.fingerprint(&sdk, &paths, &loader_paths, &toolchain_dirs)?;
                    Ok((
                        sources,
                        stamps,
                        staging,
                        scan_args,
                        fingerprint,
                        pgo_profile,
                    ))
                }
            })
            .await??;

        let output = invoke(
            creator,
            executable,
            scan_args.iter().map(OsString::as_os_str),
            cwd,
            env,
        )
        .await?;
        drop(staging);
        let package = package_scan(&output)?;
        if !package.product || (self.args.product == Product::Macro && !package.is_macro) {
            bail!("Cangjie dependency scan reports a different product");
        }

        let outputs = self.args.output_files(&package, &sdk.target, cwd)?;
        let forbidden_sidecars = self.args.forbidden_sidecars(&outputs, &sdk.target);
        let mut missing_inputs = BTreeSet::new();
        for sidecar in &forbidden_sidecars {
            match fs::symlink_metadata(sidecar) {
                Ok(_) => {
                    return Err(cannot_cache(
                        "Cangjie unsupported sidecar output",
                        format!("Cangjie sidecar path already exists: {}", sidecar.display()),
                    ));
                }
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                    missing_inputs.insert(sidecar.clone());
                }
                Err(error) => return Err(error.into()),
            }
        }
        let package_key = canonical_package_name(&package.package)?.into_owned();
        let mut search = sdk.import_dirs(&self.args, cwd, env);
        let host_module_dir = (sdk.is_cross() && !self.args.freestanding)
            .then(|| sdk.host_module_dir())
            .filter(|dir| dir.is_dir());
        let allow_std_macro_host_fallback = !package.is_macro;
        let mut pending: BTreeMap<String, (PathBuf, bool, bool)> = candidate_cjos_with_host(
            &package,
            &search,
            host_module_dir.as_deref(),
            false,
            allow_std_macro_host_fallback,
        )?
        .into_iter()
        .map(|(name, (path, from_host))| (name, (path, from_host, from_host)))
        .collect();
        if self.args.test || self.args.test_only {
            for name in [
                "std.unittest",
                "std.unittest.mock",
                "std.unittest.testmacro",
            ] {
                let (path, from_host) = resolve_cjo_with_host_fallback(
                    name,
                    &search,
                    host_module_dir.as_deref(),
                    false,
                    allow_std_macro_host_fallback,
                )?
                .with_context(|| format!("unresolved test dependency {name}"))?;
                pending.insert(name.to_owned(), (path, from_host, from_host));
            }
        }
        if self.args.test_only {
            let path = resolve_cjo(&package_key, &search)?
                .context("missing production .cjo for --test-only")?;
            pending.insert(package_key.clone(), (path, false, false));
        }

        let mut dependencies = BTreeMap::new();
        let mut macros = BTreeSet::new();
        while let Some((name, (path, from_host, allow_host_fallback))) = pending.pop_first() {
            if dependencies.contains_key(&name) {
                continue;
            }
            stamps.insert(path.clone(), file_stamp(&path)?);
            let file_digest = Digest::file(&path, pool).await?;
            let id = (fingerprint.clone(), file_digest.clone());
            let cached = self.compiler.scans.lock().unwrap().get(&id).cloned();
            let dependency = if let Some(dependency) = cached {
                dependency
            } else {
                let output = invoke(
                    creator,
                    executable,
                    [OsStr::new("--scan-dependency"), path.as_os_str()],
                    cwd,
                    env,
                )
                .await?;
                let dependency = package_scan(&output)?;
                let mut scans = self.compiler.scans.lock().unwrap();
                if scans.len() >= 4096 {
                    scans.clear();
                }
                scans.insert(id, dependency.clone());
                dependency
            };
            if canonical_package_name(&dependency.package)? != name.as_str() {
                bail!(
                    "Cangjie dependency {name} resolved to package {}",
                    dependency.package
                );
            }
            if dependency.is_macro {
                macros.insert(macro_library(&name, &search, &sdk, &mut missing_inputs)?);
            }
            let child_allow_host_fallback = allow_host_fallback
                || from_host
                || (allow_std_macro_host_fallback && dependency.is_macro);
            for (dep_name, (dep_path, dep_from_host)) in candidate_cjos_with_host(
                &dependency,
                &search,
                host_module_dir.as_deref(),
                child_allow_host_fallback,
                allow_std_macro_host_fallback,
            )? {
                if dependencies.contains_key(&dep_name) {
                    continue;
                }
                let dep_allow = child_allow_host_fallback || dep_from_host;
                pending
                    .entry(dep_name)
                    .and_modify(|existing| existing.2 |= dep_allow)
                    .or_insert((dep_path, dep_from_host, dep_allow));
            }
            dependencies.insert(name, (path, file_digest, dependency.is_macro));
        }

        let args = self.args.clone();
        let cwd = cwd.to_owned();
        let env = env.to_owned();
        let compiler = self.compiler.clone();
        pool.spawn_blocking(move || {
            let executes_macros = !macros.is_empty() || !args.macro_libs.is_empty();
            // cjcj embeds absolute source paths even in optimized archives. Its
            // diagnostics can also contain the original argument spelling.
            let self_hosted = compiler.backend() == Some("cjcj");
            let contextual = self_hosted
                || executes_macros
                || args.product == Product::Macro
                || args.key_args.iter().any(|arg| arg == "--set-runtime-rpath");
            let mut inputs = Vec::new();
            for path in &sources {
                let path_key = if self_hosted {
                    fs::canonicalize(path)?
                } else if args.debug {
                    args.key_path(&fs::canonicalize(path)?, &cwd)
                } else {
                    args.key_path(path, &cwd)
                };
                inputs.push((path_key, digest_file(path)?));
            }
            for path in &args.extra_inputs {
                let path = cwd.join(path);
                if path
                    .file_name()
                    .and_then(OsStr::to_str)
                    .is_some_and(native_library_name)
                {
                    validate_link_input(&path)?;
                }
                stamps.insert(path.clone(), file_stamp(&path)?);
                inputs.push((args.key_path(&path, &cwd), digest_file(&path)?));
            }
            for dir in &args.cfg_dirs {
                let path = cwd.join(dir).join("cfg.toml");
                if is_file(&path)? != stamps.contains_key(&path) {
                    bail!("Cangjie cfg.toml changed during dependency scanning");
                }
                if stamps.contains_key(&path) {
                    inputs.push((args.key_path(&path, &cwd), digest_file(&path)?));
                } else {
                    missing_inputs.insert(path);
                }
            }
            let mut native = sdk.native_inputs(&args, &cwd, &env)?;
            let sdk_interfaces = if matches!(args.product, Product::Shared | Product::Macro) {
                search.extend(args.libraries.iter().map(|path| cwd.join(path)));
                search.extend(env_paths(&env, "LIBRARY_PATH", &cwd));
                // Bootstrap SDKs can symlink modules independently of the driver.
                let mut roots = Vec::new();
                for dir in sdk.module_dirs() {
                    if dir.try_exists()? {
                        roots.push((fs::canonicalize(&dir)?, dir));
                    }
                }
                Some(roots)
            } else {
                None
            };
            // The driver may load an interface's declaration sidecar or use its
            // matching bitcode when importing definitions for LTO.
            for (name, (path, digest, is_macro)) in dependencies {
                inputs.push((args.key_path(&path, &cwd), digest));
                add_file(&mut native, path.with_extension("cjd"))?;
                if args.lto {
                    let (package, org) = package_name(&name)?;
                    let stem = package_stem(package, org);
                    add_file(&mut native, path.with_file_name(format!("lib{stem}.bc")))?;
                }
                let Some(sdk_interfaces) = &sdk_interfaces else {
                    continue;
                };
                if is_macro {
                    continue;
                }
                let directory =
                    fs::canonicalize(path.parent().context("interface has no parent")?)?;
                let interface = fs::canonicalize(&path)?;
                if sdk_interfaces.iter().any(|(root, dir)| {
                    path.starts_with(dir)
                        && directory.starts_with(root)
                        && interface.starts_with(root)
                }) {
                    continue;
                }
                let libraries = resolve_imported_libraries(
                    &name,
                    &path,
                    &search,
                    args.lto,
                    &mut missing_inputs,
                )?;
                for (library, stamp) in libraries {
                    if outputs.iter().any(|output| output.path == library) {
                        bail!("Cangjie output is a native dependency");
                    }
                    stamps.entry(library.clone()).or_insert(stamp);
                    native.insert(library);
                }
            }
            macros.extend(args.macro_libs.iter().map(|path| cwd.join(path)));
            native.extend(macro_native_inputs(macros, &sdk, &cwd, &env)?);
            for path in native {
                if outputs.iter().any(|output| output.path == path) {
                    continue;
                }
                if !stamps.contains_key(&path) {
                    stamps.insert(path.clone(), file_stamp(&path)?);
                }
                inputs.push((args.key_path(&path, &cwd), compiler.tool_digest(&path)?));
            }

            let mut output_paths = Vec::new();
            for output in &outputs {
                let path = output.path.parent().context("output has no parent")?;
                let absolute = fs::canonicalize(path)?.join(output.path.file_name().unwrap());
                if stamps
                    .keys()
                    .any(|source| fs::canonicalize(source).ok().as_ref() == Some(&absolute))
                    || is_file(&absolute)? && fs::metadata(&absolute)?.permissions().readonly()
                {
                    bail!("Cangjie output is an input or is read-only");
                }
                output_paths.push((output.key.as_str(), args.key_path(&output.path, &cwd)));
            }

            let cache_env = key_environment(&env, executes_macros);
            let mut key = Digest::new();
            (
                "cangjie-v3",
                fingerprint,
                args.key_args.as_slice(),
                args.responses.as_slice(),
                package_key,
                &sdk.host.tuple,
                &sdk.target.tuple,
                pgo_profile,
                inputs,
                output_paths,
                cache_env,
            )
                .hash(&mut HashToDigest { digest: &mut key });
            if contextual || (sdk.target.os == "darwin" && args.product == Product::Shared) {
                (&cwd, &sdk.compiler_root, &sdk.home, env_value(&env, "PWD"))
                    .hash(&mut HashToDigest { digest: &mut key });
            }
            if self_hosted {
                args.command.hash(&mut HashToDigest { digest: &mut key });
            }
            if args.debug {
                args.key_path(&cwd, &cwd)
                    .hash(&mut HashToDigest { digest: &mut key });
            }
            let previous_outputs = outputs
                .iter()
                .map(|output| fs::metadata(&output.path).ok().as_ref().map(FileStamp::new))
                .collect();
            if !inputs_unchanged(&stamps, &missing_inputs) || sources != args.source_files(&cwd)? {
                bail!("Cangjie inputs changed during dependency scanning");
            }
            Ok(Prepared {
                key: key.finish(),
                outputs,
                previous_outputs,
                forbidden_sidecars,
                inputs: stamps,
                missing_inputs,
                sources,
            })
        })
        .await?
    }
}

#[async_trait]
impl<T: CommandCreatorSync> Compiler<T> for Cangjie {
    fn kind(&self) -> CompilerKind {
        CompilerKind::Cangjie
    }

    #[cfg(feature = "dist-client")]
    fn get_toolchain_packager(&self) -> Box<dyn dist::pkg::ToolchainPackager> {
        Box::new(CangjieToolchain)
    }

    fn parse_arguments(
        &self,
        arguments: &[OsString],
        cwd: &Path,
        _env: &Environment,
    ) -> CompilerArguments<Box<dyn CompilerHasher<T>>> {
        match parse_arguments(arguments, cwd) {
            Ok(args) => CompilerArguments::Ok(Box::new(Hasher {
                compiler: self.clone(),
                args,
                prepared: None,
            })),
            Err(reason) => CompilerArguments::CannotCache(reason, None),
        }
    }

    async fn prepare_arguments(
        &self,
        arguments: &[OsString],
        cwd: &Path,
        env: &Environment,
        creator: &T,
        pool: &tokio::runtime::Handle,
    ) -> CompilerArguments<Box<dyn CompilerHasher<T>>> {
        let args = match parse_arguments(arguments, cwd) {
            Ok(args) => args,
            Err(reason) => return CompilerArguments::CannotCache(reason, None),
        };
        let mut hasher = Hasher {
            compiler: self.clone(),
            args,
            prepared: None,
        };
        match hasher.prepare(creator, cwd, env, pool).await {
            Ok(prepared) => {
                hasher.prepared = Some(prepared);
                CompilerArguments::Ok(Box::new(hasher))
            }
            Err(error) => {
                debug!("Cangjie cache preparation failed: {error:#}");
                let reason = error
                    .downcast_ref::<CannotCacheError>()
                    .map_or("Cangjie unresolved inputs or outputs", |err| err.reason);
                CompilerArguments::CannotCache(reason, None)
            }
        }
    }

    fn box_clone(&self) -> Box<dyn Compiler<T>> {
        Box::new(self.clone())
    }
}

#[cfg(feature = "dist-client")]
struct CangjieToolchain;

#[cfg(all(
    feature = "dist-client",
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
impl dist::pkg::ToolchainPackager for CangjieToolchain {
    fn write_pkg(self: Box<Self>, _file: fs::File) -> Result<()> {
        bail!("Cangjie distributed compilation is unsupported")
    }
}

#[async_trait]
impl<T: CommandCreatorSync> CompilerHasher<T> for Hasher {
    async fn generate_hash_key(
        &mut self,
        creator: &T,
        cwd: PathBuf,
        env: Vec<(OsString, OsString)>,
        _may_dist: bool,
        pool: &tokio::runtime::Handle,
        _rewrite_includes_only: bool,
        _storage: Arc<dyn Storage>,
        _cache_control: CacheControl,
    ) -> Result<HashResult<T>> {
        let prepared = match self.prepared.take() {
            Some(prepared) => prepared,
            None => self.prepare(creator, &cwd, &env, pool).await?,
        };
        Ok(HashResult {
            key: prepared.key,
            compilation: Box::new(CangjieCompilation {
                executable: self.compiler.executable.clone(),
                args: self.args.clone(),
                cwd,
                cwd_in_key: self.compiler.backend() == Some("cjcj"),
                env,
                outputs: prepared.outputs,
                previous_outputs: prepared.previous_outputs,
                forbidden_sidecars: prepared.forbidden_sidecars,
                inputs: prepared.inputs,
                missing_inputs: prepared.missing_inputs,
                sources: prepared.sources,
            }),
            weak_toolchain_key: String::new(),
            direct_cache_type: DirectCacheType::NotAttempted,
        })
    }

    fn color_mode(&self) -> ColorMode {
        ColorMode::Auto
    }

    fn language(&self) -> Language {
        Language::Cangjie
    }

    fn output_pretty(&self) -> Cow<'_, str> {
        self.args
            .package
            .as_ref()
            .or_else(|| self.args.sources.first())
            .map_or(Cow::Borrowed("Cangjie"), |path| path.to_string_lossy())
    }

    fn box_clone(&self) -> Box<dyn CompilerHasher<T>> {
        Box::new(self.clone())
    }
}

impl<T: CommandCreatorSync> Compilation<T> for CangjieCompilation {
    fn generate_compile_commands(
        &self,
        _path_transformer: &mut dist::PathTransformer,
        _rewrite_includes_only: bool,
    ) -> Result<(
        Box<dyn CompileCommand<T>>,
        Option<dist::CompileCommand>,
        Cacheable,
    )> {
        Ok((
            CCompileCommand::new(SingleCompileCommand {
                executable: self.executable.clone(),
                arguments: self.args.command.clone(),
                env_vars: self.env.clone(),
                cwd: self.cwd.clone(),
                share_jobserver: false,
            }),
            None,
            Cacheable::Yes,
        ))
    }

    #[cfg(feature = "dist-client")]
    fn into_dist_packagers(
        self: Box<Self>,
        _path_transformer: dist::PathTransformer,
    ) -> Result<super::DistPackagers> {
        bail!("Cangjie distributed compilation is unsupported")
    }

    fn outputs(&self) -> Box<dyn Iterator<Item = FileObjectSource> + '_> {
        Box::new(self.outputs.iter().cloned())
    }

    fn stage_cached_outputs(&self) -> bool {
        true
    }

    fn cache_inputs_unchanged(&self) -> bool {
        inputs_unchanged(&self.inputs, &self.missing_inputs)
            && self
                .args
                .source_files(&self.cwd)
                .is_ok_and(|sources| sources == self.sources)
    }

    fn validate_local_outputs(&self, output: &std::process::Output) -> bool {
        let cwd = self.cwd.as_os_str().as_encoded_bytes();
        if !self.cwd_in_key
            && (memchr::memmem::find(&output.stdout, cwd).is_some()
                || memchr::memmem::find(&output.stderr, cwd).is_some())
        {
            return false;
        }
        if self
            .forbidden_sidecars
            .iter()
            .any(|path| fs::symlink_metadata(path).is_ok())
        {
            return false;
        }
        self.outputs
            .iter()
            .zip(&self.previous_outputs)
            .all(
                |(output, previous)| match fs::symlink_metadata(&output.path) {
                    Ok(metadata) => {
                        metadata.is_file() && Some(FileStamp::new(&metadata)) != *previous
                    }
                    Err(error) => output.optional && error.kind() == std::io::ErrorKind::NotFound,
                },
            )
    }
}

#[cfg(test)]
mod test {
    use super::*;
    use crate::cache::{CacheRead, CacheWrite, DecompressionFailure};
    use crate::mock_command::{MockChild, exit_status};
    use crate::test::utils::{new_creator, next_command_calls};
    use std::io::Cursor;

    const VERSION: &str = "Cangjie Compiler: 1.3.0-alpha.20260925001050 (cjnative)\nTarget: x86_64-unknown-linux-gnu\n";
    const ROOT_SCAN: &str = r#"{"package":"build.app","isMacro":false,"dependencies":[{"package":"build.dep","orPackage":"build.dep.answer","isStd":false}],"std-dependencies":[],"product":true}"#;
    const DEP_SCAN: &str = r#"{"package":"build.dep","isMacro":false,"dependencies":[{"package":"build.leaf"}],"std-dependencies":[],"product":true}"#;
    const LEAF_SCAN: &str = r#"{"package":"build.leaf","isMacro":false,"dependencies":[],"std-dependencies":[],"product":true}"#;

    fn args(values: &[&str]) -> Vec<OsString> {
        values.iter().map(OsString::from).collect()
    }

    fn parse(values: &[&str], cwd: &Path) -> Arguments {
        parse_arguments(&args(values), cwd).unwrap()
    }

    fn linux_target() -> Target {
        Target {
            os: "linux",
            arch: "x86_64",
            tuple: "linux_x86_64_cjnative".into(),
            effective_triple: "x86_64-linux-gnu".into(),
        }
    }

    fn fixture() -> (TempDir, Cangjie) {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        for path in [
            "bin",
            "pkg",
            "import",
            "modules/linux_x86_64_cjnative",
            "runtime/lib/linux_x86_64_cjnative",
        ] {
            fs::create_dir_all(root.join(path)).unwrap();
        }
        let executable = root.join("bin/cjc");
        fs::write(&executable, "driver").unwrap();
        let compiler = Cangjie {
            executable,
            host: "x86_64-unknown-linux-gnu".into(),
            version: VERSION.into(),
            digests: Arc::default(),
            scans: Arc::default(),
        };
        (dir, compiler)
    }

    #[tokio::test]
    async fn detects_named_drivers_by_version() {
        let dir = tempfile::tempdir().unwrap();
        for name in ["cjc", "cjc.exe", "cjc-stage0", "cjc-stage0.exe"] {
            let path = dir.path().join(name);
            let creator = new_creator();
            next_command_calls(&creator, |args| {
                assert_eq!(args, [OsStr::new("--version")]);
                Ok(MockChild::new(exit_status(0), VERSION, ""))
            });
            assert!(Cangjie::is_executable(&path));
            let compiler = Cangjie::detect(&creator, &path, dir.path(), &[])
                .await
                .unwrap();
            assert_eq!(compiler.host, "x86_64-unknown-linux-gnu");
        }

        let creator = new_creator();
        next_command_calls(&creator, |_| {
            Ok(MockChild::new(exit_status(0), "clang version 20", ""))
        });
        assert!(
            Cangjie::detect(&creator, &dir.path().join("cjc"), dir.path(), &[])
                .await
                .is_err()
        );
        assert!(!Cangjie::is_executable(Path::new("cjc-frontend")));
    }

    #[test]
    fn passes_through_queries_and_unknown_options() {
        let dir = tempfile::tempdir().unwrap();
        for option in [
            "--version",
            "-v",
            "--help",
            "-h",
            "--scan-dependency",
            "--parse-ast",
            "--dump-chir",
            "--print-target",
            "--output-type=exe",
            "-l",
            "--library=",
            "--link-option=",
            "--link-options",
            "--runtime-abi=unknown",
            "--freestanding=off",
            "--fno-chir-devirtualization=off",
            "--incremental-compile",
            "--save-temps=.",
            "--plugin=tool.so",
            "--future-option",
            "--target-cpu=native",
            "--package=pkg",
            "-ppkg",
        ] {
            assert!(
                parse_arguments(
                    &args(&["-p", "pkg", "--output-type=staticlib", option]),
                    dir.path()
                )
                .is_err(),
                "{option}"
            );
        }
        assert_eq!(
            parse_arguments(&args(&["-p", "pkg"]), dir.path()).unwrap_err(),
            "Cangjie executable linking"
        );
        assert!(
            parse_arguments(
                &args(&["-p", "pkg", "file.cj", "--output-type=staticlib"]),
                dir.path()
            )
            .is_err()
        );
    }

    #[tokio::test]
    async fn linker_arguments_are_keyed_only_for_non_linking_products() {
        let (dir, compiler) = fixture();
        let cwd = dir.path();
        fs::write(cwd.join("pkg/a.cj"), b"package build.leaf").unwrap();
        let library_key = |flags: &[&str]| {
            parse(
                &[flags, &["-p", "pkg", "--output-type=staticlib"]].concat(),
                cwd,
            )
            .key_args
        };
        assert_eq!(library_key(&["-lfoo"]), library_key(&["--library", "foo"]));
        assert_eq!(library_key(&["-l", "foo"]), library_key(&["--library=foo"]));
        for kind in ["staticlib", "obj", "chir", "bc"] {
            let product = format!("--output-type={kind}");
            let mut keys = BTreeSet::new();
            for linker in [
                &[][..],
                &["-lfoo"],
                &["-l", "bar"],
                &["--library=baz"],
                &["--link-option=-z"],
                &["--link-options", "-z now shim.o"],
                &["--link-options", "-z relro shim.o"],
                &["-lfoo", "-lbar"],
                &["-lbar", "-lfoo"],
            ] {
                let options = [linker, &["-p", "pkg", &product]].concat();
                let parsed = parse(&options, cwd);
                assert_eq!(parsed.command, args(&options));
                assert!(parsed.scan_args.is_empty());
                let prepared = prepare_with_scan(&compiler, cwd, &options, &[], LEAF_SCAN)
                    .await
                    .unwrap();
                assert!(keys.insert(prepared.key), "{options:?}");
            }
        }
        for product in [
            &[][..],
            &["--output-type=exe"],
            &["--output-type=dylib"],
            &["--compile-macro"],
        ] {
            for linker in [
                "-lfoo",
                "--library=foo",
                "--link-option=-z",
                "--link-options=-z now",
            ] {
                for options in [
                    [product, &["-p", "pkg", linker]].concat(),
                    [&[linker, "-p", "pkg"], product].concat(),
                ] {
                    assert!(
                        parse_arguments(&args(&options), cwd).is_err(),
                        "{options:?}"
                    );
                }
            }
        }
    }

    #[tokio::test]
    async fn self_hosted_archives_and_diagnostics_are_path_specific() {
        let (dir, mut compiler) = fixture();
        compiler.version = VERSION.replace("cjnative", "cjcj");
        let options = ["-p", "pkg", "-O2", "--output-type=staticlib"];
        let mut keys = BTreeSet::new();
        for tree in ["original", "relocated"] {
            let cwd = dir.path().join(tree);
            fs::create_dir_all(cwd.join("pkg")).unwrap();
            fs::write(cwd.join("pkg/a.cj"), b"package build.leaf").unwrap();
            let prepared = prepare_with_scan(&compiler, &cwd, &options, &[], LEAF_SCAN)
                .await
                .unwrap();
            assert!(keys.insert(prepared.key));
        }
    }

    #[tokio::test]
    async fn native_bootstrap_flags_affect_the_key_and_dependency_scan() {
        let (dir, mut compiler) = fixture();
        let cwd = dir.path();
        fs::write(cwd.join("pkg/a.cj"), b"package build.leaf").unwrap();
        let base = ["-p", "pkg", "--output-type=staticlib"];
        let mut keys = BTreeSet::new();
        for backend in ["cjnative", "cjcj"] {
            compiler.version = VERSION.replace("cjnative", backend);
            for (flags, scan) in [
                (&[][..], &[][..]),
                (&["--freestanding"], &["--freestanding"]),
                (&["--runtime-abi=legacy-c"], &["--runtime-abi", "legacy-c"]),
                (&["--runtime-abi", "cangjie"], &["--runtime-abi", "cangjie"]),
                (&["--fno-chir-devirtualization"], &[]),
            ] {
                let options = [&base[..], flags].concat();
                assert_eq!(parse(&options, cwd).scan_args, args(scan));
                let prepared = prepare_with_scan(&compiler, cwd, &options, &[], LEAF_SCAN)
                    .await
                    .unwrap();
                assert!(keys.insert(prepared.key), "{backend} {flags:?}");
            }
        }
        compiler.version = VERSION.replace("cjnative", "unknown");
        assert!(
            prepare_with_scan(&compiler, cwd, &base, &[], LEAF_SCAN)
                .await
                .is_err()
        );
    }

    #[test]
    fn rejects_invalid_parallel_compile_counts_and_local_mode_values() {
        let dir = tempfile::tempdir().unwrap();
        let cwd = dir.path();
        for flag in ["--apc", "--aggressive-parallel-compile"] {
            for value in ["", "-1", "+1", "1.5", "one", " 1", "1234567890"] {
                let flag = format!("{flag}={value}");
                assert!(
                    parse_arguments(&args(&["-p", "pkg", "--output-type=staticlib", &flag]), cwd)
                        .is_err(),
                    "{flag}"
                );
            }
        }
        for flag in ["--enable-local-mode=", "--enable-local-mode=true"] {
            assert!(
                parse_arguments(&args(&["-p", "pkg", "--output-type=staticlib", flag]), cwd)
                    .is_err(),
                "{flag}"
            );
        }
    }

    #[test]
    fn package_sources_match_test_mode_and_are_sorted() {
        let (dir, _) = fixture();
        let cwd = dir.path();
        for file in ["pkg/b.cj", "pkg/a.cj", "pkg/a_test.cj", "pkg/z.txt"] {
            fs::write(cwd.join(file), b"").unwrap();
        }
        fs::create_dir(cwd.join("pkg/child")).unwrap();
        fs::write(cwd.join("pkg/child/nested.cj"), b"").unwrap();
        let opts = ["--package", "./pkg", "--output-type=staticlib"];
        let selected = |flags: &[&str]| {
            parse(&[opts.as_slice(), flags].concat(), cwd)
                .source_files(cwd)
                .unwrap()
                .iter()
                .map(|path| path.file_name().unwrap().to_owned())
                .collect::<Vec<_>>()
        };
        assert_eq!(selected(&[]), args(&["a.cj", "b.cj"]));
        assert_eq!(selected(&["--test"]), args(&["a.cj", "a_test.cj", "b.cj"]));
        assert_eq!(selected(&["--test-only"]), args(&["a_test.cj"]));
    }

    #[test]
    fn explicit_sources_are_scanned_in_isolation() {
        let (dir, _) = fixture();
        let cwd = dir.path();
        fs::write(cwd.join("pkg/a.cj"), "package build.app").unwrap();
        fs::write(cwd.join("pkg/unrelated.cj"), "package unrelated").unwrap();
        fs::write(cwd.join("cfg.toml"), "expected = []").unwrap();
        let parsed = parse(
            &[
                "pkg/a.cj",
                "--output-type=staticlib",
                "--cfg=feature=true",
                "-g",
                "--import-path=import",
            ],
            cwd,
        );
        let (staging, scan) = parsed
            .source_scan(&parsed.source_files(cwd).unwrap(), cwd, &[])
            .unwrap();
        let staging = staging.unwrap();
        assert_eq!(
            fs::read(staging.path().join("a.cj")).unwrap(),
            b"package build.app"
        );
        assert!(!staging.path().join("unrelated.cj").exists());
        assert_eq!(
            fs::read(staging.path().join("cfg.toml")).unwrap(),
            b"expected = []"
        );
        for expected in [
            "--cfg",
            "feature=true",
            "-g",
            "--import-path",
            "import",
            "--scan-dependency",
            "-p",
        ] {
            assert!(scan.iter().any(|arg| arg == expected), "{expected}");
        }
    }

    #[tokio::test]
    async fn tracks_explicit_and_fallback_conditional_configuration() {
        let (dir, compiler) = fixture();
        let cwd = dir.path();
        fs::write(cwd.join("pkg/a.cj"), "package build.leaf").unwrap();
        for (options, config) in [
            (
                &["-p", "pkg", "--output-type=staticlib"][..],
                "pkg/cfg.toml",
            ),
            (&["pkg/a.cj", "--output-type=staticlib"], "cfg.toml"),
            (
                &["-p", "pkg", "--cfg", "import", "--output-type=staticlib"],
                "import/cfg.toml",
            ),
        ] {
            let prepare = || prepare_with_scan(&compiler, cwd, options, &[], LEAF_SCAN);
            let absent = prepare().await.unwrap();
            fs::write(cwd.join(config), "feature = 'on'").unwrap();
            assert!(!inputs_unchanged(&absent.inputs, &absent.missing_inputs));
            let first = prepare().await.unwrap();
            assert_ne!(absent.key, first.key);
            fs::write(cwd.join(config), "feature = 'off'").unwrap();
            assert_ne!(first.key, prepare().await.unwrap().key);
        }
    }

    #[test]
    fn expands_nested_response_files_and_hashes_their_bytes() {
        let (dir, compiler) = fixture();
        let cwd = dir.path();
        fs::write(cwd.join("outer.rsp"), "@inner.rsp --no-sub-pkg").unwrap();
        fs::write(
            cwd.join("inner.rsp"),
            "-p \"package with spaces\" --output-type=staticlib",
        )
        .unwrap();
        let parsed = parse(&["@outer.rsp"], cwd);
        assert_eq!(
            parsed.package.as_deref(),
            Some(Path::new("package with spaces"))
        );
        assert_eq!(parsed.responses.len(), 2);
        assert_eq!(
            expand_local_response_files(&compiler.executable, args(&["@outer.rsp"]), cwd),
            parsed.command
        );

        fs::write(
            cwd.join("inner.rsp"),
            "-p \"package with spaces\" --output-type=staticlib\n",
        )
        .unwrap();
        let changed = parse(&["@outer.rsp"], cwd);
        assert_eq!(parsed.key_args, changed.key_args);
        assert_ne!(parsed.responses, changed.responses);
        fs::write(cwd.join("inner.rsp"), "@outer.rsp").unwrap();
        assert!(parse_arguments(&args(&["@outer.rsp"]), cwd).is_err());
    }

    #[test]
    fn expands_windows_response_paths() {
        let (dir, compiler) = fixture();
        let cwd = dir.path();
        let contents =
            r#"C:\work\pkg\a.cj "C:\Program Files\pkg\a.cj" "C:\dir with space\\" "a\"b""#;
        fs::write(cwd.join("args.rsp"), contents).unwrap();
        let command = args(&["@args.rsp"]);
        let expected = args(&[
            r"C:\work\pkg\a.cj",
            r"C:\Program Files\pkg\a.cj",
            r"C:\dir with space\",
            "a\"b",
        ]);
        let mut expanded = Vec::new();
        let mut responses = Vec::new();
        expand_response_files(&command, cwd, true, 0, &mut expanded, &mut responses).unwrap();
        assert_eq!(expanded, expected);
        assert_eq!(responses.len(), 1);
        if cfg!(windows) {
            assert_eq!(
                expand_local_response_files(&compiler.executable, command, cwd),
                expected
            );
        }
    }

    #[cfg(not(windows))]
    #[test]
    fn expands_posix_response_escapes() {
        let dir = tempfile::tempdir().unwrap();
        let cwd = dir.path();
        fs::write(
            cwd.join("args.rsp"),
            r"--output-type=staticlib pkg\ with\ spaces/a.cj 'pkg/b.cj'",
        )
        .unwrap();
        let parsed = parse(&["@args.rsp"], cwd);
        assert_eq!(
            parsed.sources,
            [
                PathBuf::from("pkg with spaces/a.cj"),
                PathBuf::from("pkg/b.cj")
            ]
        );
    }

    #[test]
    fn recognizes_mingw_target() {
        let dir = tempfile::tempdir().unwrap();
        fs::create_dir_all(dir.path().join("modules/windows_x86_64_cjnative")).unwrap();
        for triple in ["x86_64-w64-mingw32", "x86_64-pc-windows-gnu"] {
            let target = Target::new(triple, dir.path()).unwrap();
            assert_eq!(target.os, "windows");
            assert_eq!(target.tuple, "windows_x86_64_cjnative");
            assert_eq!(target.shared_extension(), "dll");
        }
    }

    #[test]
    fn predicts_primary_and_interface_paths() {
        let (dir, _) = fixture();
        let cwd = dir.path();
        fs::create_dir_all(cwd.join("out/nested")).unwrap();
        let package = package_scan(ROOT_SCAN.as_bytes()).unwrap();
        let mut target = linux_target();
        let paths = |command: &[&str], package: &Package, target: &Target| {
            parse(command, cwd)
                .output_files(package, target, cwd)
                .unwrap()
                .into_iter()
                .map(|source| source.path.strip_prefix(cwd).unwrap().to_owned())
                .collect::<Vec<_>>()
        };
        let expected = |product, interface| [PathBuf::from(product), PathBuf::from(interface)];
        for (extra, product) in [
            (vec!["--output-type=staticlib"], "libbuild.app.a"),
            (vec!["--output-type=dylib"], "libbuild.app.so"),
            (vec!["--output-type=obj", "--experimental"], "build.app.o"),
            (
                vec!["--output-type=chir", "--experimental"],
                "build.app.chir",
            ),
            (vec!["--output-type=bc"], "build.app.bc"),
            (
                vec!["--output-type=staticlib", "--lto=thin"],
                "libbuild.app.bc",
            ),
            (vec!["--compile-macro"], "lib-macro_build.app.so"),
        ] {
            assert_eq!(
                paths(&[&["-p", "pkg"][..], &extra].concat(), &package, &target),
                expected(product, "build.app.cjo")
            );
        }
        assert_eq!(
            paths(
                &[
                    "-p",
                    "pkg",
                    "--output-type=staticlib",
                    "-o",
                    "out/nested/name"
                ],
                &package,
                &target
            ),
            expected("out/nested/name", "out/nested/build.app.cjo")
        );
        assert_eq!(
            paths(
                &[
                    "-p",
                    "pkg",
                    "--output-type=staticlib",
                    "--output-dir=out",
                    "-o",
                    "nested/name"
                ],
                &package,
                &target
            ),
            expected("out/nested/name", "out/build.app.cjo")
        );
        assert_eq!(
            paths(
                &[
                    "-p",
                    "pkg",
                    "--output-type=staticlib",
                    "--output-dir=out",
                    "-o",
                    "nested"
                ],
                &package,
                &target
            ),
            expected("out/nested/libbuild.app.a", "out/build.app.cjo")
        );
        assert_eq!(
            paths(
                &["-p", "pkg", "--output-type=staticlib", "--test-only"],
                &package,
                &target
            ),
            expected("libbuild.app$test.a", "build.app$test.cjo")
        );
        target.os = "darwin";
        assert_eq!(
            paths(&["-p", "pkg", "--output-type=dylib"], &package, &target),
            expected("libbuild.app.dylib", "build.app.cjo")
        );
        target.os = "windows";
        assert_eq!(
            paths(&["-p", "pkg", "--output-type=dylib"], &package, &target),
            ["libbuild.app.dll", "build.app.lib", "build.app.cjo"].map(PathBuf::from)
        );
    }

    #[test]
    fn respects_cjo_search_order_and_long_import_name() {
        let (dir, _) = fixture();
        let cwd = dir.path();
        let search = [cwd.join("import"), cwd.to_owned()];
        fs::create_dir(cwd.join("import/build")).unwrap();
        fs::write(cwd.join("import/build.dep.cjo"), b"flat").unwrap();
        fs::write(cwd.join("import/build/build.dep.cjo"), b"nested").unwrap();

        let package = package_scan(ROOT_SCAN.as_bytes()).unwrap();
        let deps = candidate_cjos(&package, &search).unwrap();
        assert_eq!(deps["build.dep"], cwd.join("import/build/build.dep.cjo"));
        fs::write(cwd.join("build.dep.answer.cjo"), b"long").unwrap();
        let deps = candidate_cjos(&package, &search).unwrap();
        assert_eq!(deps["build.dep.answer"], cwd.join("build.dep.answer.cjo"));
        assert!(package_name("../bad").is_err());
        assert!(package_scan([ROOT_SCAN, LEAF_SCAN].join("\n").as_bytes()).is_err());
    }

    #[test]
    fn resolves_scoped_interfaces_in_module_and_flat_layouts() {
        let (dir, _) = fixture();
        let cwd = dir.path();
        let search = [cwd.join("import"), cwd.to_owned()];
        let flat = cwd.join("import/sema.TypeCheckExpr@cjcj.cjo");
        let nested = cwd.join("sema@cjcj/sema.TypeCheckExpr@cjcj.cjo");
        let ast = cwd.join("import/ast@cjcj/ast@cjcj.cjo");
        for path in [&flat, &nested, &ast] {
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(path, b"interface").unwrap();
        }
        assert_eq!(resolve_cjo("cjcj::ast", &search).unwrap(), Some(ast));
        for name in ["cjcj::sema.TypeCheckExpr", "sema.TypeCheckExpr@cjcj"] {
            assert_eq!(
                package_name(name).unwrap(),
                ("sema.TypeCheckExpr", Some("cjcj"))
            );
            assert_eq!(resolve_cjo(name, &search).unwrap(), Some(nested.clone()));
        }
        fs::remove_file(nested).unwrap();
        assert_eq!(
            resolve_cjo("cjcj::sema.TypeCheckExpr", &search).unwrap(),
            Some(flat)
        );
        fs::write(cwd.join("import/absent.cjo"), b"unscoped interface").unwrap();
        assert_eq!(resolve_cjo("cjcj::absent", &search).unwrap(), None);
    }

    #[test]
    fn rejects_malformed_scoped_package_names_before_searching() {
        let (dir, _) = fixture();
        let search = [dir.path().join("import")];
        for name in [
            "::ast",
            "cjcj::",
            "ast@",
            "@cjcj",
            "cjcj::..",
            "..::ast",
            "cjcj::sema..expr",
            "cjcj::.ast",
            "cjcj::ast.",
            "cjcj::../ast",
            "cjcj::ast\\sub",
            "cj/cj::ast",
            "cjcj::as\0t",
            "cjcj::other::ast",
            "ast@cjcj@other",
            "cjcj::ast@other",
            "ast@..",
        ] {
            assert!(package_name(name).is_err(), "{name:?}");
            assert!(resolve_cjo(name, &search).is_err(), "{name:?}");
        }
    }

    #[test]
    fn fingerprints_driver_frontend_runtime_and_version() {
        let (dir, mut compiler) = fixture();
        let cwd = dir.path();
        let args = parse(&["-p", "pkg", "--output-type=staticlib"], cwd);
        let sdk = Sdk::new(&compiler, &args, cwd, &[]).unwrap();
        let mut key = compiler.fingerprint(&sdk, &[], &[], &[]).unwrap();
        let frontend = format!("bin/cjc-frontend{}", env::consts::EXE_SUFFIX);
        for path in [
            "bin/cjc",
            &frontend,
            "runtime/lib/linux_x86_64_cjnative/libcangjie-runtime.so",
        ] {
            fs::write(cwd.join(path), "replacement").unwrap();
            let next = compiler.fingerprint(&sdk, &[], &[], &[]).unwrap();
            assert_ne!(key, next, "{path}");
            key = next;
        }
        compiler.version.push_str("other build");
        assert_ne!(key, compiler.fingerprint(&sdk, &[], &[], &[]).unwrap());
        let other = cwd.join("bin/cjc-stage0");
        fs::copy(&compiler.executable, &other).unwrap();
        let previous = compiler.fingerprint(&sdk, &[], &[], &[]).unwrap();
        compiler.executable = other;
        assert_ne!(previous, compiler.fingerprint(&sdk, &[], &[], &[]).unwrap());
    }

    #[test]
    fn tracks_gnu_search_directories_and_system_script_inputs() {
        let dir = tempfile::tempdir().unwrap();
        let archive = dir.path().join("libnative.a");
        let script = dir.path().join("libc.so");
        fs::write(&archive, b"!<arch>\n").unwrap();
        fs::write(
            &script,
            format!("/* GNU ld script */ GROUP ( {} )", archive.display()),
        )
        .unwrap();
        let mut inputs = BTreeSet::new();
        if !archive.to_string_lossy().contains(char::is_whitespace) {
            glibc_link_inputs(&script, &mut inputs).unwrap();
            assert_eq!(inputs, BTreeSet::from([archive]));
        }
        fs::write(&script, "GROUP ( -lunknown )").unwrap();
        assert!(glibc_link_inputs(&script, &mut inputs).is_err());
        let contents = format!("SEARCH_DIR(\"={}\");", dir.path().display());
        assert_eq!(link_search_dirs(&contents).unwrap(), [dir.path()]);
        assert!(link_search_dirs(r#"SEARCH_DIR("relative")"#).is_err());
    }

    #[test]
    fn keys_include_compiler_environment_without_ci_run_identity() {
        let env = [
            ("GITHUB_RUN_ID".into(), "123".into()),
            ("SCCACHE_SERVER_PORT".into(), "23456".into()),
            ("CANGJIE_PATH".into(), "imports".into()),
            ("PATH".into(), "bin".into()),
            ("MAKEFLAGS".into(), "--jobserver-auth=fifo:jobs".into()),
            ("MFLAGS".into(), "-j4".into()),
            ("CARGO_MAKEFLAGS".into(), "-j4".into()),
        ];
        assert_eq!(key_environment(&env, false), vec![&env[2], &env[3]]);
        assert_eq!(key_environment(&env, true), vec![&env[2], &env[0], &env[3]]);
        let jobserver = [("CJPM_JOBSERVER".into(), "1".into())];
        assert_eq!(key_environment(&jobserver, false), vec![&jobserver[0]]);
    }

    async fn prepare_with_scan(
        compiler: &Cangjie,
        cwd: &Path,
        options: &[&str],
        env: &Environment,
        scan: &str,
    ) -> Result<Prepared> {
        let creator = new_creator();
        let scan = scan.to_owned();
        next_command_calls(&creator, move |args| {
            assert!(args.iter().any(|arg| arg == "--scan-dependency"));
            Ok(MockChild::new(exit_status(0), &scan, ""))
        });
        let parsed = parse(options, cwd);
        Hasher {
            compiler: compiler.clone(),
            args: parsed,
            prepared: None,
        }
        .prepare(&creator, cwd, env, &tokio::runtime::Handle::current())
        .await
    }

    async fn prepared_key(compiler: &Cangjie, cwd: &Path, options: &[&str]) -> String {
        prepare_with_scan(compiler, cwd, options, &[], ROOT_SCAN)
            .await
            .unwrap()
            .key
    }

    #[tokio::test]
    async fn keys_and_scan_arguments_for_parallel_compile_and_local_mode() {
        let (dir, compiler) = fixture();
        let cwd = dir.path();
        fs::write(cwd.join("pkg/a.cj"), b"package build.leaf").unwrap();
        let base = ["-p", "pkg", "--output-type=staticlib"];
        let mut keys = BTreeSet::from([prepare_with_scan(&compiler, cwd, &base, &[], LEAF_SCAN)
            .await
            .unwrap()
            .key]);
        for flag in [
            "--apc",
            "--apc=0",
            "--apc=1",
            "--apc=02",
            "--aggressive-parallel-compile",
            "--aggressive-parallel-compile=1",
            "--enable-local-mode",
        ] {
            let options = [&base[..], &[flag]].concat();
            let parsed = parse(&options, cwd);
            assert_eq!(parsed.key_args.last().unwrap(), flag);
            let mut scan = vec!["--scan-dependency", "-p", "pkg"];
            if flag == "--enable-local-mode" {
                scan.insert(0, flag);
            }
            assert_eq!(parsed.source_scan(&[], cwd, &[]).unwrap().1, args(&scan));
            let prepared = prepare_with_scan(&compiler, cwd, &options, &[], LEAF_SCAN)
                .await
                .unwrap();
            assert!(keys.insert(prepared.key), "{flag}");
        }
    }

    #[tokio::test]
    async fn prepares_macro_packages_for_non_macro_products() {
        let (dir, compiler) = fixture();
        let cwd = dir.path();
        fs::write(cwd.join("pkg/a.cj"), b"macro package build.leaf").unwrap();
        let scan = LEAF_SCAN.replace("\"isMacro\":false", "\"isMacro\":true");
        for (options, expected) in [
            (&["--output-type=staticlib"][..], "libbuild.leaf.a"),
            (
                &["--output-type=staticlib", "--lto=full"],
                "libbuild.leaf.bc",
            ),
            (&["--output-type=obj"], "build.leaf.o"),
            (&["--output-type=bc"], "build.leaf.bc"),
            (&["--output-type=chir"], "build.leaf.chir"),
        ] {
            let options = [&["-p", "pkg"][..], options].concat();
            let prepared = prepare_with_scan(&compiler, cwd, &options, &[], &scan)
                .await
                .unwrap();
            assert_eq!(
                prepared
                    .outputs
                    .iter()
                    .map(|output| (output.key.as_str(), output.path.as_path(), output.optional,))
                    .collect::<Vec<_>>(),
                [
                    ("product", cwd.join(expected).as_path(), false),
                    ("interface", cwd.join("build.leaf.cjo").as_path(), false),
                ]
            );
        }
    }

    #[tokio::test]
    async fn prepares_macro_package_as_shared_library() {
        let (dir, mut compiler) = fixture();
        let cwd = dir.path();
        let options = ["-p", "pkg", "--output-type=dylib", "--import-path=import"];
        let parsed = parse(&options, cwd);
        assert_eq!(parsed.product, Product::Shared);
        fs::write(cwd.join("pkg/a.cj"), b"macro package build.app").unwrap();
        let mut scan: serde_json::Value = serde_json::from_str(ROOT_SCAN).unwrap();
        scan["isMacro"] = true.into();
        scan["std-dependencies"] = serde_json::json!([{"std.core": []}]);
        let scan = scan.to_string();
        let package = package_scan(scan.as_bytes()).unwrap();
        let mut target = linux_target();
        for (os, expected) in [
            ("linux", &["libbuild.app.so", "build.app.cjo"][..]),
            ("darwin", &["libbuild.app.dylib", "build.app.cjo"]),
            (
                "windows",
                &["libbuild.app.dll", "build.app.lib", "build.app.cjo"],
            ),
        ] {
            target.os = os;
            let outputs = parsed.output_files(&package, &target, cwd).unwrap();
            assert_eq!(
                outputs
                    .into_iter()
                    .map(|output| output.path)
                    .collect::<Vec<_>>(),
                expected
                    .iter()
                    .map(|path| cwd.join(path))
                    .collect::<Vec<_>>()
            );
        }

        compiler.host = "x86_64-w64-mingw32".into();
        fs::create_dir_all(cwd.join("modules/windows_x86_64_cjnative")).unwrap();
        #[cfg(unix)]
        {
            fs::rename(cwd.join("modules"), cwd.join("sdk-modules")).unwrap();
            std::os::unix::fs::symlink("sdk-modules", cwd.join("modules")).unwrap();
        }
        let sdk = Sdk::new(&compiler, &parsed, cwd, &[]).unwrap();
        let sdk_cjo = sdk
            .home
            .join("modules/windows_x86_64_cjnative/std.core.cjo");
        let imported_cjo = cwd.join("import/build.dep.cjo");
        let archive = cwd.join("import/libbuild.dep.a");
        let fingerprint = compiler.fingerprint(&sdk, &[], &[], &[]).unwrap();
        for (path, name) in [(&sdk_cjo, "std.core"), (&imported_cjo, "build.dep")] {
            fs::write(path, name).unwrap();
            let dependency = LEAF_SCAN.replace("build.leaf", name);
            compiler.scans.lock().unwrap().insert(
                (fingerprint.clone(), digest_file(path).unwrap()),
                package_scan(dependency.as_bytes()).unwrap(),
            );
        }
        fs::write(&archive, b"!<arch>\nfirst").unwrap();
        let first = prepare_with_scan(&compiler, cwd, &options, &[], &scan)
            .await
            .unwrap();
        for path in [&sdk_cjo, &imported_cjo, &archive] {
            assert!(first.inputs.contains_key(path), "{}", path.display());
        }
        fs::write(archive, b"!<arch>\nsecond").unwrap();
        let second = prepare_with_scan(&compiler, cwd, &options, &[], &scan)
            .await
            .unwrap();
        assert_ne!(first.key, second.key);
    }

    #[tokio::test]
    async fn rejects_org_scoped_chir_output() {
        let (dir, compiler) = fixture();
        let cwd = dir.path();
        fs::write(cwd.join("pkg/a.cj"), b"package tools::lsp").unwrap();
        let options = ["-p", "pkg", "--output-type=chir"];
        for name in ["tools::lsp", "lsp@tools"] {
            let scan = LEAF_SCAN.replace("build.leaf", name);
            let err = prepare_with_scan(&compiler, cwd, &options, &[], &scan)
                .await
                .err()
                .unwrap();
            assert_eq!(
                err.to_string(),
                "org-scoped Cangjie CHIR output is not cacheable"
            );
        }
    }

    #[tokio::test]
    async fn rejects_mismatched_or_missing_scan_products() {
        let (dir, compiler) = fixture();
        let cwd = dir.path();
        fs::write(cwd.join("pkg/a.cj"), b"source").unwrap();
        let macro_without_product = LEAF_SCAN
            .replace("\"isMacro\":false", "\"isMacro\":true")
            .replace("\"product\":true", "\"product\":false");
        for (option, scan) in [
            ("--compile-macro", LEAF_SCAN),
            ("--compile-macro", macro_without_product.as_str()),
            ("--output-type=staticlib", macro_without_product.as_str()),
        ] {
            let err = prepare_with_scan(&compiler, cwd, &["-p", "pkg", option], &[], scan)
                .await
                .err()
                .unwrap();
            assert_eq!(
                err.to_string(),
                "Cangjie dependency scan reports a different product"
            );
        }
    }

    #[tokio::test]
    async fn scoped_package_spellings_share_a_cache_key() {
        use serde_json::json;

        let (dir, compiler) = fixture();
        let cwd = dir.path();
        fs::write(cwd.join("pkg/a.cj"), b"package tools::lsp").unwrap();
        let cjo = cwd.join("import/sema.TypeCheckExpr@cjcj.cjo");
        fs::write(&cjo, b"interface").unwrap();
        let canonical = "cjcj::sema.TypeCheckExpr";
        let alias = "sema.TypeCheckExpr@cjcj";
        let options = [
            "-p",
            "pkg",
            "--output-type=staticlib",
            "--import-path=import",
        ];
        let sdk = Sdk::new(&compiler, &parse(&options, cwd), cwd, &[]).unwrap();
        let fingerprint = compiler.fingerprint(&sdk, &[], &[], &[]).unwrap();
        let dependency = LEAF_SCAN.replace("build.leaf", alias);
        compiler.scans.lock().unwrap().insert(
            (fingerprint, digest_file(&cjo).unwrap()),
            package_scan(dependency.as_bytes()).unwrap(),
        );

        let mut scan: serde_json::Value =
            serde_json::from_str(&LEAF_SCAN.replace("build.leaf", "tools::lsp")).unwrap();
        scan["dependencies"] = json!([{"package": canonical}]);
        let single = prepare_with_scan(&compiler, cwd, &options, &[], &scan.to_string())
            .await
            .unwrap();

        scan["package"] = "lsp@tools".into();
        scan["dependencies"] = json!([{"package": alias}]);
        let alternate = prepare_with_scan(&compiler, cwd, &options, &[], &scan.to_string())
            .await
            .unwrap();
        assert_eq!(single.key, alternate.key);

        scan["dependencies"] = json!([{"package": canonical}, {"package": alias}]);
        scan["std-dependencies"] = json!([{(alias): [canonical]}]);
        let scan = scan.to_string();
        let package = package_scan(scan.as_bytes()).unwrap();
        assert_eq!(
            candidate_cjos(&package, &[cwd.join("import")]).unwrap(),
            BTreeMap::from([(canonical.to_owned(), cjo.clone())])
        );
        let mixed = prepare_with_scan(&compiler, cwd, &options, &[], &scan)
            .await
            .unwrap();
        assert_eq!(mixed.inputs.keys().filter(|path| **path == cjo).count(), 1);
        assert_eq!(single.key, mixed.key);
    }

    #[tokio::test]
    async fn scoped_build_tracks_resolved_interfaces_and_bitcode() {
        let (dir, compiler) = fixture();
        let cwd = dir.path();
        fs::write(cwd.join("pkg/a.cj"), b"package tools::lsp").unwrap();
        let cjo = cwd.join("import/sema@cjcj/sema.TypeCheckExpr@cjcj.cjo");
        let bitcode = cjo.with_file_name("libsema.TypeCheckExpr@cjcj.bc");
        fs::create_dir_all(cjo.parent().unwrap()).unwrap();
        fs::write(&cjo, b"interface").unwrap();
        let root_scan = r#"{"package":"tools::lsp","isMacro":false,"dependencies":[{"package":"cjcj::sema","orPackage":"cjcj::sema.TypeCheckExpr"},{"package":"sema.TypeCheckExpr@cjcj"}],"std-dependencies":[],"product":true}"#;
        let dep_scan = LEAF_SCAN.replace("build.leaf", "cjcj::sema.TypeCheckExpr");
        let options = [
            "-p",
            "pkg",
            "--output-type=staticlib",
            "--import-path=import",
            "--lto=full",
        ];
        let sdk = Sdk::new(&compiler, &parse(&options, cwd), cwd, &[]).unwrap();
        let fingerprint = compiler.fingerprint(&sdk, &[], &[], &[]).unwrap();
        compiler.scans.lock().unwrap().insert(
            (fingerprint, digest_file(&cjo).unwrap()),
            package_scan(dep_scan.as_bytes()).unwrap(),
        );
        fs::write(&bitcode, b"first bitcode").unwrap();
        let first = prepare_with_scan(&compiler, cwd, &options, &[], root_scan)
            .await
            .unwrap();
        assert!(first.inputs.contains_key(&cjo));
        assert!(first.inputs.contains_key(&bitcode));
        assert_eq!(first.outputs[0].path, cwd.join("liblsp@tools.bc"));
        assert_eq!(first.outputs[1].path, cwd.join("lsp@tools.cjo"));

        fs::write(&bitcode, b"different bitcode").unwrap();
        let second = prepare_with_scan(&compiler, cwd, &options, &[], root_scan)
            .await
            .unwrap();
        assert_ne!(first.key, second.key);

        fs::remove_file(&cjo).unwrap();
        let err = prepare_with_scan(&compiler, cwd, &options, &[], root_scan)
            .await
            .err()
            .unwrap();
        assert_eq!(err.to_string(), "unresolved Cangjie dependency cjcj::sema");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn cache_key_tracks_symlinked_package_sources() {
        let (dir, compiler) = fixture();
        let cwd = dir.path();
        let target = cwd.join("source.cj");
        let link = cwd.join("pkg/linked.cj");
        fs::write(cwd.join("pkg/a.cj"), b"package build.leaf").unwrap();
        fs::write(&target, b"source one").unwrap();
        std::os::unix::fs::symlink("../source.cj", &link).unwrap();
        let options = ["-p", "pkg", "--output-type=staticlib"];
        let first = prepare_with_scan(&compiler, cwd, &options, &[], LEAF_SCAN)
            .await
            .unwrap();
        assert!(first.sources.contains(&link));
        assert!(first.inputs.contains_key(&link));
        fs::write(&target, b"source two").unwrap();
        let second = prepare_with_scan(&compiler, cwd, &options, &[], LEAF_SCAN)
            .await
            .unwrap();
        assert_ne!(first.key, second.key);

        fs::remove_file(target).unwrap();
        let result = compiler
            .prepare_arguments(
                &args(&options),
                cwd,
                &[],
                &new_creator(),
                &tokio::runtime::Handle::current(),
            )
            .await;
        assert!(matches!(result, CompilerArguments::CannotCache(..)));
    }

    #[tokio::test]
    async fn shared_and_macro_keys_track_imported_native_libraries() {
        let (dir, mut compiler) = fixture();
        let cwd = dir.path();
        compiler.host = "x86_64-w64-mingw32".into();
        fs::create_dir_all(cwd.join("modules/windows_x86_64_cjnative")).unwrap();
        fs::write(cwd.join("pkg/a.cj"), b"source").unwrap();
        let cjo = cwd.join("import/build.dep.cjo");
        fs::write(&cjo, b"interface").unwrap();
        let archive = cwd.join("import/libbuild.dep.a");
        let alternate = cwd.join("build.dep.dll.a");
        let mut descriptor = package_scan(DEP_SCAN.as_bytes()).unwrap();
        descriptor.dependencies.clear();
        for (product, scan) in [
            ("--output-type=dylib", ROOT_SCAN.to_owned()),
            (
                "--compile-macro",
                ROOT_SCAN.replace("\"isMacro\":false", "\"isMacro\":true"),
            ),
        ] {
            let mut options = vec!["-p", "pkg", product];
            let env = if product == "--compile-macro" {
                vec![("CANGJIE_PATH".into(), "import".into())]
            } else {
                options.push("--import-path=import");
                Vec::new()
            };
            let sdk = Sdk::new(&compiler, &parse(&options, cwd), cwd, &env).unwrap();
            let fingerprint = compiler.fingerprint(&sdk, &[], &[], &[]).unwrap();
            compiler.scans.lock().unwrap().insert(
                (fingerprint, digest_file(&cjo).unwrap()),
                descriptor.clone(),
            );
            fs::write(&archive, b"!<arch>\nfirst").unwrap();
            let first = prepare_with_scan(&compiler, cwd, &options, &env, &scan)
                .await
                .unwrap();
            assert!(first.inputs.contains_key(&archive));
            fs::write(&archive, b"!<arch>\nsecond").unwrap();
            let second = prepare_with_scan(&compiler, cwd, &options, &env, &scan)
                .await
                .unwrap();
            assert_ne!(first.key, second.key);
            assert_eq!(fs::read(&cjo).unwrap(), b"interface");

            fs::write(&alternate, b"!<arch>\n").unwrap();
            assert!(!inputs_unchanged(&second.inputs, &second.missing_inputs));
            let third = prepare_with_scan(&compiler, cwd, &options, &env, &scan)
                .await
                .unwrap();
            assert!(third.inputs.contains_key(&archive));
            assert!(third.inputs.contains_key(&alternate));
            assert_ne!(second.key, third.key);
            fs::remove_file(&alternate).unwrap();
            fs::write(&archive, b"INPUT ( elsewhere.a )").unwrap();
            assert!(
                prepare_with_scan(&compiler, cwd, &options, &env, &scan)
                    .await
                    .err()
                    .unwrap()
                    .to_string()
                    .contains("can name external files")
            );
            fs::remove_file(&archive).unwrap();
            assert!(
                prepare_with_scan(&compiler, cwd, &options, &env, &scan)
                    .await
                    .err()
                    .unwrap()
                    .to_string()
                    .contains("unresolved Cangjie native library")
            );
        }
    }

    #[tokio::test]
    async fn versioned_shared_library_inputs_require_a_valid_non_linking_build() {
        let (dir, compiler) = fixture();
        let cwd = dir.path();
        let library = cwd.join("libexample.so.2.1");
        fs::write(cwd.join("pkg/a.cj"), b"package build.leaf").unwrap();
        let options = ["-p", "pkg", "libexample.so.2.1", "--output-type=staticlib"];
        let prepare = || prepare_with_scan(&compiler, cwd, &options, &[], LEAF_SCAN);
        assert!(prepare().await.is_err());
        fs::write(&library, b"INPUT(other.so)").unwrap();
        assert!(prepare().await.is_err());
        fs::write(&library, b"\x7fELF\x02\x01\x01\0\0\0\0\0\0\0\0\0first").unwrap();
        let first = prepare().await.unwrap();
        assert!(first.inputs.contains_key(&library));
        fs::write(&library, b"\x7fELF\x02\x01\x01\0\0\0\0\0\0\0\0\0second").unwrap();
        assert_ne!(first.key, prepare().await.unwrap().key);
        for flags in [
            ["libexample.so.2", "--output-type=dylib"],
            ["libexample.so.2.1", "--compile-macro"],
            ["libexample.so.2.ld", "--output-type=staticlib"],
        ] {
            assert!(parse_arguments(&args(&["-p", "pkg", flags[0], flags[1]]), cwd).is_err());
        }
    }

    #[tokio::test]
    async fn cache_key_tracks_sources_transitive_interfaces_flags_and_link_inputs() {
        let (dir, compiler) = fixture();
        let cwd = dir.path();
        let options = [
            "-p",
            "pkg",
            "--output-type=staticlib",
            "--import-path",
            "import",
            "link.a",
        ];
        for (file, bytes) in [
            ("pkg/a.cj", b"source one".as_slice()),
            ("import/build.dep.cjo", b"direct dependency"),
            ("import/build.leaf.cjo", b"transitive dependency"),
            ("import/unrelated.cjo", b"unrelated"),
            ("link.a", b"!<arch>\n"),
        ] {
            fs::write(cwd.join(file), bytes).unwrap();
        }
        // Seed the scan cache with the driver descriptors for this fixture.
        let sdk = Sdk::new(&compiler, &parse(&options, cwd), cwd, &[]).unwrap();
        let fingerprint = compiler.fingerprint(&sdk, &[], &[], &[]).unwrap();
        for (path, scan) in [
            ("import/build.dep.cjo", DEP_SCAN),
            ("import/build.leaf.cjo", LEAF_SCAN),
        ] {
            compiler.scans.lock().unwrap().insert(
                (fingerprint.clone(), digest_file(&cwd.join(path)).unwrap()),
                package_scan(scan.as_bytes()).unwrap(),
            );
        }
        let original = prepared_key(&compiler, cwd, &options).await;
        fs::write(cwd.join("import/unrelated.cjo"), b"edited unrelated").unwrap();
        assert_eq!(original, prepared_key(&compiler, cwd, &options).await);
        fs::write(cwd.join("pkg/a.cj"), b"edited source").unwrap();
        let edited = prepared_key(&compiler, cwd, &options).await;
        assert_ne!(original, edited);
        let optimized = prepared_key(&compiler, cwd, &[&options[..], &["-O2"]].concat()).await;
        assert_ne!(optimized, edited);

        let leaf = cwd.join("import/build.leaf.cjo");
        fs::write(&leaf, b"edited leaf").unwrap();
        compiler.scans.lock().unwrap().insert(
            (fingerprint, digest_file(&leaf).unwrap()),
            package_scan(LEAF_SCAN.as_bytes()).unwrap(),
        );
        let transitive = prepared_key(&compiler, cwd, &options).await;
        assert_ne!(transitive, edited);
        fs::write(cwd.join("link.a"), b"!<arch>\ncontent").unwrap();
        assert_ne!(transitive, prepared_key(&compiler, cwd, &options).await);
    }

    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    #[tokio::test]
    async fn cache_key_tracks_the_loaded_macro_binary() {
        use std::io::Write;

        let (dir, compiler) = fixture();
        let cwd = dir.path();
        let options = [
            "-p",
            "pkg",
            "--output-type=staticlib",
            "--import-path=import",
        ];
        fs::write(cwd.join("pkg/a.cj"), b"macro user").unwrap();
        let cjo = cwd.join("import/build.dep.cjo");
        fs::write(&cjo, b"macro interface").unwrap();
        let library = cwd.join("import/lib-macro_build.dep.so");
        // The test executable supplies a host ELF dynamic table without a
        // build-time fixture compiler or platform-specific binary blob.
        fs::copy(env::current_exe().unwrap(), &library).unwrap();

        let sdk = Sdk::new(&compiler, &parse(&options, cwd), cwd, &[]).unwrap();
        let fingerprint = compiler.fingerprint(&sdk, &[], &[], &[]).unwrap();
        let mut descriptor = package_scan(DEP_SCAN.as_bytes()).unwrap();
        descriptor.is_macro = true;
        descriptor.dependencies.clear();
        compiler
            .scans
            .lock()
            .unwrap()
            .insert((fingerprint, digest_file(&cjo).unwrap()), descriptor);
        let original = prepared_key(&compiler, cwd, &options).await;
        fs::OpenOptions::new()
            .append(true)
            .open(library)
            .unwrap()
            .write_all(b"changed macro")
            .unwrap();
        assert_ne!(original, prepared_key(&compiler, cwd, &options).await);
    }

    #[test]
    fn retains_debug_paths_unless_trimpath_covers_them() {
        let dir = tempfile::tempdir().unwrap();
        let cwd = dir.path();
        let plain = parse(&["-p", "pkg", "--output-type=staticlib"], cwd);
        assert_eq!(
            plain.key_path(&cwd.join("pkg/a.cj"), cwd),
            Path::new("pkg/a.cj")
        );
        let debug = parse(&["-p", "pkg", "--output-type=staticlib", "-g"], cwd);
        assert_eq!(
            debug.key_path(&cwd.join("pkg/a.cj"), cwd),
            cwd.join("pkg/a.cj")
        );
        let mapped = parse(
            &[
                "-p",
                "pkg",
                "--output-type=staticlib",
                "-g",
                "--trimpath",
                cwd.to_str().unwrap(),
            ],
            cwd,
        );
        assert_eq!(
            mapped.key_path(&cwd.join("pkg/a.cj"), cwd),
            Path::new("pkg/a.cj")
        );
        assert_eq!(mapped.key_path(cwd, cwd), Path::new(""));
    }

    #[tokio::test]
    async fn archive_restores_all_outputs_and_checks_every_entry_before_publishing() {
        let (dir, _) = fixture();
        let cwd = dir.path();
        let args = parse(&["-p", "pkg", "--output-type=staticlib"], cwd);
        let files = args
            .output_files(
                &package_scan(ROOT_SCAN.as_bytes()).unwrap(),
                &linux_target(),
                cwd,
            )
            .unwrap();
        let pool = tokio::runtime::Handle::current();
        for file in &files {
            fs::write(&file.path, file.key.as_bytes()).unwrap();
        }
        let archive = CacheWrite::from_objects(files.clone(), &pool)
            .await
            .unwrap()
            .finish()
            .unwrap();
        for file in &files {
            fs::remove_file(&file.path).unwrap();
        }
        CacheRead::from(Cursor::new(archive))
            .unwrap()
            .extract_staged_objects(files.clone(), &pool)
            .await
            .unwrap();
        for file in &files {
            assert_eq!(fs::read(&file.path).unwrap(), file.key.as_bytes());
        }

        let incomplete = CacheWrite::from_objects(vec![files[0].clone()], &pool)
            .await
            .unwrap()
            .finish()
            .unwrap();
        fs::write(&files[0].path, b"existing product").unwrap();
        let error = CacheRead::from(Cursor::new(incomplete))
            .unwrap()
            .extract_staged_objects(files.clone(), &pool)
            .await
            .unwrap_err();
        assert!(error.is::<DecompressionFailure>());
        assert_eq!(fs::read(&files[0].path).unwrap(), b"existing product");
        assert_eq!(fs::read(&files[1].path).unwrap(), b"interface");
    }

    #[tokio::test]
    async fn pgo_instr_use_hashes_profile_content_and_rejects_invalid_or_gen() {
        let (dir, compiler) = fixture();
        let cwd = dir.path();
        fs::write(cwd.join("pkg/a.cj"), b"package build.leaf").unwrap();
        let profile = cwd.join("profile.profdata");
        fs::write(&profile, b"profdata-v1").unwrap();

        let base = ["-p", "pkg", "--output-type=staticlib"];
        let no_pgo = prepare_with_scan(&compiler, cwd, &base, &[], LEAF_SCAN)
            .await
            .unwrap();

        let mut pgo_keys = BTreeSet::new();
        for flags in [
            vec!["--pgo-instr-use=profile.profdata"],
            vec!["--pgo-instr-use", "profile.profdata"],
            vec!["--pgo-use=profile.profdata"],
            vec!["--pgo-use", "profile.profdata"],
        ] {
            let options = [&base[..], &flags].concat();
            let prepared = prepare_with_scan(&compiler, cwd, &options, &[], LEAF_SCAN)
                .await
                .unwrap();
            assert!(prepared.inputs.contains_key(&profile));
            pgo_keys.insert(prepared.key);
        }
        assert_eq!(pgo_keys.len(), 1);
        let pgo_v1_key = pgo_keys.into_iter().next().unwrap();
        assert_ne!(no_pgo.key, pgo_v1_key);

        // Relocated identical profile content shares the same cjnative cache key.
        let moved = cwd.join("relocated/copied.profdata");
        fs::create_dir_all(moved.parent().unwrap()).unwrap();
        fs::write(&moved, b"profdata-v1").unwrap();
        let moved_key = prepare_with_scan(
            &compiler,
            cwd,
            &[
                "-p",
                "pkg",
                "--output-type=staticlib",
                &format!("--pgo-instr-use={}", moved.display()),
            ],
            &[],
            LEAF_SCAN,
        )
        .await
        .unwrap()
        .key;
        assert_eq!(moved_key, pgo_v1_key);

        // Modifying profile content invalidates both mid-compile checks and cache keys.
        let before_edit = prepare_with_scan(
            &compiler,
            cwd,
            &[
                "-p",
                "pkg",
                "--output-type=staticlib",
                "--pgo-instr-use=profile.profdata",
            ],
            &[],
            LEAF_SCAN,
        )
        .await
        .unwrap();
        fs::write(&profile, b"profdata-v2-changed").unwrap();
        assert!(!inputs_unchanged(
            &before_edit.inputs,
            &before_edit.missing_inputs
        ));
        let pgo_v2_key = prepare_with_scan(
            &compiler,
            cwd,
            &[
                "-p",
                "pkg",
                "--output-type=staticlib",
                "--pgo-instr-use=profile.profdata",
            ],
            &[],
            LEAF_SCAN,
        )
        .await
        .unwrap()
        .key;
        assert_ne!(pgo_v1_key, pgo_v2_key);

        #[cfg(unix)]
        {
            let link = cwd.join("linked.profdata");
            std::os::unix::fs::symlink("profile.profdata", &link).unwrap();
            let linked = prepare_with_scan(
                &compiler,
                cwd,
                &[
                    "-p",
                    "pkg",
                    "--output-type=staticlib",
                    "--pgo-instr-use=linked.profdata",
                ],
                &[],
                LEAF_SCAN,
            )
            .await
            .unwrap();
            assert_eq!(linked.key, pgo_v2_key);
            fs::write(&profile, b"profdata-v3-via-link").unwrap();
            assert!(!inputs_unchanged(&linked.inputs, &linked.missing_inputs));
        }

        // Missing file or directory fails closed with a dedicated stat reason.
        let dir_profile = cwd.join("dir.profdata");
        fs::create_dir(&dir_profile).unwrap();
        for bad in ["missing.profdata", "dir.profdata"] {
            let result = compiler
                .prepare_arguments(
                    &args(&[
                        "-p",
                        "pkg",
                        "--output-type=staticlib",
                        &format!("--pgo-instr-use={bad}"),
                    ]),
                    cwd,
                    &[],
                    &new_creator(),
                    &tokio::runtime::Handle::current(),
                )
                .await;
            assert!(
                matches!(
                    result,
                    CompilerArguments::CannotCache("Cangjie missing PGO profile", None)
                ),
                "{bad}"
            );
        }

        // Generation flags, invalid extensions, missing values, and repeats stay non-cacheable.
        for bad_args in [
            vec!["--pgo-instr-gen"],
            vec!["--pgo-instr-gen=out.profraw"],
            vec!["--pgo-gen"],
            vec!["--pgo-gen=out.profraw"],
            vec!["--fprofile-generate"],
            vec!["--fprofile-generate=out.profraw"],
            vec!["--pgo-instr-use=profile.profdata", "--pgo-instr-gen"],
            vec!["--pgo-instr-use=profile.profraw"],
            vec!["--pgo-instr-use=profile.txt"],
            vec!["--pgo-instr-use="],
            vec!["--pgo-instr-use"],
            vec!["--pgo-instr-use", ""],
            vec![
                "--pgo-instr-use=profile.profdata",
                "--pgo-use=profile.profdata",
            ],
        ] {
            let options = [&base[..], &bad_args].concat();
            assert!(
                parse_arguments(&args(&options), cwd).is_err(),
                "{bad_args:?}"
            );
        }
    }

    #[test]
    fn recognizes_cross_target_triples_and_module_layouts() {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path();
        for tuple in [
            "linux_x86_64_cjnative",
            "linux_aarch64_cjnative",
            "linux_ohos_aarch64_cjnative",
            "linux_ohos_x86_64_cjnative",
            "linux_ohos_arm_cjnative",
            "linux_android_aarch64_cjnative",
            "linux_android_x86_64_cjnative",
            "linux_android23_arm_cjnative",
            "darwin_aarch64_cjnative",
            "darwin_x86_64_cjnative",
            "ios_aarch64_cjnative",
            "ios_simulator_aarch64_cjnative",
            "ios_simulator_x86_64_cjnative",
            "windows_x86_64_cjnative",
            "windows_aarch64_cjnative",
            "wasm32_wasi_cjnative",
            "wasm32_wasip2_cjnative",
            "wasm32_wasip3_cjnative",
            "wasm32_js_cjnative",
        ] {
            fs::create_dir_all(home.join("modules").join(tuple)).unwrap();
        }
        for (triple, expected_os, expected_arch, expected_tuple) in [
            (
                "x86_64-unknown-linux-gnu",
                "linux",
                "x86_64",
                "linux_x86_64_cjnative",
            ),
            (
                "x86_64-linux-gnu",
                "linux",
                "x86_64",
                "linux_x86_64_cjnative",
            ),
            (
                "aarch64-unknown-linux-gnu",
                "linux",
                "aarch64",
                "linux_aarch64_cjnative",
            ),
            (
                "arm64-linux-gnu",
                "linux",
                "aarch64",
                "linux_aarch64_cjnative",
            ),
            (
                "aarch64-apple-darwin",
                "darwin",
                "aarch64",
                "darwin_aarch64_cjnative",
            ),
            (
                "arm64-apple-darwin",
                "darwin",
                "aarch64",
                "darwin_aarch64_cjnative",
            ),
            (
                "x86_64-apple-darwin",
                "darwin",
                "x86_64",
                "darwin_x86_64_cjnative",
            ),
            ("arm64-apple-ios", "ios", "aarch64", "ios_aarch64_cjnative"),
            (
                "arm64-apple-ios17.5",
                "ios",
                "aarch64",
                "ios_aarch64_cjnative",
            ),
            (
                "aarch64-apple-ios-simulator",
                "ios",
                "aarch64",
                "ios_simulator_aarch64_cjnative",
            ),
            (
                "arm64-apple-ios17.5-simulator",
                "ios",
                "aarch64",
                "ios_simulator_aarch64_cjnative",
            ),
            (
                "x86_64-apple-ios-simulator",
                "ios",
                "x86_64",
                "ios_simulator_x86_64_cjnative",
            ),
            (
                "x86_64-w64-mingw32",
                "windows",
                "x86_64",
                "windows_x86_64_cjnative",
            ),
            (
                "x86_64-windows-gnu",
                "windows",
                "x86_64",
                "windows_x86_64_cjnative",
            ),
            (
                "aarch64-windows-gnu",
                "windows",
                "aarch64",
                "windows_aarch64_cjnative",
            ),
            ("wasm32-wasi", "wasi", "wasm32", "wasm32_wasi_cjnative"),
            (
                "wasm32-unknown-wasi",
                "wasi",
                "wasm32",
                "wasm32_wasi_cjnative",
            ),
            ("wasm32-wasip1", "wasi", "wasm32", "wasm32_wasi_cjnative"),
            (
                "wasm32-unknown-wasip1",
                "wasi",
                "wasm32",
                "wasm32_wasi_cjnative",
            ),
            (
                "wasm32-wasip2",
                "wasip2",
                "wasm32",
                "wasm32_wasip2_cjnative",
            ),
            (
                "wasm32-unknown-wasip2",
                "wasip2",
                "wasm32",
                "wasm32_wasip2_cjnative",
            ),
            (
                "wasm32-wasip3",
                "wasip3",
                "wasm32",
                "wasm32_wasip3_cjnative",
            ),
            (
                "wasm32-unknown-wasip3",
                "wasip3",
                "wasm32",
                "wasm32_wasip3_cjnative",
            ),
            ("wasm32-js", "js", "wasm32", "wasm32_js_cjnative"),
            ("wasm32-unknown-js", "js", "wasm32", "wasm32_js_cjnative"),
            (
                "aarch64-linux-android",
                "linux",
                "aarch64",
                "linux_android_aarch64_cjnative",
            ),
            (
                "aarch64-linux-android31",
                "linux",
                "aarch64",
                "linux_android_aarch64_cjnative",
            ),
            (
                "aarch64-unknown-linux-android31",
                "linux",
                "aarch64",
                "linux_android_aarch64_cjnative",
            ),
            (
                "x86_64-linux-android31",
                "linux",
                "x86_64",
                "linux_android_x86_64_cjnative",
            ),
            (
                "arm-linux-android",
                "linux",
                "arm",
                "linux_android23_arm_cjnative",
            ),
            (
                "arm-linux-android23",
                "linux",
                "arm",
                "linux_android23_arm_cjnative",
            ),
            (
                "aarch64-linux-ohos",
                "linux",
                "aarch64",
                "linux_ohos_aarch64_cjnative",
            ),
            (
                "x86_64-linux-ohos",
                "linux",
                "x86_64",
                "linux_ohos_x86_64_cjnative",
            ),
            ("arm-linux-ohos", "linux", "arm", "linux_ohos_arm_cjnative"),
        ] {
            let target = Target::new(triple, home).unwrap_or_else(|e| panic!("{triple}: {e}"));
            assert_eq!(target.os, expected_os, "{triple}");
            assert_eq!(target.arch, expected_arch, "{triple}");
            assert_eq!(target.tuple, expected_tuple, "{triple}");
        }

        // Legacy macOS and API-versioned Android module directory names also resolve.
        let legacy = tempfile::tempdir().unwrap();
        for tuple in ["macos_aarch64_cjnative", "linux_android31_aarch64_cjnative"] {
            fs::create_dir_all(legacy.path().join("modules").join(tuple)).unwrap();
        }
        assert_eq!(
            Target::new("aarch64-apple-darwin", legacy.path())
                .unwrap()
                .tuple,
            "macos_aarch64_cjnative"
        );
        assert_eq!(
            Target::new("aarch64-linux-android31", legacy.path())
                .unwrap()
                .tuple,
            "linux_android31_aarch64_cjnative"
        );

        for bad in [
            "riscv64-unknown-linux-gnu",
            "wasm32-unknown-emscripten",
            "wasm32-wasip4",
            "wasm32-foo-wasi",
            "aarch64-linux-android22",
            "aarch64-linux-androidabc",
            "arm64-apple-ios17.5.1",
            "x86_64-pc-windows-msvc",
            "x86_64-linux-mingw32",
            "bad",
        ] {
            assert!(Target::new(bad, home).is_err(), "{bad}");
        }
    }

    #[tokio::test]
    async fn cross_compilation_caches_non_linking_products_and_rejects_linking() {
        let (dir, compiler) = fixture();
        let cwd = dir.path();
        fs::write(cwd.join("pkg/a.cj"), b"package build.leaf").unwrap();
        for tuple in [
            "darwin_aarch64_cjnative",
            "windows_x86_64_cjnative",
            "wasm32_wasip2_cjnative",
            "wasm32_js_cjnative",
            "linux_aarch64_cjnative",
        ] {
            fs::create_dir_all(cwd.join("modules").join(tuple)).unwrap();
        }

        // Every non-linking product is cacheable across targets and keyed by target tuple.
        for product in ["staticlib", "obj", "chir", "bc"] {
            let output_type = format!("--output-type={product}");
            let mut keys = BTreeSet::new();
            for target in [
                None,
                Some("--target=aarch64-apple-darwin"),
                Some("--target=x86_64-w64-mingw32"),
                Some("--target=wasm32-unknown-wasip2"),
                Some("--target=wasm32-unknown-js"),
                Some("--target=aarch64-unknown-linux-gnu"),
            ] {
                let mut options = vec!["-p", "pkg", &output_type];
                if let Some(flag) = target {
                    options.push(flag);
                }
                let prepared = prepare_with_scan(&compiler, cwd, &options, &[], LEAF_SCAN)
                    .await
                    .unwrap_or_else(|e| panic!("{options:?}: {e}"));
                assert!(keys.insert(prepared.key), "{options:?}");
            }
        }

        // Target stdlib .cjo dependencies come from modules/<target.tuple>, not host modules.
        let host_core = cwd.join("modules/linux_x86_64_cjnative/std/std.core.cjo");
        let darwin_core = cwd.join("modules/darwin_aarch64_cjnative/std/std.core.cjo");
        for path in [&host_core, &darwin_core] {
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(path, b"core-v1").unwrap();
        }
        let std_scan = r#"{"package":"build.leaf","isMacro":false,"dependencies":[],"std-dependencies":[{"std.core":[]}],"product":true}"#;
        let core_scan = LEAF_SCAN.replace("build.leaf", "std.core");
        let darwin_opts = [
            "-p",
            "pkg",
            "--output-type=staticlib",
            "--target=aarch64-apple-darwin",
        ];
        let seed_core = |bytes: &[u8]| {
            fs::write(&darwin_core, bytes).unwrap();
            let creator = new_creator();
            let std_scan_owned = std_scan.to_owned();
            let core_scan_owned = core_scan.clone();
            next_command_calls(&creator, move |args| {
                assert!(args.iter().any(|arg| arg == "--scan-dependency"));
                Ok(MockChild::new(exit_status(0), &std_scan_owned, ""))
            });
            next_command_calls(&creator, move |args| {
                assert!(args.iter().any(|arg| arg == "--scan-dependency"));
                Ok(MockChild::new(exit_status(0), &core_scan_owned, ""))
            });
            creator
        };
        let creator1 = seed_core(b"darwin-core-v1");
        let first = Hasher {
            compiler: compiler.clone(),
            args: parse(&darwin_opts, cwd),
            prepared: None,
        }
        .prepare(&creator1, cwd, &[], &tokio::runtime::Handle::current())
        .await
        .unwrap();
        assert!(first.inputs.contains_key(&darwin_core));
        assert!(!first.inputs.contains_key(&host_core));

        // Editing host std.core does not invalidate the Darwin cross-compile key.
        fs::write(&host_core, b"host-core-edited").unwrap();
        let creator2 = new_creator();
        let std_scan_owned = std_scan.to_owned();
        next_command_calls(&creator2, move |_| {
            Ok(MockChild::new(exit_status(0), &std_scan_owned, ""))
        });
        let unchanged = Hasher {
            compiler: compiler.clone(),
            args: parse(&darwin_opts, cwd),
            prepared: None,
        }
        .prepare(&creator2, cwd, &[], &tokio::runtime::Handle::current())
        .await
        .unwrap();
        assert_eq!(first.key, unchanged.key);

        // Editing Darwin std.core invalidates the Darwin cross-compile key.
        let creator3 = seed_core(b"darwin-core-v2");
        let edited = Hasher {
            compiler: compiler.clone(),
            args: parse(&darwin_opts, cwd),
            prepared: None,
        }
        .prepare(&creator3, cwd, &[], &tokio::runtime::Handle::current())
        .await
        .unwrap();
        assert_ne!(first.key, edited.key);

        // Cross-compiled linking products fail with dedicated clear stat reasons.
        let toolchain = cwd.join("cross-bin");
        fs::create_dir(&toolchain).unwrap();
        for options in [
            vec![
                "-p",
                "pkg",
                "--output-type=dylib",
                "--target=aarch64-apple-darwin",
            ],
            vec![
                "-p",
                "pkg",
                "--output-type=dylib",
                "--target=aarch64-apple-darwin",
                "-Bcross-bin",
            ],
            vec![
                "-p",
                "pkg",
                "--compile-macro",
                "--target=wasm32-unknown-wasip2",
            ],
        ] {
            let result = compiler
                .prepare_arguments(
                    &args(&options),
                    cwd,
                    &[],
                    &new_creator(),
                    &tokio::runtime::Handle::current(),
                )
                .await;
            assert!(
                matches!(
                    result,
                    CompilerArguments::CannotCache("Cangjie cross-compilation linking", None)
                ),
                "{options:?}"
            );
        }

        // Cross-compiled executables keep executable linking rejection.
        let exe_result = compiler
            .prepare_arguments(
                &args(&["-p", "pkg", "--target=aarch64-apple-darwin"]),
                cwd,
                &[],
                &new_creator(),
                &tokio::runtime::Handle::current(),
            )
            .await;
        assert!(matches!(
            exe_result,
            CompilerArguments::CannotCache("Cangjie executable linking", None)
        ));

        // Distinct error buckets for missing target modules vs unsupported targets vs native LTO.
        let missing_modules = compiler
            .prepare_arguments(
                &args(&[
                    "-p",
                    "pkg",
                    "--output-type=staticlib",
                    "--target=x86_64-apple-darwin",
                ]),
                cwd,
                &[],
                &new_creator(),
                &tokio::runtime::Handle::current(),
            )
            .await;
        assert!(matches!(
            missing_modules,
            CompilerArguments::CannotCache("Cangjie missing target modules", None)
        ));

        // --freestanding succeeds even without target modules installed.
        prepare_with_scan(
            &compiler,
            cwd,
            &[
                "-p",
                "pkg",
                "--output-type=staticlib",
                "--freestanding",
                "--target=x86_64-apple-darwin",
            ],
            &[],
            LEAF_SCAN,
        )
        .await
        .unwrap();

        let unsupported_target = compiler
            .prepare_arguments(
                &args(&[
                    "-p",
                    "pkg",
                    "--output-type=staticlib",
                    "--target=riscv64-unknown-linux-gnu",
                ]),
                cwd,
                &[],
                &new_creator(),
                &tokio::runtime::Handle::current(),
            )
            .await;
        assert!(matches!(
            unsupported_target,
            CompilerArguments::CannotCache("Cangjie unsupported target", None)
        ));

        let darwin_native_lto = compiler
            .prepare_arguments(
                &args(&[
                    "-p",
                    "pkg",
                    "--output-type=staticlib",
                    "--lto=full",
                    "--lto-staticlib-format=native",
                    "--target=aarch64-apple-darwin",
                ]),
                cwd,
                &[],
                &new_creator(),
                &tokio::runtime::Handle::current(),
            )
            .await;
        assert!(matches!(
            darwin_native_lto,
            CompilerArguments::CannotCache("Cangjie cross-compilation native LTO", None)
        ));
    }

    #[tokio::test]
    async fn toolchain_dir_option_hashes_tools_for_non_linking_and_rejects_linking() {
        let (dir, compiler) = fixture();
        let cwd = dir.path();
        fs::write(cwd.join("pkg/a.cj"), b"package build.leaf").unwrap();
        fs::create_dir_all(cwd.join("modules/darwin_aarch64_cjnative")).unwrap();

        let tc1 = cwd.join("tc1");
        let tc2 = cwd.join("tc2");
        let path_bin = cwd.join("path-bin");
        for d in [&tc1, &tc2, &path_bin] {
            fs::create_dir_all(d).unwrap();
        }
        let write_exec = |path: &Path, body: &[u8]| {
            fs::write(path, body).unwrap();
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).unwrap();
            }
        };
        let ar_name = format!("ar{}", env::consts::EXE_SUFFIX);
        write_exec(&path_bin.join(&ar_name), b"host-ar");
        let env = vec![(OsString::from("PATH"), path_bin.as_os_str().to_owned())];

        // All -B / --toolchain spellings work for cross staticlib and share keys across identical relocated dirs.
        let mut keys = BTreeSet::new();
        for flags in [
            vec![format!("-B{}", tc1.display())],
            vec!["-B".to_owned(), tc1.display().to_string()],
            vec![format!("-B={}", tc1.display())],
            vec![format!("--toolchain={}", tc1.display())],
            vec!["--toolchain".to_owned(), tc1.display().to_string()],
            vec![format!("-B{}", tc2.display())],
        ] {
            let mut options = vec![
                "-p",
                "pkg",
                "--output-type=staticlib",
                "--target=aarch64-apple-darwin",
            ];
            let borrowed: Vec<&str> = flags.iter().map(String::as_str).collect();
            options.extend(borrowed);
            let prepared = prepare_with_scan(&compiler, cwd, &options, &env, LEAF_SCAN)
                .await
                .unwrap_or_else(|e| panic!("{options:?}: {e}"));
            keys.insert(prepared.key);
        }
        assert_eq!(keys.len(), 1);
        let empty_tc_key = keys.into_iter().next().unwrap();

        // Adding `ar` in -B changes the key even when PATH already has identical `ar` bytes,
        // because -B overrides bundled llvm-ar.
        write_exec(&tc1.join(&ar_name), b"host-ar");
        let with_ar_key = prepare_with_scan(
            &compiler,
            cwd,
            &[
                "-p",
                "pkg",
                "--output-type=staticlib",
                "--target=aarch64-apple-darwin",
                &format!("-B{}", tc1.display()),
            ],
            &env,
            LEAF_SCAN,
        )
        .await
        .unwrap()
        .key;
        assert_ne!(empty_tc_key, with_ar_key);

        // Editing the tool binary inside -B changes the key.
        write_exec(&tc1.join(&ar_name), b"override-ar-v2");
        let edited_ar_key = prepare_with_scan(
            &compiler,
            cwd,
            &[
                "-p",
                "pkg",
                "--output-type=staticlib",
                "--target=aarch64-apple-darwin",
                &format!("-B{}", tc1.display()),
            ],
            &env,
            LEAF_SCAN,
        )
        .await
        .unwrap()
        .key;
        assert_ne!(with_ar_key, edited_ar_key);

        // Missing or non-directory -B fails closed with a dedicated stat reason.
        let not_a_dir = cwd.join("not_a_dir");
        fs::write(&not_a_dir, b"file").unwrap();
        for bad in ["missing-tc", "not_a_dir"] {
            let result = compiler
                .prepare_arguments(
                    &args(&["-p", "pkg", "--output-type=staticlib", &format!("-B{bad}")]),
                    cwd,
                    &env,
                    &new_creator(),
                    &tokio::runtime::Handle::current(),
                )
                .await;
            assert!(
                matches!(
                    result,
                    CompilerArguments::CannotCache("Cangjie unsupported toolchain directory", None)
                ),
                "{bad}"
            );
        }

        // Native linking builds with -B stay non-cacheable.
        for product in ["--output-type=dylib", "--compile-macro"] {
            let result = compiler
                .prepare_arguments(
                    &args(&["-p", "pkg", product, &format!("-B{}", tc1.display())]),
                    cwd,
                    &env,
                    &new_creator(),
                    &tokio::runtime::Handle::current(),
                )
                .await;
            assert!(
                matches!(
                    result,
                    CompilerArguments::CannotCache("Cangjie external toolchain options", None)
                ),
                "{product}"
            );
        }

        // Missing values fail parsing.
        for bad in [
            vec!["-B"],
            vec!["-B="],
            vec!["-B", ""],
            vec!["--toolchain"],
            vec!["--toolchain="],
        ] {
            let options = [&["-p", "pkg", "--output-type=staticlib"][..], &bad].concat();
            assert!(parse_arguments(&args(&options), cwd).is_err(), "{bad:?}");
        }
    }

    #[tokio::test]
    async fn wasm_js_staticlib_tracks_exports_sidecar_and_rejects_providers_dir() {
        let (dir, compiler) = fixture();
        let cwd = dir.path();
        fs::create_dir_all(cwd.join("modules/wasm32_js_cjnative")).unwrap();
        fs::write(cwd.join("pkg/a.cj"), b"package build.leaf").unwrap();

        let options = [
            "-p",
            "pkg",
            "--output-type=staticlib",
            "--target=wasm32-unknown-js",
        ];
        let prepared = prepare_with_scan(&compiler, cwd, &options, &[], LEAF_SCAN)
            .await
            .unwrap();
        assert_eq!(
            prepared
                .outputs
                .iter()
                .map(|o| (o.key.as_str(), o.path.as_path(), o.optional))
                .collect::<Vec<_>>(),
            [
                ("product", cwd.join("libbuild.leaf.a").as_path(), false),
                (
                    "wasm-js-exports",
                    cwd.join("libbuild.leaf.a.wasm-js-exports").as_path(),
                    false
                ),
                ("interface", cwd.join("build.leaf.cjo").as_path(), false),
            ]
        );
        assert!(
            prepared
                .missing_inputs
                .contains(&cwd.join("libbuild.leaf.a.providers"))
        );

        let mut hasher = Hasher {
            compiler: compiler.clone(),
            args: parse(&options, cwd),
            prepared: Some(prepared),
        };
        let storage = crate::cache::disk::DiskCache::new(
            cwd.join("cache"),
            1024 * 1024,
            &tokio::runtime::Handle::current(),
            crate::config::PreprocessorCacheModeConfig::default(),
            crate::cache::CacheMode::ReadWrite,
            Vec::new(),
        );
        let result = hasher
            .generate_hash_key(
                &new_creator(),
                cwd.to_owned(),
                Vec::new(),
                false,
                &tokio::runtime::Handle::current(),
                false,
                Arc::new(storage),
                CacheControl::Default,
            )
            .await
            .unwrap();

        fs::write(cwd.join("libbuild.leaf.a"), b"!<arch>\n").unwrap();
        fs::write(
            cwd.join("libbuild.leaf.a.wasm-js-exports"),
            b"# cangjie-wasm-js-exports-v1\n",
        )
        .unwrap();
        fs::write(cwd.join("build.leaf.cjo"), b"interface").unwrap();
        let ok_output = std::process::Output {
            status: exit_status(0),
            stdout: Vec::new(),
            stderr: Vec::new(),
        };
        assert!(result.compilation.validate_local_outputs(&ok_output));

        // If a package produces a .providers/ directory, refuse to cache an incomplete bundle.
        fs::create_dir(cwd.join("libbuild.leaf.a.providers")).unwrap();
        assert!(!result.compilation.cache_inputs_unchanged());
        assert!(!result.compilation.validate_local_outputs(&ok_output));

        // Pre-existing .providers/ on disk must also block serving a cache hit so local cjc cleans it.
        let creator = new_creator();
        next_command_calls(&creator, |_| {
            Ok(MockChild::new(exit_status(0), LEAF_SCAN, ""))
        });
        let blocked = compiler
            .prepare_arguments(
                &args(&options),
                cwd,
                &[],
                &creator,
                &tokio::runtime::Handle::current(),
            )
            .await;
        assert!(matches!(
            blocked,
            CompilerArguments::CannotCache("Cangjie unsupported sidecar output", None)
        ));
    }

    #[tokio::test]
    async fn ignores_empty_arguments_without_dropping_missing_option_values() {
        let (dir, compiler) = fixture();
        let cwd = dir.path();
        fs::write(cwd.join("pkg/a.cj"), b"package build.leaf").unwrap();

        let clean = [
            "-p",
            "pkg",
            "--output-type=staticlib",
            "--lto=full",
            "-o",
            "out.bc",
        ];
        let with_empty = [
            "",
            "-p",
            "pkg",
            "--output-type=staticlib",
            "--lto=full",
            "",
            "-o",
            "out.bc",
            "",
        ];
        let parsed_clean = parse(&clean, cwd);
        let parsed_empty = parse(&with_empty, cwd);
        assert_eq!(parsed_clean.key_args, parsed_empty.key_args);
        assert_eq!(parsed_empty.command, args(&with_empty));

        let key_clean = prepare_with_scan(&compiler, cwd, &clean, &[], LEAF_SCAN)
            .await
            .unwrap()
            .key;
        let key_empty = prepare_with_scan(&compiler, cwd, &with_empty, &[], LEAF_SCAN)
            .await
            .unwrap()
            .key;
        assert_eq!(key_clean, key_empty);

        // Empty string as an option value or whitespace-only positional arg still fails.
        for bad in [
            vec!["-p", "pkg", "--output-type=staticlib", "-o", ""],
            vec!["-p", "pkg", "--output-type=staticlib", "--target", ""],
            vec![
                "-p",
                "pkg",
                "--output-type=staticlib",
                "--pgo-instr-use",
                "",
            ],
            vec!["-p", "pkg", "--output-type=staticlib", "-B", ""],
            vec!["-p", "pkg", "--output-type=staticlib", " "],
        ] {
            assert!(parse_arguments(&args(&bad), cwd).is_err(), "{bad:?}");
        }
    }

    #[tokio::test]
    async fn self_hosted_pgo_instr_use_invalidates_on_profile_content_change() {
        let (dir, mut compiler) = fixture();
        compiler.version = VERSION.replace("cjnative", "cjcj");
        let cwd = dir.path();
        fs::write(cwd.join("pkg/a.cj"), b"package build.leaf").unwrap();
        let profile = cwd.join("cjc-selfhost.profdata");
        fs::write(&profile, b"stage3-profile-v1").unwrap();

        let options = [
            "-p",
            "pkg",
            "--output-type=staticlib",
            "--pgo-instr-use=cjc-selfhost.profdata",
        ];
        let first = prepare_with_scan(&compiler, cwd, &options, &[], LEAF_SCAN)
            .await
            .unwrap();
        let repeat = prepare_with_scan(&compiler, cwd, &options, &[], LEAF_SCAN)
            .await
            .unwrap();
        assert_eq!(first.key, repeat.key);

        fs::write(&profile, b"stage3-profile-v2").unwrap();
        let second = prepare_with_scan(&compiler, cwd, &options, &[], LEAF_SCAN)
            .await
            .unwrap();
        assert_ne!(first.key, second.key);
    }

    #[tokio::test]
    async fn wasm_feature_flags_and_cross_prefixed_toolchain_tools_affect_keys() {
        let (dir, compiler) = fixture();
        let cwd = dir.path();
        fs::write(cwd.join("pkg/a.cj"), b"package build.leaf").unwrap();
        for tuple in ["wasm32_wasi_cjnative", "linux_aarch64_cjnative"] {
            fs::create_dir_all(cwd.join("modules").join(tuple)).unwrap();
        }

        // Wasm feature flags key distinctly, and --wasm-stack-switching is forwarded to scan.
        let base = [
            "-p",
            "pkg",
            "--output-type=staticlib",
            "--target=wasm32-unknown-wasi",
        ];
        let mut wasm_keys =
            BTreeSet::from([prepare_with_scan(&compiler, cwd, &base, &[], LEAF_SCAN)
                .await
                .unwrap()
                .key]);
        for (flag, in_scan) in [
            ("--wasm-threads", false),
            ("--wasm-async", false),
            ("--wasm-tail-call", false),
            ("--wasm-relaxed-simd", false),
            ("--wasm-jspi", false),
            ("--wasm-stack-switching", true),
            ("--wasm-wide-arithmetic", false),
            ("--wasm-fp16", false),
        ] {
            let options = [&base[..], &[flag]].concat();
            let parsed = parse(&options, cwd);
            assert_eq!(
                parsed.scan_args.iter().any(|arg| arg == flag),
                in_scan,
                "{flag}"
            );
            let key = prepare_with_scan(&compiler, cwd, &options, &[], LEAF_SCAN)
                .await
                .unwrap()
                .key;
            assert!(wasm_keys.insert(key), "{flag}");
        }
        assert!(
            parse_arguments(&args(&[&base[..], &["--wasm-threads=on"]].concat()), cwd).is_err()
        );

        // Bundled wasm-ld changes invalidate the fingerprint.
        let wasm_ld = cwd.join(format!(
            "third_party/llvm/bin/wasm-ld{}",
            env::consts::EXE_SUFFIX
        ));
        fs::create_dir_all(wasm_ld.parent().unwrap()).unwrap();
        fs::write(&wasm_ld, b"wasm-ld-v1").unwrap();
        let before_ld = prepare_with_scan(&compiler, cwd, &base, &[], LEAF_SCAN)
            .await
            .unwrap()
            .key;
        fs::write(&wasm_ld, b"wasm-ld-v2").unwrap();
        let after_ld = prepare_with_scan(&compiler, cwd, &base, &[], LEAF_SCAN)
            .await
            .unwrap()
            .key;
        assert_ne!(before_ld, after_ld);

        // Target-prefixed archiver in -B invalidates cross-Linux keys.
        let tc = cwd.join("aarch64-tc");
        fs::create_dir_all(&tc).unwrap();
        let cross_ar = tc.join(format!("aarch64-linux-gnu-ar{}", env::consts::EXE_SUFFIX));
        let write_exec = |path: &Path, body: &[u8]| {
            fs::write(path, body).unwrap();
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).unwrap();
            }
        };
        let linux_cross = [
            "-p",
            "pkg",
            "--output-type=staticlib",
            "--target=aarch64-unknown-linux-gnu",
            &format!("-B{}", tc.display()),
        ];
        write_exec(&cross_ar, b"aarch64-ar-v1");
        let first_cross = prepare_with_scan(&compiler, cwd, &linux_cross, &[], LEAF_SCAN)
            .await
            .unwrap()
            .key;
        write_exec(&cross_ar, b"aarch64-ar-v2");
        let second_cross = prepare_with_scan(&compiler, cwd, &linux_cross, &[], LEAF_SCAN)
            .await
            .unwrap()
            .key;
        assert_ne!(first_cross, second_cross);
    }

    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    #[tokio::test]
    async fn cross_compilation_falls_back_to_host_std_macro_modules() {
        let (dir, compiler) = fixture();
        let cwd = dir.path();
        fs::write(cwd.join("pkg/a.cj"), b"package build.leaf").unwrap();
        fs::create_dir_all(cwd.join("modules/darwin_aarch64_cjnative/std")).unwrap();
        fs::create_dir_all(cwd.join("modules/linux_x86_64_cjnative/std")).unwrap();

        let host_macro_cjo = cwd.join("modules/linux_x86_64_cjnative/std/std.deriving.cjo");
        fs::write(&host_macro_cjo, b"host-deriving-cjo").unwrap();
        let host_macro_so =
            cwd.join("runtime/lib/linux_x86_64_cjnative/libcangjie-std-deriving.so");
        fs::copy(env::current_exe().unwrap(), &host_macro_so).unwrap();

        let options = [
            "-p",
            "pkg",
            "--output-type=staticlib",
            "--target=aarch64-apple-darwin",
        ];
        let root_scan = r#"{"package":"build.leaf","isMacro":false,"dependencies":[],"std-dependencies":[{"std.deriving":[]}],"product":true}"#;
        let mut macro_desc = package_scan(LEAF_SCAN.as_bytes()).unwrap();
        macro_desc.package = "std.deriving".into();
        macro_desc.is_macro = true;

        let sdk = Sdk::new(&compiler, &parse(&options, cwd), cwd, &[]).unwrap();
        let fingerprint = compiler.fingerprint(&sdk, &[], &[], &[]).unwrap();
        compiler.scans.lock().unwrap().insert(
            (fingerprint, digest_file(&host_macro_cjo).unwrap()),
            macro_desc,
        );

        let prepared = prepare_with_scan(&compiler, cwd, &options, &[], root_scan)
            .await
            .unwrap();
        assert!(prepared.inputs.contains_key(&host_macro_cjo));
        assert!(prepared.inputs.contains_key(&host_macro_so));
    }

    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    #[tokio::test]
    async fn std_macro_dso_resolves_from_compiler_root_and_restricts_to_std_macro_packages() {
        use std::io::Write;

        let (dir, compiler) = fixture();
        let cwd = dir.path();
        fs::write(cwd.join("pkg/a.cj"), b"package build.leaf").unwrap();

        let alt_home = cwd.join("alt-home");
        fs::create_dir_all(alt_home.join("modules/linux_x86_64_cjnative/std")).unwrap();
        fs::create_dir_all(alt_home.join("modules/darwin_aarch64_cjnative/std")).unwrap();
        fs::create_dir_all(alt_home.join("runtime/lib/linux_x86_64_cjnative")).unwrap();

        let deriving_cjo = alt_home.join("modules/linux_x86_64_cjnative/std/std.deriving.cjo");
        fs::write(&deriving_cjo, b"deriving-cjo").unwrap();

        let compiler_dso = cwd.join("runtime/lib/linux_x86_64_cjnative/libcangjie-std-deriving.so");
        let home_dso =
            alt_home.join("runtime/lib/linux_x86_64_cjnative/libcangjie-std-deriving.so");
        fs::copy(env::current_exe().unwrap(), &compiler_dso).unwrap();
        fs::copy(env::current_exe().unwrap(), &home_dso).unwrap();
        fs::OpenOptions::new()
            .append(true)
            .open(&home_dso)
            .unwrap()
            .write_all(b"home-initial")
            .unwrap();

        let env = vec![(
            OsString::from("CANGJIE_HOME"),
            alt_home.as_os_str().to_owned(),
        )];
        let cross_options = [
            "-p",
            "pkg",
            "--output-type=staticlib",
            "--target=aarch64-apple-darwin",
        ];
        let native_options = ["-p", "pkg", "--output-type=staticlib"];
        let root_scan = r#"{"package":"build.leaf","isMacro":false,"dependencies":[],"std-dependencies":[{"std.deriving":[]}],"product":true}"#;
        let mut macro_desc = package_scan(LEAF_SCAN.as_bytes()).unwrap();
        macro_desc.package = "std.deriving".into();
        macro_desc.is_macro = true;

        for opts in [&cross_options[..], &native_options[..]] {
            let sdk = Sdk::new(&compiler, &parse(opts, cwd), cwd, &env).unwrap();
            let fp = compiler.fingerprint(&sdk, &[], &[], &[]).unwrap();
            compiler.scans.lock().unwrap().insert(
                (fp, digest_file(&deriving_cjo).unwrap()),
                macro_desc.clone(),
            );
        }

        // Cross-compile isolates target native_inputs from host runtime/lib, proving macro_library
        // resolves strictly from compiler_root/runtime/lib/<host.tuple>, not CANGJIE_HOME.
        let first = prepare_with_scan(&compiler, cwd, &cross_options, &env, root_scan)
            .await
            .unwrap();
        assert!(first.inputs.contains_key(&compiler_dso));
        assert!(!first.inputs.contains_key(&home_dso));

        fs::OpenOptions::new()
            .append(true)
            .open(&home_dso)
            .unwrap()
            .write_all(b"home-edited")
            .unwrap();
        let after_home_edit = prepare_with_scan(&compiler, cwd, &cross_options, &env, root_scan)
            .await
            .unwrap();
        assert_eq!(first.key, after_home_edit.key);

        let native_before = prepare_with_scan(&compiler, cwd, &native_options, &env, root_scan)
            .await
            .unwrap();
        assert!(native_before.inputs.contains_key(&compiler_dso));

        fs::OpenOptions::new()
            .append(true)
            .open(&compiler_dso)
            .unwrap()
            .write_all(b"compiler-edited")
            .unwrap();
        let after_compiler_edit =
            prepare_with_scan(&compiler, cwd, &cross_options, &env, root_scan)
                .await
                .unwrap();
        assert_ne!(first.key, after_compiler_edit.key);

        let native_after = prepare_with_scan(&compiler, cwd, &native_options, &env, root_scan)
            .await
            .unwrap();
        assert_ne!(native_before.key, native_after.key);

        // Non-std-macro `std.*` packages must use `lib-macro_<pkg>.so` on searchPath, not runtime/lib.
        let custom_cjo = cwd.join("import/std.custom.cjo");
        fs::write(&custom_cjo, b"custom-std-macro-cjo").unwrap();
        let wrong_runtime_so =
            cwd.join("runtime/lib/linux_x86_64_cjnative/libcangjie-std-custom.so");
        fs::copy(env::current_exe().unwrap(), &wrong_runtime_so).unwrap();
        let custom_opts = [
            "-p",
            "pkg",
            "--output-type=staticlib",
            "--target=aarch64-apple-darwin",
            "--import-path=import",
        ];
        let custom_root = r#"{"package":"build.leaf","isMacro":false,"dependencies":[{"package":"std.custom"}],"std-dependencies":[],"product":true}"#;
        let mut custom_desc = package_scan(LEAF_SCAN.as_bytes()).unwrap();
        custom_desc.package = "std.custom".into();
        custom_desc.is_macro = true;
        let sdk = Sdk::new(&compiler, &parse(&custom_opts, cwd), cwd, &env).unwrap();
        let fp = compiler.fingerprint(&sdk, &[], &[], &[]).unwrap();
        compiler
            .scans
            .lock()
            .unwrap()
            .insert((fp, digest_file(&custom_cjo).unwrap()), custom_desc.clone());
        // Without import/lib-macro_std.custom.so, must NOT resolve wrong_runtime_so.
        assert!(
            prepare_with_scan(&compiler, cwd, &custom_opts, &env, custom_root)
                .await
                .is_err()
        );
        let right_user_so = cwd.join("import/lib-macro_std.custom.so");
        fs::copy(env::current_exe().unwrap(), &right_user_so).unwrap();
        let resolved_custom = prepare_with_scan(&compiler, cwd, &custom_opts, &env, custom_root)
            .await
            .unwrap();
        assert!(resolved_custom.inputs.contains_key(&right_user_so));
        assert!(!resolved_custom.inputs.contains_key(&wrong_runtime_so));
    }

    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    #[tokio::test]
    async fn user_macro_dso_searches_import_paths_in_order_and_tracks_missing_higher_priority() {
        use std::io::Write;

        let (dir, compiler) = fixture();
        let cwd = dir.path();
        fs::write(cwd.join("pkg/a.cj"), b"package build.leaf").unwrap();
        fs::create_dir_all(cwd.join("dir1")).unwrap();
        fs::create_dir_all(cwd.join("dir2/foo")).unwrap();

        let cjo = cwd.join("dir2/foo.mac.cjo");
        fs::write(&cjo, b"foo-mac-cjo").unwrap();
        let dso_dir2 = cwd.join("dir2/lib-macro_foo.mac.so");
        fs::copy(env::current_exe().unwrap(), &dso_dir2).unwrap();

        let options = [
            "-p",
            "pkg",
            "--output-type=staticlib",
            "--import-path=dir1",
            "--import-path=dir2",
        ];
        let root_scan = r#"{"package":"build.leaf","isMacro":false,"dependencies":[{"package":"foo.mac"}],"std-dependencies":[],"product":true}"#;
        let mut mac_desc = package_scan(LEAF_SCAN.as_bytes()).unwrap();
        mac_desc.package = "foo.mac".into();
        mac_desc.is_macro = true;

        let sdk = Sdk::new(&compiler, &parse(&options, cwd), cwd, &[]).unwrap();
        let fp = compiler.fingerprint(&sdk, &[], &[], &[]).unwrap();
        compiler
            .scans
            .lock()
            .unwrap()
            .insert((fp, digest_file(&cjo).unwrap()), mac_desc);

        // When only dir2 has the DSO, dir1's higher-priority flat candidate is tracked as missing.
        let from_dir2 = prepare_with_scan(&compiler, cwd, &options, &[], root_scan)
            .await
            .unwrap();
        assert!(from_dir2.inputs.contains_key(&dso_dir2));
        let dso_dir1 = cwd.join("dir1/lib-macro_foo.mac.so");
        assert!(from_dir2.missing_inputs.contains(&dso_dir1));

        // Creating dir1/lib-macro_foo.mac.so invalidates the previous resolution and takes precedence.
        fs::copy(env::current_exe().unwrap(), &dso_dir1).unwrap();
        assert!(!inputs_unchanged(
            &from_dir2.inputs,
            &from_dir2.missing_inputs
        ));
        let from_dir1 = prepare_with_scan(&compiler, cwd, &options, &[], root_scan)
            .await
            .unwrap();
        assert!(from_dir1.inputs.contains_key(&dso_dir1));
        assert!(!from_dir1.inputs.contains_key(&dso_dir2));

        // Editing dir2's shadowed DSO does not change the key; editing dir1's active DSO does.
        fs::OpenOptions::new()
            .append(true)
            .open(&dso_dir2)
            .unwrap()
            .write_all(b"stale-dir2-edit")
            .unwrap();
        let after_dir2_edit = prepare_with_scan(&compiler, cwd, &options, &[], root_scan)
            .await
            .unwrap();
        assert_eq!(from_dir1.key, after_dir2_edit.key);

        fs::OpenOptions::new()
            .append(true)
            .open(&dso_dir1)
            .unwrap()
            .write_all(b"active-dir1-edit")
            .unwrap();
        let after_dir1_edit = prepare_with_scan(&compiler, cwd, &options, &[], root_scan)
            .await
            .unwrap();
        assert_ne!(from_dir1.key, after_dir1_edit.key);

        // Nested `<module>/lib-macro_<pkg>.so` in dir2 beats flat `lib-macro_<pkg>.so` in dir1.
        let nested_dir2 = cwd.join("dir2/foo/lib-macro_foo.mac.so");
        assert!(after_dir1_edit.missing_inputs.contains(&nested_dir2));
        fs::copy(env::current_exe().unwrap(), &nested_dir2).unwrap();
        assert!(!inputs_unchanged(
            &after_dir1_edit.inputs,
            &after_dir1_edit.missing_inputs
        ));
        let from_nested = prepare_with_scan(&compiler, cwd, &options, &[], root_scan)
            .await
            .unwrap();
        assert!(from_nested.inputs.contains_key(&nested_dir2));
        assert!(!from_nested.inputs.contains_key(&dso_dir1));
    }

    #[test]
    fn predicts_windows_object_extension_as_obj() {
        let (dir, _) = fixture();
        let cwd = dir.path();
        fs::create_dir_all(cwd.join("modules/windows_x86_64_cjnative")).unwrap();
        fs::create_dir_all(cwd.join("modules/darwin_aarch64_cjnative")).unwrap();
        fs::create_dir_all(cwd.join("modules/wasm32_wasip2_cjnative")).unwrap();
        let package = package_scan(ROOT_SCAN.as_bytes()).unwrap();
        let parsed = parse(&["-p", "pkg", "--output-type=obj"], cwd);

        let win = Target::new("x86_64-w64-mingw32", cwd).unwrap();
        let win_outputs = parsed
            .output_files(&package, &win, cwd)
            .unwrap()
            .into_iter()
            .map(|o| o.path.strip_prefix(cwd).unwrap().to_owned())
            .collect::<Vec<_>>();
        assert_eq!(
            win_outputs,
            [
                PathBuf::from("build.app.obj"),
                PathBuf::from("build.app.cjo")
            ]
        );

        for triple in [
            "x86_64-unknown-linux-gnu",
            "aarch64-apple-darwin",
            "wasm32-unknown-wasip2",
        ] {
            let target = Target::new(triple, cwd).unwrap();
            let outputs = parsed
                .output_files(&package, &target, cwd)
                .unwrap()
                .into_iter()
                .map(|o| o.path.strip_prefix(cwd).unwrap().to_owned())
                .collect::<Vec<_>>();
            assert_eq!(
                outputs,
                [PathBuf::from("build.app.o"), PathBuf::from("build.app.cjo")],
                "{triple}"
            );
        }
    }

    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    #[tokio::test]
    async fn cross_compilation_resolves_transitive_host_macro_subgraphs_and_isolates_freestanding()
    {
        let (dir, compiler) = fixture();
        let cwd = dir.path();
        fs::write(cwd.join("pkg/a.cj"), b"package build.leaf").unwrap();
        fs::create_dir_all(cwd.join("modules/darwin_aarch64_cjnative/std")).unwrap();
        fs::create_dir_all(cwd.join("modules/linux_x86_64_cjnative/std")).unwrap();
        fs::create_dir_all(cwd.join("user_macros")).unwrap();

        let target_core = cwd.join("modules/darwin_aarch64_cjnative/std/std.core.cjo");
        let host_deriving = cwd.join("modules/linux_x86_64_cjnative/std/std.deriving.cjo");
        let host_deriving_impl =
            cwd.join("modules/linux_x86_64_cjnative/std/std.deriving.impl.cjo");
        let host_ast = cwd.join("modules/linux_x86_64_cjnative/std/std.ast.cjo");
        let host_process = cwd.join("modules/linux_x86_64_cjnative/std/std.process.cjo");
        let user_mac = cwd.join("user_macros/user.mac.cjo");
        let user_helper = cwd.join("user_macros/user.helper.cjo");
        for (path, body) in [
            (&target_core, b"target-core".as_slice()),
            (&host_deriving, b"host-deriving"),
            (&host_deriving_impl, b"host-deriving-impl"),
            (&host_ast, b"host-ast"),
            (&host_process, b"host-process"),
            (&user_mac, b"user-mac"),
            (&user_helper, b"user-helper"),
        ] {
            fs::write(path, body).unwrap();
        }
        let host_deriving_so =
            cwd.join("runtime/lib/linux_x86_64_cjnative/libcangjie-std-deriving.so");
        let user_mac_so = cwd.join("user_macros/lib-macro_user.mac.so");
        fs::copy(env::current_exe().unwrap(), &host_deriving_so).unwrap();
        fs::copy(env::current_exe().unwrap(), &user_mac_so).unwrap();

        let options = [
            "-p",
            "pkg",
            "--output-type=staticlib",
            "--target=aarch64-apple-darwin",
            "--import-path=user_macros",
        ];
        let sdk = Sdk::new(&compiler, &parse(&options, cwd), cwd, &[]).unwrap();
        let fp = compiler.fingerprint(&sdk, &[], &[], &[]).unwrap();
        let insert_scan = |path: &Path, json: &str| {
            compiler.scans.lock().unwrap().insert(
                (fp.clone(), digest_file(path).unwrap()),
                package_scan(json.as_bytes()).unwrap(),
            );
        };
        insert_scan(
            &target_core,
            r#"{"package":"std.core","isMacro":false,"dependencies":[],"std-dependencies":[],"product":true}"#,
        );
        insert_scan(
            &host_deriving,
            r#"{"package":"std.deriving","isMacro":true,"dependencies":[],"std-dependencies":[{"std.deriving.impl":["std.ast"]}],"product":true}"#,
        );
        insert_scan(
            &host_deriving_impl,
            r#"{"package":"std.deriving.impl","isMacro":false,"dependencies":[],"std-dependencies":[{"std.ast":["std.core"]}],"product":true}"#,
        );
        insert_scan(
            &host_ast,
            r#"{"package":"std.ast","isMacro":false,"dependencies":[],"std-dependencies":[{"std.core":[]}],"product":true}"#,
        );
        insert_scan(
            &host_process,
            r#"{"package":"std.process","isMacro":false,"dependencies":[],"std-dependencies":[{"std.core":[]}],"product":true}"#,
        );
        insert_scan(
            &user_mac,
            r#"{"package":"user.mac","isMacro":true,"dependencies":[{"package":"user.helper"}],"std-dependencies":[{"std.process":[]}],"product":true}"#,
        );
        insert_scan(
            &user_helper,
            r#"{"package":"user.helper","isMacro":false,"dependencies":[],"std-dependencies":[{"std.ast":[]}],"product":true}"#,
        );

        // 1. Real cjc --scan-dependency expands std macro transitive deps into sorted root
        // std-dependencies (so std.ast appears before std.deriving).
        let deriving_root = r#"{"package":"build.leaf","isMacro":false,"dependencies":[],"std-dependencies":[{"std.ast":["std.core"]},{"std.core":[]},{"std.deriving":["std.ast","std.deriving.impl"]},{"std.deriving.impl":["std.ast","std.core"]}],"product":true}"#;
        let prepared = prepare_with_scan(&compiler, cwd, &options, &[], deriving_root)
            .await
            .unwrap();
        for path in [
            &host_deriving,
            &host_deriving_impl,
            &host_ast,
            &target_core,
            &host_deriving_so,
        ] {
            assert!(prepared.inputs.contains_key(path), "{}", path.display());
        }

        // 2. user.mac -> user.helper -> std.ast and user.mac -> std.process resolve via host fallback.
        let user_root = r#"{"package":"build.leaf","isMacro":false,"dependencies":[{"package":"user.mac"}],"std-dependencies":[],"product":true}"#;
        let user_prepared = prepare_with_scan(&compiler, cwd, &options, &[], user_root)
            .await
            .unwrap();
        for path in [
            &user_mac,
            &user_helper,
            &host_ast,
            &host_process,
            &target_core,
            &user_mac_so,
        ] {
            assert!(
                user_prepared.inputs.contains_key(path),
                "{}",
                path.display()
            );
        }

        // 3. Host-only std packages not reachable from a std macro must NOT fall back to host modules.
        let direct_ast_root = r#"{"package":"build.leaf","isMacro":false,"dependencies":[],"std-dependencies":[{"std.ast":["std.core"]},{"std.core":[]}],"product":true}"#;
        assert!(
            prepare_with_scan(&compiler, cwd, &options, &[], direct_ast_root)
                .await
                .is_err()
        );
        let unreachable_process_root = r#"{"package":"build.leaf","isMacro":false,"dependencies":[],"std-dependencies":[{"std.ast":["std.core"]},{"std.core":[]},{"std.deriving":["std.ast","std.deriving.impl"]},{"std.deriving.impl":["std.ast","std.core"]},{"std.process":["std.core"]}],"product":true}"#;
        assert!(
            prepare_with_scan(&compiler, cwd, &options, &[], unreachable_process_root)
                .await
                .is_err()
        );

        // 4. --freestanding omits modules/<target> and disables host fallback.
        let freestanding_opts = [
            "-p",
            "pkg",
            "--output-type=staticlib",
            "--freestanding",
            "--target=aarch64-apple-darwin",
        ];
        let freestanding_core = r#"{"package":"build.leaf","isMacro":false,"dependencies":[],"std-dependencies":[{"std.core":[]}],"product":true}"#;
        assert!(
            prepare_with_scan(&compiler, cwd, &freestanding_opts, &[], freestanding_core)
                .await
                .is_err()
        );
        assert!(
            prepare_with_scan(&compiler, cwd, &freestanding_opts, &[], deriving_root)
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn macho_suffixed_llvm_ar_and_compiler_root_llvm_fallback_affect_keys() {
        let (dir, compiler) = fixture();
        let cwd = dir.path();
        fs::write(cwd.join("pkg/a.cj"), b"package build.leaf").unwrap();
        fs::create_dir_all(cwd.join("modules/darwin_aarch64_cjnative")).unwrap();

        let write_exec = |path: &Path, body: &[u8]| {
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(path, body).unwrap();
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).unwrap();
            }
        };

        // 1. MachO cross-compilation from Linux fingerprints suffixed `llvm-ar-19` on PATH.
        let path_bin = cwd.join("path-bin");
        let suffixed_ar = path_bin.join(format!("llvm-ar-19{}", env::consts::EXE_SUFFIX));
        write_exec(&suffixed_ar, b"llvm-ar-19-v1");
        let env = vec![(OsString::from("PATH"), path_bin.as_os_str().to_owned())];
        let darwin_opts = [
            "-p",
            "pkg",
            "--output-type=staticlib",
            "--target=aarch64-apple-darwin",
        ];
        let first_ar = prepare_with_scan(&compiler, cwd, &darwin_opts, &env, LEAF_SCAN)
            .await
            .unwrap()
            .key;
        write_exec(&suffixed_ar, b"llvm-ar-19-v2");
        let second_ar = prepare_with_scan(&compiler, cwd, &darwin_opts, &env, LEAF_SCAN)
            .await
            .unwrap()
            .key;
        assert_ne!(first_ar, second_ar);

        // 2. When CANGJIE_HOME != compiler_root, fallback tools in compiler_root/third_party/llvm are hashed.
        let alt_home = cwd.join("alt-home");
        fs::create_dir_all(alt_home.join("modules/linux_x86_64_cjnative")).unwrap();
        let compiler_opt = cwd.join(format!(
            "third_party/llvm/bin/opt{}",
            env::consts::EXE_SUFFIX
        ));
        write_exec(&compiler_opt, b"compiler-opt-v1");
        let alt_env = vec![(
            OsString::from("CANGJIE_HOME"),
            alt_home.as_os_str().to_owned(),
        )];
        let native_opts = ["-p", "pkg", "--output-type=staticlib"];
        let first_opt = prepare_with_scan(&compiler, cwd, &native_opts, &alt_env, LEAF_SCAN)
            .await
            .unwrap()
            .key;
        write_exec(&compiler_opt, b"compiler-opt-v2");
        let second_opt = prepare_with_scan(&compiler, cwd, &native_opts, &alt_env, LEAF_SCAN)
            .await
            .unwrap()
            .key;
        assert_ne!(first_opt, second_opt);
    }
}
