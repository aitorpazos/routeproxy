# RouteProxy Windows service

`routeproxy.exe` is the interactive CLI. `routeproxy-service.exe` is a separate native Windows Service Control Manager (SCM) executable; it embeds the same engine, not a subprocess. Build both from the repository root:

```sh
export CARGO_TARGET_X86_64_PC_WINDOWS_GNU_LINKER="$PWD/packaging/windows/mingw-linker.sh"
export CC_x86_64_pc_windows_gnu=x86_64-w64-mingw32-gcc
export AR_x86_64_pc_windows_gnu=x86_64-w64-mingw32-ar
cargo build --locked --release --target x86_64-pc-windows-gnu -p routeproxy -p winservice
```

This cross build assumes the x86-64 GNU Rust target and MinGW are provisioned. The wrapper suppresses MinGW's implicit exports for Iroh 1.7.0's unused companion DLL (the automatic export table can exceed the PE ordinal limit). It does not change the link of either RouteProxy executable. Native x64 Windows can instead use Rust's Windows MSVC target and a separately provisioned MSVC toolchain. Check native imports on the built executables before distribution; do not bundle Wine DLLs, development tools, or runtimes without confirmed redistribution rights. A CI checkout with the assembled workspace lockfile is required for `--locked`.

## Install and operate

Use an elevated 64-bit Windows PowerShell session and a local, trusted build. Validate your profile first. Choose loopback listeners and unprivileged ports unless the profile explicitly requires a different configuration.

```powershell
.\routeproxy.exe check --config .\profile.toml
.\Install-RouteProxyService.ps1 -Binary .\routeproxy-service.exe -Profile .\profile.toml -Start
Get-Service RouteProxy
```

Omit `-Start` to register for automatic startup without immediately starting it. No Windows proxy, DNS, or firewall settings are changed. The service runs as LocalService with a dedicated service SID, not LocalSystem. Administrators control the executable and profile in `%ProgramFiles%\RouteProxy`; the service SID gets read/execute there and Modify only inside `data`. Keep installed files on a local NTFS volume. Verify the ACL with `icacls` before using a profile with privileged routes or credentials.

To update policy, replace `profile.toml` atomically in that directory (stage the file there so the directory ACL applies), then run `sc.exe control RouteProxy 128`. Reload is asynchronous: the service also checks for changed content every five seconds and refreshes unchanged profiles with configured PAC sources periodically. A failed validation retains the prior snapshot. Changing listener addresses or peer configuration requires a service restart. SCM does not recreate or reset the data directory on restart.

`data\service-status.txt` is a best-effort, redacted last-event marker, not a log history. For startup failures also check `sc.exe query RouteProxy` and the Windows System event log. Service-specific exit codes: 1 status publication failure; 2 service arguments invalid; 3 runtime initialization failed; 4 profile read or engine startup failed; 5 startup timed out; 6 shutdown timed out. Use an interactive run with a separate data directory and non-conflicting listener ports for further debugging.

```powershell
.\Remove-RouteProxyService.ps1 -Confirm:$false
```

Removal waits for STOPPED and unregisters the SCM entry, but does not delete the executable, configuration, or peer identity. Installation refuses to overwrite an existing target directory; if a previous install failed or was removed, inspect the SCM state, back up and protect the data, and deliberately move the retained directory before a fresh install. Do not copy identity material out to an unprotected location.

## Verification

- Cross-build both packages above. Then smoke-test `routeproxy.exe --version`, `check --config <local test profile>`, and `explain --config <local test profile> <host>` under Wine if it supports the executable's Windows APIs. A Wine smoke test is not a native SCM test.
- When the engine crate is unavailable, copy `crates/winservice` and `packaging/windows/tests/engine` into sibling `winservice/` and `engine/` directories outside the real workspace. Run `cargo test --manifest-path winservice/Cargo.toml` and `cargo build --manifest-path winservice/Cargo.toml --target x86_64-pc-windows-gnu --all-targets` with the MinGW environment above. The isolated engine double always refuses to start: this verifies wiring and contracts only and must never be shipped.
- On a disposable native Windows host, install with a controlled loopback origin and resolver. Verify the LocalService account, service SID and ACLs. Exercise the proxy and DNS listeners, atomically install a valid modified profile and observe the new route, then supply an invalid profile and verify the last good route still works. Stop while a request is active and verify the service reports STOPPED and releases listeners. If using a paired test peer, record its public ID before stop and after restart and verify it is unchanged. Remove the service and verify its SCM entry is gone while the data directory remains.
