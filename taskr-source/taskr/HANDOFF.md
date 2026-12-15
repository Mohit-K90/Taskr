# Taskr - handoff notes

Rust + egui/eframe (glow) + sysinfo. Windows task manager replacement with a "Bloat Hunter".

## Layout
- src/main.rs  - sampling (refresh), bloat detection (detect), UI (procs_tab / perf_tab / bloat_tab), actions (apply)
- src/known.rs - KNOWN bloat table (exe, label, why, service, Risk) + CRITICAL never-touch list. Easiest place to extend.
- src/os.rs    - Win32: trim RAM (EmptyWorkingSet), suspend/resume (Nt*), priority, admin check, relaunch-as-admin, service stop/disable via `sc`.

## Done
Process table (virtualised, sortable, filter, group-by-name, disk R/W, age, path), end task / end tree / trim RAM /
suspend / resume / priority / open location / copy path, Del key, critical-process protection, admin indicator + relaunch,
Performance tab (CPU+RAM graphs, per-core, top CPU/RAM), Bloat Hunter (known DB + idle-memory-hog heuristic,
risk tags, select safe, clear / trim / ignore (persisted to taskr_ignore.txt next to exe), optional service disable, confirm dialog),
Trim-all-RAM button.

## NOT tested
Built by cross-compiling on Linux; never run on a real Windows box. First thing to do: run it, check for UI glitches.

## Ideas / TODO
- Per-process GPU, network, and disk graphs; startup-apps manager; services tab (sc query)
- Command line column, user column, process tree view
- Window-visibility check to make the idle heuristic smarter (don't flag apps with a visible window)
- Embed admin manifest + icon (embed-resource crate); enable LTO + opt-level="s" to shrink the 9 MB exe
  (LTO was skipped because fat-LTO of egui on 1 core exceeds the 300s tool limit; split into steps or build locally)
- Save settings (thresholds, refresh rate) to disk

## Build
Cross (Linux): rust + `x86_64-pc-windows-gnu` target + gcc-mingw-w64-x86-64 (posix alternative), then `cargo build --release`
(.cargo/config.toml already sets target+linker). Native Windows: delete .cargo/config.toml, `cargo build --release`.
