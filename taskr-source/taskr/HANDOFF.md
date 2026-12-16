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
Trim-all-RAM button, themed dashboard with live metric cards, high-usage and bloat quick filters, CSV export of the visible process list,
and critical-process protection when ending a process tree.

## Validation
- `cargo test` passes the quick-filter and CSV-export tests.
- Native Windows `cargo build --release` succeeds; packaged executable: `dist\Taskr.exe`.
- The GUI has not been manually exercised in a live Windows desktop session.

## Ideas / TODO
- Per-process GPU, network, and disk graphs; startup-apps manager; services tab (sc query)
- Command line column, user column, process tree view
- Window-visibility check to make the idle heuristic smarter (don't flag apps with a visible window)
- Embed admin manifest + icon (embed-resource crate); enable LTO + opt-level="s" to shrink the 9 MB exe
  (LTO was skipped because fat-LTO of egui on 1 core exceeds the 300s tool limit; split into steps or build locally)
- Save settings (thresholds, refresh rate) to disk

## Build
Native Windows: run `cargo build --release` from `taskr-source\taskr`; Cargo writes `target\release\taskr.exe`.
