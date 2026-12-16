#![cfg_attr(all(windows, not(debug_assertions)), windows_subsystem = "windows")]

mod known;
mod os;

use eframe::egui::{self, Color32, Pos2, RichText, Sense, Stroke, Vec2};
use egui_extras::{Column, TableBuilder};
use known::Risk;
use std::collections::{HashMap, HashSet, VecDeque};
use std::time::{Duration, Instant};
use sysinfo::{Pid, ProcessRefreshKind, ProcessesToUpdate, System, UpdateKind};

const HIST: usize = 120;
const IDLE_CPU: f32 = 0.3; // % of total CPU below which a process counts as idle

// ───────────────────────────── data ─────────────────────────────

#[derive(Clone, Default)]
struct Row {
    key: String,
    lname: String,
    name: String,
    exe: String,
    pid: u32,
    pids: Vec<u32>,
    parent: Option<u32>,
    cpu: f32,
    mem: u64,
    read: f64,
    write: f64,
    age: u64,
    status: String,
    count: usize,
}

#[derive(Clone)]
#[allow(dead_code)]
struct Finding {
    key: String,
    name: String,
    pids: Vec<u32>,
    mem: u64,
    count: usize,
    idle: f64,
    label: String,
    reason: String,
    risk: Risk,
    service: Option<&'static str>,
    known: bool,
}

#[derive(Clone, Copy, PartialEq)]
enum Tab {
    Procs,
    Perf,
    Bloat,
}

#[derive(Clone, Copy, PartialEq)]
enum Col {
    Name,
    Pid,
    Cpu,
    Mem,
    Read,
    Write,
    Age,
    Status,
}

#[derive(Clone, Copy, PartialEq)]
enum ProcFilter {
    All,
    HighUsage,
    Flagged,
}

impl ProcFilter {
    fn matches(self, row: &Row, flagged: &HashSet<String>) -> bool {
        match self {
            Self::All => true,
            Self::HighUsage => row.cpu >= 5.0 || row.mem >= 512 * 1024 * 1024,
            Self::Flagged => flagged.contains(&row.lname),
        }
    }
}

enum Act {
    Kill(Vec<u32>),
    KillTree(u32),
    Trim(Vec<u32>),
    Suspend(u32, bool),
    Prio(u32, u32),
    Open(String),
    Copy(String),
    Ignore(String),
}

struct App {
    sys: System,
    last: Instant,
    force: bool,
    refresh_ms: u64,
    ncpu: usize,
    cpu_brand: String,
    admin: bool,
    // snapshots
    rows: Vec<Row>,
    groups: Vec<Row>,
    cpu_hist: VecDeque<f32>,
    mem_hist: VecDeque<f32>,
    cores: Vec<f32>,
    hist: HashMap<String, f64>, // group name -> seconds idle
    findings: Vec<Finding>,
    flagged: HashSet<String>,
    // ui state
    tab: Tab,
    filter: String,
    proc_filter: ProcFilter,
    group: bool,
    sort: Col,
    asc: bool,
    sel_key: String,
    status: String,
    // bloat settings
    min_mb: u64,
    idle_need: u64,
    include_sys: bool,
    disable_svc: bool,
    ignore: HashSet<String>,
    bloat_sel: HashMap<String, bool>,
    confirm: bool,
    force_critical: bool,
    pending_copy: Option<String>,
}

fn ignore_path() -> Option<std::path::PathBuf> {
    Some(std::env::current_exe().ok()?.with_file_name("taskr_ignore.txt"))
}

impl App {
    fn new() -> Self {
        let mut sys = System::new();
        sys.refresh_cpu_all();
        sys.refresh_memory();
        let ncpu = sys.cpus().len().max(1);
        let cpu_brand = sys.cpus().first().map(|c| c.brand().trim().to_string()).unwrap_or_default();
        let ignore = ignore_path()
            .and_then(|p| std::fs::read_to_string(p).ok())
            .map(|s| s.lines().map(|l| l.trim().to_lowercase()).filter(|l| !l.is_empty()).collect())
            .unwrap_or_default();
        let mut a = App {
            sys,
            last: Instant::now() - Duration::from_secs(10),
            force: true,
            refresh_ms: 1000,
            ncpu,
            cpu_brand,
            admin: os::is_admin(),
            rows: vec![],
            groups: vec![],
            cpu_hist: VecDeque::new(),
            mem_hist: VecDeque::new(),
            cores: vec![],
            hist: HashMap::new(),
            findings: vec![],
            flagged: HashSet::new(),
            tab: Tab::Procs,
            filter: String::new(),
            proc_filter: ProcFilter::All,
            group: false,
            sort: Col::Cpu,
            asc: false,
            sel_key: String::new(),
            status: String::from("Ready."),
            min_mb: 150,
            idle_need: 120,
            include_sys: false,
            disable_svc: false,
            ignore,
            bloat_sel: HashMap::new(),
            confirm: false,
            force_critical: false,
            pending_copy: None,
        };
        a.refresh();
        a
    }

    // ───────────── sampling ─────────────
    fn refresh(&mut self) {
        let dt = self.last.elapsed().as_secs_f64().clamp(0.05, 30.0);
        self.last = Instant::now();
        self.sys.refresh_cpu_usage();
        self.sys.refresh_memory();
        self.sys.refresh_processes_specifics(
            ProcessesToUpdate::All,
            true,
            ProcessRefreshKind::nothing().with_cpu().with_memory().with_disk_usage().with_exe(UpdateKind::OnlyIfNotSet),
        );
        let n = self.ncpu as f32;
        let mut rows = Vec::with_capacity(self.sys.processes().len());
        for (pid, p) in self.sys.processes() {
            let du = p.disk_usage();
            let name = p.name().to_string_lossy().into_owned();
            rows.push(Row {
                key: pid.as_u32().to_string(),
                lname: name.to_lowercase(),
                name,
                exe: p.exe().map(|e| e.to_string_lossy().into_owned()).unwrap_or_default(),
                pid: pid.as_u32(),
                pids: vec![pid.as_u32()],
                parent: p.parent().map(|x| x.as_u32()),
                cpu: p.cpu_usage() / n,
                mem: p.memory(),
                read: du.read_bytes as f64 / dt,
                write: du.written_bytes as f64 / dt,
                age: p.run_time(),
                status: p.status().to_string(),
                count: 1,
            });
        }
        // group by name
        let mut g: HashMap<String, Row> = HashMap::new();
        for r in &rows {
            let e = g.entry(r.lname.clone()).or_insert_with(|| Row {
                key: r.lname.clone(),
                lname: r.lname.clone(),
                name: r.name.clone(),
                exe: r.exe.clone(),
                pid: r.pid,
                status: r.status.clone(),
                ..Default::default()
            });
            e.pids.push(r.pid);
            e.count += 1;
            e.cpu += r.cpu;
            e.mem += r.mem;
            e.read += r.read;
            e.write += r.write;
            e.age = e.age.max(r.age);
            e.pid = e.pid.min(r.pid);
            if e.exe.is_empty() {
                e.exe = r.exe.clone();
            }
        }
        let groups: Vec<Row> = g
            .into_values()
            .map(|mut r| {
                r.pids.sort_unstable();
                r.pids.dedup();
                r.pids.retain(|&p| p != 0 || r.count == 1);
                r
            })
            .collect();
        // idle tracking per group
        let mut seen = HashSet::new();
        for gr in &groups {
            seen.insert(gr.lname.clone());
            let idle = self.hist.entry(gr.lname.clone()).or_insert(0.0);
            if gr.cpu < IDLE_CPU {
                *idle += dt;
            } else {
                *idle = 0.0;
            }
        }
        self.hist.retain(|k, _| seen.contains(k));
        // global history
        push(&mut self.cpu_hist, self.sys.global_cpu_usage());
        let tot = self.sys.total_memory().max(1);
        push(&mut self.mem_hist, 100.0 * self.sys.used_memory() as f32 / tot as f32);
        self.cores = self.sys.cpus().iter().map(|c| c.cpu_usage()).collect();
        self.rows = rows;
        self.groups = groups;
        self.findings = self.detect();
        self.flagged = self.findings.iter().map(|f| f.key.clone()).collect();
        for f in &self.findings {
            self.bloat_sel.entry(f.key.clone()).or_insert(f.risk == Risk::Safe);
        }
    }

    // ───────────── bloat detection ─────────────
    fn detect(&self) -> Vec<Finding> {
        let mut out = vec![];
        for g in &self.groups {
            let l = g.lname.as_str();
            if known::is_critical(l) || self.ignore.contains(l) || g.mem == 0 {
                continue;
            }
            let idle = self.hist.get(l).copied().unwrap_or(0.0);
            let mb = g.mem / (1024 * 1024);
            if let Some(k) = known::lookup(l) {
                if mb < 10 {
                    continue;
                }
                let mut reason = k.why.to_string();
                if g.count > 1 {
                    reason.push_str(&format!(" ({} instances)", g.count));
                }
                out.push(Finding {
                    key: g.key.clone(), name: g.name.clone(), pids: g.pids.clone(), mem: g.mem, count: g.count,
                    idle, label: k.label.to_string(), reason, risk: k.risk, service: k.service, known: true,
                });
                continue;
            }
            // heuristic: big, idle for a long time, running a while
            let in_windows = g.exe.to_lowercase().contains("\\windows\\");
            if mb >= self.min_mb && idle >= self.idle_need as f64 && g.age > 300 && (self.include_sys || !in_windows) {
                out.push(Finding {
                    key: g.key.clone(), name: g.name.clone(), pids: g.pids.clone(), mem: g.mem, count: g.count,
                    idle, label: g.name.clone(),
                    reason: format!(
                        "Holding {} but has used ~0% CPU for {} - likely a forgotten app or background junk.{}",
                        fb(g.mem), fmt_age(idle as u64),
                        if g.count > 1 { format!(" ({} instances)", g.count) } else { String::new() }
                    ),
                    risk: Risk::Careful, service: None, known: false,
                });
            }
        }
        out.sort_by(|a, b| b.mem.cmp(&a.mem));
        out
    }

    // ───────────── actions ─────────────
    fn pid_mem(&self, pid: u32) -> u64 {
        self.sys.process(Pid::from_u32(pid)).map(|p| p.memory()).unwrap_or(0)
    }

    fn has_critical(&self, pids: &[u32]) -> bool {
        self.rows.iter().any(|r| pids.contains(&r.pid) && known::is_critical(&r.lname))
    }

    fn kill_pids(&mut self, pids: &[u32]) -> (usize, usize, u64) {
        let (mut ok, mut bad, mut freed) = (0, 0, 0);
        for &pid in pids {
            let m = self.pid_mem(pid);
            match self.sys.process(Pid::from_u32(pid)) {
                Some(p) if p.kill() => {
                    ok += 1;
                    freed += m;
                }
                _ => bad += 1,
            }
        }
        (ok, bad, freed)
    }

    fn descendants(&self, root: u32) -> Vec<u32> {
        let mut out = vec![root];
        let mut i = 0;
        while i < out.len() {
            let p = out[i];
            for r in &self.rows {
                if r.parent == Some(p) && !out.contains(&r.pid) {
                    out.push(r.pid);
                }
            }
            i += 1;
        }
        out.reverse(); // children first
        out
    }

    fn apply(&mut self, a: Act) {
        match a {
            Act::Kill(pids) => {
                if self.has_critical(&pids) && !self.force_critical {
                    self.status = "Protected system process - enable 'Allow ending critical processes' in the top bar to override.".into();
                    return;
                }
                let (ok, bad, freed) = self.kill_pids(&pids);
                self.status = format!("Ended {ok} process(es), {bad} failed (access denied? try admin). Freed ~{}", fb(freed));
            }
            Act::KillTree(pid) => {
                let tree = self.descendants(pid);
                if self.has_critical(&tree) && !self.force_critical {
                    self.status = "Process tree includes a protected system process - enable 'Allow ending critical processes' to override.".into();
                    return;
                }
                let (ok, bad, freed) = self.kill_pids(&tree);
                self.status = format!("Ended tree: {ok} killed, {bad} failed. Freed ~{}", fb(freed));
            }
            Act::Trim(pids) => {
                let before: u64 = pids.iter().map(|&p| self.pid_mem(p)).sum();
                let ok = pids.iter().filter(|&&p| os::trim(p)).count();
                self.status = format!("Trimmed working set of {ok}/{} process(es) (was {}). They stay running.", pids.len(), fb(before));
            }
            Act::Suspend(pid, on) => {
                self.status = if os::suspend(pid, on) {
                    format!("PID {pid} {}", if on { "suspended" } else { "resumed" })
                } else {
                    "Could not change suspend state (access denied?)".into()
                };
            }
            Act::Prio(pid, class) => {
                self.status = if os::set_priority(pid, class) { "Priority changed".into() } else { "Could not change priority".into() };
            }
            Act::Open(p) => os::open_location(&p),
            Act::Copy(s) => {
                self.status = "Copied to clipboard".into();
                self.pending_copy = Some(s);
            }
            Act::Ignore(l) => {
                self.ignore.insert(l.clone());
                if let Some(p) = ignore_path() {
                    let mut v: Vec<_> = self.ignore.iter().cloned().collect();
                    v.sort();
                    let _ = std::fs::write(p, v.join("\n"));
                }
                self.status = format!("'{l}' will no longer be flagged.");
            }
        }
        self.force = true;
    }

    fn clear_findings(&mut self, list: Vec<Finding>) {
        let (mut ok, mut bad, mut freed) = (0, 0, 0u64);
        for f in &list {
            if let Some(svc) = f.service {
                os::stop_service(svc, self.disable_svc);
            }
            let (o, b, fr) = self.kill_pids(&f.pids);
            ok += o;
            bad += b;
            freed += fr;
        }
        self.status = format!("Bloat cleared: {ok} process(es) ended, {bad} failed. Freed ~{}", fb(freed));
        self.force = true;
    }

    fn selected_findings(&self) -> Vec<Finding> {
        self.findings.iter().filter(|f| *self.bloat_sel.get(&f.key).unwrap_or(&false)).cloned().collect()
    }

    fn trim_all(&mut self) {
        let pids: Vec<u32> = self.rows.iter().filter(|r| r.pid > 4).map(|r| r.pid).collect();
        let before = self.sys.used_memory();
        let ok = pids.iter().filter(|&&p| os::trim(p)).count();
        self.sys.refresh_memory();
        self.status = format!("Trimmed {ok} processes. RAM used was {} (re-sample in a second to see the effect).", fb(before));
        self.force = true;
    }

    // ───────────── view helpers ─────────────
    fn view(&self) -> Vec<usize> {
        let list = if self.group { &self.groups } else { &self.rows };
        let f = self.filter.to_lowercase();
        let mut idx: Vec<usize> = (0..list.len())
            .filter(|&i| {
                let r = &list[i];
                self.proc_filter.matches(r, &self.flagged)
                    && (f.is_empty() || r.lname.contains(&f) || r.pid.to_string().contains(&f) || r.exe.to_lowercase().contains(&f))
            })
            .collect();
        let s = self.sort;
        idx.sort_by(|&a, &b| {
            let (x, y) = (&list[a], &list[b]);
            let o = match s {
                Col::Name => x.lname.cmp(&y.lname),
                Col::Pid => x.pid.cmp(&y.pid),
                Col::Cpu => x.cpu.total_cmp(&y.cpu),
                Col::Mem => x.mem.cmp(&y.mem),
                Col::Read => x.read.total_cmp(&y.read),
                Col::Write => x.write.total_cmp(&y.write),
                Col::Age => x.age.cmp(&y.age),
                Col::Status => x.status.cmp(&y.status),
            };
            if self.asc { o } else { o.reverse() }
        });
        idx
    }
}

// ───────────────────────────── ui ─────────────────────────────

fn apply_theme(ctx: &egui::Context) {
    let mut visuals = egui::Visuals::dark();
    visuals.window_fill = Color32::from_rgb(18, 24, 35);
    visuals.panel_fill = Color32::from_rgb(14, 19, 29);
    visuals.faint_bg_color = Color32::from_rgb(25, 33, 47);
    visuals.extreme_bg_color = Color32::from_rgb(9, 13, 21);
    visuals.hyperlink_color = Color32::from_rgb(100, 205, 190);
    visuals.selection.bg_fill = Color32::from_rgb(31, 83, 91);
    visuals.selection.stroke = Stroke::new(1.0_f32, Color32::from_rgb(91, 220, 195));
    visuals.widgets.inactive.bg_fill = Color32::from_rgb(30, 39, 54);
    visuals.widgets.hovered.bg_fill = Color32::from_rgb(42, 57, 75);
    visuals.widgets.active.bg_fill = Color32::from_rgb(33, 107, 101);
    ctx.set_visuals(visuals);
    ctx.style_mut(|style| {
        style.spacing.item_spacing = Vec2::new(10.0, 8.0);
        style.spacing.button_padding = Vec2::new(10.0, 6.0);
        style.spacing.interact_size.y = 28.0;
    });
}

fn metric_card(ui: &mut egui::Ui, title: &str, value: &str, detail: &str, color: Color32) {
    egui::Frame::group(ui.style()).show(ui, |ui| {
        ui.set_width(150.0);
        ui.vertical(|ui| {
            ui.label(RichText::new(title).small().strong().weak());
            ui.label(RichText::new(value).size(18.0).strong().color(color));
            ui.label(RichText::new(detail).small().weak());
        });
    });
}

impl eframe::App for App {
    fn update(&mut self, ctx: &egui::Context, _f: &mut eframe::Frame) {
        if self.force || self.last.elapsed().as_millis() as u64 >= self.refresh_ms {
            self.refresh();
            self.force = false;
        }
        let left = self.refresh_ms.saturating_sub(self.last.elapsed().as_millis() as u64).max(30);
        ctx.request_repaint_after(Duration::from_millis(left));
        if let Some(s) = self.pending_copy.take() {
            ctx.copy_text(s);
        }
        let mut act: Option<Act> = None;

        // Header, live summary, and global controls.
        egui::TopBottomPanel::top("top").show(ctx, |ui| {
            ui.horizontal(|ui| {
                ui.label(RichText::new("TASKR").size(21.0).strong().color(Color32::from_rgb(91, 220, 195)));
                ui.label(RichText::new("PROCESS CONTROL").small().weak());
                ui.separator();
                ui.selectable_value(&mut self.tab, Tab::Procs, "Processes");
                ui.selectable_value(&mut self.tab, Tab::Perf, "Performance");
                let n = self.findings.len();
                let tab_label = if n > 0 { format!("Bloat Hunter  {n}") } else { "Bloat Hunter".to_string() };
                let tab_color = if n > 0 { Color32::from_rgb(255, 185, 90) } else { ui.visuals().text_color() };
                ui.selectable_value(&mut self.tab, Tab::Bloat, RichText::new(tab_label).color(tab_color));
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if self.admin {
                        ui.label(RichText::new("●  ADMIN").color(Color32::from_rgb(100, 220, 145)).strong());
                    } else if ui.button("Relaunch as admin").on_hover_text("Needed to see/kill every process").clicked() && os::relaunch_admin() {
                        ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                    }
                });
            });
            ui.add_space(6.0);
            let used = self.sys.used_memory();
            let total = self.sys.total_memory().max(1);
            let cpu = self.cpu_hist.back().copied().unwrap_or(0.0);
            let bloat_mem: u64 = self.findings.iter().map(|f| f.mem).sum();
            ui.horizontal(|ui| {
                metric_card(ui, "CPU LOAD", &format!("{cpu:.0}%"), &format!("{} logical cores", self.ncpu), heat(cpu / 100.0));
                metric_card(ui, "MEMORY", &fb(used), &format!("of {} total", fb(total)), heat(used as f32 / total as f32));
                metric_card(ui, "PROCESSES", &self.rows.len().to_string(), &format!("uptime {}", fmt_age(System::uptime())), Color32::from_rgb(100, 190, 235));
                let bloat_color = if bloat_mem > 0 { Color32::from_rgb(255, 185, 90) } else { Color32::from_rgb(100, 220, 145) };
                metric_card(ui, "BLOAT SIGNALS", &self.findings.len().to_string(), &format!("{} identified", fb(bloat_mem)), bloat_color);
            });
            ui.add_space(6.0);
            ui.horizontal_wrapped(|ui| {
                ui.label(RichText::new("LIVE CONTROLS").small().strong().weak());
                ui.add(egui::Slider::new(&mut self.refresh_ms, 250..=5000).text("Refresh").logarithmic(true));
                if ui.button("Refresh now").clicked() {
                    self.force = true;
                }
                if ui.button("Trim all RAM").on_hover_text("Flush working sets to standby. Processes stay running.").clicked() {
                    self.trim_all();
                }
                ui.checkbox(&mut self.force_critical, "Allow critical termination");
            });
        });

        // bottom status
        egui::TopBottomPanel::bottom("status").show(ctx, |ui| {
            ui.horizontal(|ui| {
                ui.label(RichText::new("●").color(Color32::from_rgb(91, 220, 195)));
                ui.label(RichText::new(&self.status).small());
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    ui.label(RichText::new(if self.admin { "Elevated session" } else { "Standard session" }).small().weak());
                });
            });
        });

        match self.tab {
            Tab::Procs => {
                self.procs_tab(ctx, &mut act);
            }
            Tab::Perf => {
                egui::CentralPanel::default().show(ctx, |ui| egui::ScrollArea::vertical().show(ui, |ui| self.perf_tab(ui)));
            }
            Tab::Bloat => {
                egui::CentralPanel::default().show(ctx, |ui| self.bloat_tab(ui, &mut act));
            }
        }

        if self.confirm {
            let sel = self.selected_findings();
            egui::Window::new("Clear these?").collapsible(false).resizable(false).anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0]).show(ctx, |ui| {
                ui.label(format!("{} item(s), ~{} will be ended. Some are marked 'Check first' and may be apps you are using.", sel.len(), fb(sel.iter().map(|f| f.mem).sum())));
                ui.horizontal(|ui| {
                    if ui.button(RichText::new("Clear them").color(Color32::from_rgb(255, 120, 100))).clicked() {
                        self.confirm = false;
                        self.clear_findings(sel.clone());
                    }
                    if ui.button("Cancel").clicked() {
                        self.confirm = false;
                    }
                });
            });
        }

        if !ctx.wants_keyboard_input() && ctx.input(|i| i.key_pressed(egui::Key::Delete)) && self.tab == Tab::Procs {
            let list = if self.group { &self.groups } else { &self.rows };
            if let Some(r) = list.iter().find(|r| r.key == self.sel_key) {
                act = Some(Act::Kill(r.pids.clone()));
            }
        }
        if let Some(a) = act {
            self.apply(a);
        }
    }
}

impl App {
    fn procs_tab(&mut self, ctx: &egui::Context, act: &mut Option<Act>) {
        let sel_row: Option<Row> = {
            let list = if self.group { &self.groups } else { &self.rows };
            list.iter().find(|r| r.key == self.sel_key).cloned()
        };
        egui::TopBottomPanel::bottom("detail").show(ctx, |ui| {
            ui.horizontal_wrapped(|ui| {
                if let Some(r) = &sel_row {
                    ui.label(RichText::new(&r.name).strong());
                    ui.label(if r.count > 1 { format!("{} instances", r.count) } else { format!("PID {}", r.pid) });
                    ui.label(RichText::new(if r.exe.is_empty() { "(path hidden - run as admin)" } else { &r.exe }).weak());
                    if ui.button("End task (Del)").clicked() {
                        *act = Some(Act::Kill(r.pids.clone()));
                    }
                    if r.count == 1 && ui.button("End tree").clicked() {
                        *act = Some(Act::KillTree(r.pid));
                    }
                    if ui.button("Trim RAM").clicked() {
                        *act = Some(Act::Trim(r.pids.clone()));
                    }
                } else {
                    ui.label(RichText::new("Select a process. Right-click for more. (!) = flagged by Bloat Hunter.").weak());
                }
            });
        });
        egui::CentralPanel::default().show(ctx, |ui| {
            let mut copy_csv = false;
            ui.horizontal_wrapped(|ui| {
                ui.add(egui::TextEdit::singleline(&mut self.filter).hint_text("Search name, PID, or path").desired_width(250.0));
                if ui.button("Clear").clicked() {
                    self.filter.clear();
                }
                ui.separator();
                ui.selectable_value(&mut self.proc_filter, ProcFilter::All, "All");
                ui.selectable_value(&mut self.proc_filter, ProcFilter::HighUsage, "High usage");
                ui.selectable_value(&mut self.proc_filter, ProcFilter::Flagged, "Bloat flagged");
                ui.checkbox(&mut self.group, "Group by name");
                if ui.button("Copy CSV").on_hover_text("Copy the currently filtered and sorted process list").clicked() {
                    copy_csv = true;
                }
            });
            if copy_csv {
                let indices = self.view();
                let source = if self.group { &self.groups } else { &self.rows };
                let visible: Vec<Row> = indices.iter().map(|&i| source[i].clone()).collect();
                *act = Some(Act::Copy(process_csv(&visible)));
            }
            ui.add_space(2.0);
            let view = self.view();
            let list = if self.group { &self.groups } else { &self.rows };
            let sel = self.sel_key.clone();
            let flagged = &self.flagged;
            let (sort, asc) = (self.sort, self.asc);
            let mut new_sort: Option<Col> = None;
            let mut new_sel: Option<String> = None;

            TableBuilder::new(ui)
                .striped(true)
                .resizable(true)
                .sense(Sense::click())
                .column(Column::initial(230.0).at_least(80.0).clip(true))
                .column(Column::initial(60.0))
                .column(Column::initial(62.0))
                .column(Column::initial(90.0))
                .column(Column::initial(84.0))
                .column(Column::initial(84.0))
                .column(Column::initial(70.0))
                .column(Column::initial(80.0))
                .column(Column::remainder().clip(true))
                .header(20.0, |mut h| {
                    for (c, t) in [(Col::Name, "Name"), (Col::Pid, "PID"), (Col::Cpu, "CPU"), (Col::Mem, "Memory"), (Col::Read, "Disk R"), (Col::Write, "Disk W"), (Col::Age, "Age"), (Col::Status, "Status")] {
                        h.col(|ui| {
                            let arrow = if sort == c { if asc { " ^" } else { " v" } } else { "" };
                            if ui.add(egui::Label::new(RichText::new(format!("{t}{arrow}")).strong()).sense(Sense::click())).clicked() {
                                new_sort = Some(c);
                            }
                        });
                    }
                    h.col(|ui| {
                        ui.label(RichText::new("Path").strong());
                    });
                })
                .body(|body| {
                    body.rows(18.0, view.len(), |mut row| {
                        let r = &list[view[row.index()]];
                        row.set_selected(r.key == sel);
                        row.col(|ui| {
                            let mut t = RichText::new(if r.count > 1 { format!("{} ({})", r.name, r.count) } else { r.name.clone() });
                            if known::is_critical(&r.lname) {
                                t = t.color(Color32::from_rgb(120, 170, 255));
                            }
                            if flagged.contains(&r.lname) {
                                ui.label(RichText::new("(!)").color(Color32::from_rgb(255, 170, 60)).strong());
                            }
                            ui.add(egui::Label::new(t).truncate());
                        });
                        row.col(|ui| {
                            ui.label(if r.count > 1 { "-".to_string() } else { r.pid.to_string() });
                        });
                        row.col(|ui| {
                            ui.label(RichText::new(format!("{:.1}%", r.cpu)).color(heat(r.cpu / 25.0)).monospace());
                        });
                        row.col(|ui| {
                            ui.label(RichText::new(fb(r.mem)).color(heat(r.mem as f32 / 1.5e9)).monospace());
                        });
                        row.col(|ui| {
                            ui.label(RichText::new(rate(r.read)).monospace());
                        });
                        row.col(|ui| {
                            ui.label(RichText::new(rate(r.write)).monospace());
                        });
                        row.col(|ui| {
                            ui.label(fmt_age(r.age));
                        });
                        row.col(|ui| {
                            ui.label(&r.status);
                        });
                        row.col(|ui| {
                            ui.add(egui::Label::new(RichText::new(&r.exe).weak()).truncate());
                        });
                        let resp = row.response();
                        if resp.clicked() || resp.secondary_clicked() {
                            new_sel = Some(r.key.clone());
                        }
                        resp.context_menu(|ui| {
                            if ui.button("End task").clicked() {
                                *act = Some(Act::Kill(r.pids.clone()));
                                ui.close_menu();
                            }
                            if r.count == 1 && ui.button("End process tree").clicked() {
                                *act = Some(Act::KillTree(r.pid));
                                ui.close_menu();
                            }
                            if ui.button("Trim RAM (keep running)").clicked() {
                                *act = Some(Act::Trim(r.pids.clone()));
                                ui.close_menu();
                            }
                            if r.count == 1 {
                                if ui.button("Suspend").clicked() {
                                    *act = Some(Act::Suspend(r.pid, true));
                                    ui.close_menu();
                                }
                                if ui.button("Resume").clicked() {
                                    *act = Some(Act::Suspend(r.pid, false));
                                    ui.close_menu();
                                }
                                ui.menu_button("Priority", |ui| {
                                    for (n, c) in [("Idle", os::PRIO_IDLE), ("Below normal", os::PRIO_BELOW), ("Normal", os::PRIO_NORMAL), ("Above normal", os::PRIO_ABOVE), ("High", os::PRIO_HIGH)] {
                                        if ui.button(n).clicked() {
                                            *act = Some(Act::Prio(r.pid, c));
                                            ui.close_menu();
                                        }
                                    }
                                });
                            }
                            if !r.exe.is_empty() {
                                if ui.button("Open file location").clicked() {
                                    *act = Some(Act::Open(r.exe.clone()));
                                    ui.close_menu();
                                }
                                if ui.button("Copy path").clicked() {
                                    *act = Some(Act::Copy(r.exe.clone()));
                                    ui.close_menu();
                                }
                            }
                            if ui.button("Never flag this as bloat").clicked() {
                                *act = Some(Act::Ignore(r.lname.clone()));
                                ui.close_menu();
                            }
                        });
                    });
                });
            if let Some(c) = new_sort {
                if self.sort == c {
                    self.asc = !self.asc;
                } else {
                    self.sort = c;
                    self.asc = matches!(c, Col::Name | Col::Status);
                }
            }
            if let Some(k) = new_sel {
                self.sel_key = k;
            }
        });
    }

    fn perf_tab(&self, ui: &mut egui::Ui) {
        let cpu = self.cpu_hist.back().copied().unwrap_or(0.0);
        ui.columns(2, |c| {
            c[0].label(RichText::new(format!("CPU  {:.0}%", cpu)).heading());
            c[0].label(RichText::new(format!("{}  -  {} logical cores", self.cpu_brand, self.ncpu)).weak());
            graph(&mut c[0], &self.cpu_hist, Color32::from_rgb(80, 170, 255), 150.0);
            let tot = self.sys.total_memory().max(1);
            let used = self.sys.used_memory();
            c[1].label(RichText::new(format!("Memory  {} / {}", fb(used), fb(tot))).heading());
            c[1].label(RichText::new(format!("available {}  -  swap {} / {}", fb(self.sys.available_memory()), fb(self.sys.used_swap()), fb(self.sys.total_swap()))).weak());
            graph(&mut c[1], &self.mem_hist, Color32::from_rgb(190, 120, 255), 150.0);
        });
        ui.add_space(8.0);
        ui.label(RichText::new("Per-core").strong());
        egui::Grid::new("cores").num_columns(4).spacing([14.0, 4.0]).show(ui, |ui| {
            for (i, c) in self.cores.iter().enumerate() {
                ui.add(egui::ProgressBar::new(c / 100.0).text(format!("#{i}  {c:.0}%")).desired_width(150.0));
                if (i + 1) % 4 == 0 {
                    ui.end_row();
                }
            }
        });
        ui.add_space(10.0);
        let mut by_cpu: Vec<&Row> = self.groups.iter().collect();
        by_cpu.sort_by(|a, b| b.cpu.total_cmp(&a.cpu));
        let mut by_mem = by_cpu.clone();
        by_mem.sort_by(|a, b| b.mem.cmp(&a.mem));
        ui.columns(2, |c| {
            c[0].label(RichText::new("Top CPU").strong());
            for r in by_cpu.iter().take(10) {
                c[0].horizontal(|ui| {
                    ui.add(egui::ProgressBar::new(r.cpu / 100.0).desired_width(80.0).text(format!("{:.1}%", r.cpu)));
                    ui.label(format!("{} ({})", r.name, r.count));
                });
            }
            c[1].label(RichText::new("Top memory").strong());
            let tot = self.sys.total_memory().max(1) as f32;
            for r in by_mem.iter().take(10) {
                c[1].horizontal(|ui| {
                    ui.add(egui::ProgressBar::new(r.mem as f32 / tot).desired_width(80.0).text(fb(r.mem)));
                    ui.label(format!("{} ({})", r.name, r.count));
                });
            }
        });
    }

    fn bloat_tab(&mut self, ui: &mut egui::Ui, act: &mut Option<Act>) {
        ui.horizontal_wrapped(|ui| {
            ui.label("Unknown-process threshold:");
            ui.add(egui::Slider::new(&mut self.min_mb, 50..=2000).text("MB min"));
            ui.add(egui::Slider::new(&mut self.idle_need, 30..=1800).text("s idle"));
            ui.checkbox(&mut self.include_sys, "include \\Windows paths");
            ui.checkbox(&mut self.disable_svc, "also disable auto-start of known services");
        });
        let sel = self.selected_findings();
        let sel_mem: u64 = sel.iter().map(|f| f.mem).sum();
        let tot: u64 = self.findings.iter().map(|f| f.mem).sum();
        ui.horizontal(|ui| {
            ui.label(RichText::new(format!("{} flagged - {} reclaimable", self.findings.len(), fb(tot))).strong());
            if ui.button("Select safe").clicked() {
                for f in &self.findings {
                    self.bloat_sel.insert(f.key.clone(), f.risk == Risk::Safe);
                }
            }
            if ui.button("Select none").clicked() {
                self.bloat_sel.values_mut().for_each(|v| *v = false);
            }
            if ui.add_enabled(!sel.is_empty(), egui::Button::new(RichText::new(format!("Clear selected ({})", fb(sel_mem))).strong())).clicked() {
                if sel.iter().any(|f| f.risk == Risk::Careful) {
                    self.confirm = true;
                } else {
                    self.clear_findings(sel.clone());
                }
            }
            if ui.add_enabled(!sel.is_empty(), egui::Button::new("Trim selected instead")).on_hover_text("Shrinks their RAM without killing them").clicked() {
                *act = Some(Act::Trim(sel.iter().flat_map(|f| f.pids.clone()).collect()));
            }
        });
        ui.label(RichText::new("Heuristics: a database of known junk + any big process that has sat idle for a long time. Critical Windows processes are never listed. Killed apps may restart themselves; use 'disable auto-start' for services.").small().weak());
        ui.separator();
        if self.findings.is_empty() {
            ui.add_space(20.0);
            ui.label("Nothing flagged. Either your system is clean or the thresholds are high - idle detection needs a couple of minutes of runtime.");
        }
        let findings = self.findings.clone();
        egui::ScrollArea::vertical().show(ui, |ui| {
            for f in &findings {
                egui::Frame::group(ui.style()).show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.horizontal(|ui| {
                        let v = self.bloat_sel.entry(f.key.clone()).or_insert(false);
                        ui.checkbox(v, "");
                        let (txt, col) = match f.risk {
                            Risk::Safe => ("SAFE", Color32::from_rgb(90, 200, 120)),
                            Risk::Likely => ("USUALLY FINE", Color32::from_rgb(240, 190, 70)),
                            Risk::Careful => ("CHECK FIRST", Color32::from_rgb(255, 110, 90)),
                        };
                        ui.label(RichText::new(txt).color(col).strong().small());
                        ui.label(RichText::new(&f.label).strong());
                        if f.label != f.name {
                            ui.label(RichText::new(&f.name).weak());
                        }
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            if ui.button("Ignore").clicked() {
                                *act = Some(Act::Ignore(f.key.clone()));
                            }
                            if ui.button("Trim").clicked() {
                                *act = Some(Act::Trim(f.pids.clone()));
                            }
                            if ui.button("Clear").clicked() {
                                self.clear_findings(vec![f.clone()]);
                            }
                            ui.label(RichText::new(fb(f.mem)).strong().color(heat(f.mem as f32 / 1.5e9)));
                        });
                    });
                    ui.label(RichText::new(&f.reason).weak());
                    if f.service.is_some() {
                        ui.label(RichText::new(format!("service: {}", f.service.unwrap())).small().weak());
                    }
                });
            }
        });
    }
}

// ───────────────────────────── helpers ─────────────────────────────

fn csv_field(value: &str) -> String {
    format!("\"{}\"", value.replace('"', "\"\""))
}

fn process_csv(rows: &[Row]) -> String {
    let mut csv = String::from("name,pid,instances,cpu_percent,memory_bytes,read_bytes_per_second,write_bytes_per_second,age_seconds,status,path\r\n");
    for row in rows {
        let pid = if row.count == 1 { row.pid.to_string() } else { String::new() };
        csv.push_str(&format!(
            "{},{},{},{:.2},{},{:.0},{:.0},{},{},{}\r\n",
            csv_field(&row.name),
            pid,
            row.count,
            row.cpu,
            row.mem,
            row.read,
            row.write,
            row.age,
            csv_field(&row.status),
            csv_field(&row.exe),
        ));
    }
    csv
}

fn push(d: &mut VecDeque<f32>, v: f32) {
    if d.len() >= HIST {
        d.pop_front();
    }
    d.push_back(v);
}

fn fb(b: u64) -> String {
    const U: [&str; 5] = ["B", "KB", "MB", "GB", "TB"];
    let mut v = b as f64;
    let mut i = 0;
    while v >= 1024.0 && i < 4 {
        v /= 1024.0;
        i += 1;
    }
    if i < 2 { format!("{:.0} {}", v, U[i]) } else { format!("{:.1} {}", v, U[i]) }
}

fn rate(b: f64) -> String {
    if b < 1.0 { "-".into() } else { format!("{}/s", fb(b as u64)) }
}

fn fmt_age(s: u64) -> String {
    match s {
        0..=59 => format!("{s}s"),
        60..=3599 => format!("{}m {}s", s / 60, s % 60),
        3600..=86399 => format!("{}h {}m", s / 3600, (s % 3600) / 60),
        _ => format!("{}d {}h", s / 86400, (s % 86400) / 3600),
    }
}

/// 0..1 -> grey -> amber -> red
fn heat(f: f32) -> Color32 {
    let f = f.clamp(0.0, 1.0);
    if f < 0.03 {
        return Color32::from_gray(150);
    }
    let (a, b, t) = if f < 0.5 {
        ((200.0, 200.0, 200.0), (255.0, 190.0, 70.0), f * 2.0)
    } else {
        ((255.0, 190.0, 70.0), (255.0, 90.0, 80.0), (f - 0.5) * 2.0)
    };
    let l = |x: f32, y: f32| (x + (y - x) * t) as u8;
    Color32::from_rgb(l(a.0, b.0), l(a.1, b.1), l(a.2, b.2))
}

fn graph(ui: &mut egui::Ui, data: &VecDeque<f32>, color: Color32, h: f32) {
    let (rect, _) = ui.allocate_exact_size(Vec2::new(ui.available_width(), h), Sense::hover());
    let p = ui.painter_at(rect);
    p.rect_filled(rect, 3.0, Color32::from_gray(18));
    for q in [0.25, 0.5, 0.75] {
        p.hline(rect.x_range(), rect.bottom() - rect.height() * q, Stroke::new(1.0_f32, Color32::from_gray(38)));
    }
    if data.len() < 2 {
        return;
    }
    let step = rect.width() / (HIST as f32 - 1.0);
    let n = data.len();
    let pts: Vec<Pos2> = data
        .iter()
        .enumerate()
        .map(|(i, v)| Pos2::new(rect.right() - (n - 1 - i) as f32 * step, rect.bottom() - (v / 100.0).clamp(0.0, 1.0) * rect.height()))
        .collect();
    for pt in &pts {
        p.line_segment([Pos2::new(pt.x, rect.bottom()), *pt], Stroke::new(step.max(1.0), color.gamma_multiply(0.22)));
    }
    p.add(egui::Shape::line(pts, Stroke::new(1.6_f32, color)));
}

fn main() -> eframe::Result {
    let opts = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default().with_inner_size([1160.0, 760.0]).with_min_inner_size([820.0, 560.0]).with_title("Taskr"),
        renderer: eframe::Renderer::Glow,
        vsync: true,
        ..Default::default()
    };
    eframe::run_native(
        "Taskr",
        opts,
        Box::new(|cc| {
            apply_theme(&cc.egui_ctx);
            Ok(Box::new(App::new()))
        }),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quick_filters_match_resource_and_bloat_signals() {
        let mut row = Row { lname: "worker.exe".into(), cpu: 1.0, mem: 600 * 1024 * 1024, ..Default::default() };
        let flagged = HashSet::from(["worker.exe".to_string()]);

        assert!(ProcFilter::HighUsage.matches(&row, &HashSet::new()));
        assert!(ProcFilter::Flagged.matches(&row, &flagged));
        row.mem = 100 * 1024 * 1024;
        row.cpu = 6.0;
        assert!(ProcFilter::HighUsage.matches(&row, &HashSet::new()));
        assert!(!ProcFilter::Flagged.matches(&row, &HashSet::new()));
    }

    #[test]
    fn csv_export_escapes_text_and_keeps_paths_intact() {
        let row = Row {
            name: "Widget, \"helper\"".into(),
            exe: r#"C:\Program Files\Widget\worker.exe"#.into(),
            status: "running".into(),
            pid: 42,
            cpu: 2.5,
            mem: 1024,
            count: 1,
            ..Default::default()
        };
        let csv = process_csv(&[row]);

        assert!(csv.contains("\"Widget, \"\"helper\"\"\""));
        assert!(csv.contains("\"C:\\Program Files\\Widget\\worker.exe\""));
        assert!(csv.contains("42,1,2.50,1024"));
    }
}
