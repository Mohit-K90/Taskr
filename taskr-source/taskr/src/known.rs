//! Knowledge base: known bloat, and processes that must never be touched.
//! Names are lowercase exe names. Add entries freely.

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub enum Risk {
    Safe,    // optional, regenerates or is rarely missed
    Likely,  // usually fine, may lose a feature until restart
    Careful, // might be something you are using - check first
}

pub struct Known {
    pub exe: &'static str,
    pub label: &'static str,
    pub why: &'static str,
    pub service: Option<&'static str>,
    pub risk: Risk,
}

const fn k(exe: &'static str, label: &'static str, why: &'static str, service: Option<&'static str>, risk: Risk) -> Known {
    Known { exe, label, why, service, risk }
}
use Risk::*;

pub const KNOWN: &[Known] = &[
    // --- Windows extras ---
    k("widgets.exe", "Windows Widgets", "News/weather board nobody opens. Eats RAM in the background.", None, Safe),
    k("widgetservice.exe", "Windows Widgets service", "Backend for the Widgets board.", None, Safe),
    k("phoneexperiencehost.exe", "Phone Link", "Android/iPhone sync host. Only needed if you use Phone Link.", None, Safe),
    k("yourphone.exe", "Your Phone / Phone Link", "Phone sync app running in the background.", None, Safe),
    k("gamebar.exe", "Xbox Game Bar", "Overlay for recording/Win+G. Idle most of the time.", None, Safe),
    k("gamebarftserver.exe", "Xbox Game Bar helper", "Game Bar full-trust helper.", None, Safe),
    k("gamebarpresencewriter.exe", "Xbox Game Bar presence", "Detects games for Game Bar.", None, Safe),
    k("xboxpcapp.exe", "Xbox app", "Xbox app running in the background.", None, Likely),
    k("compattelrunner.exe", "Compatibility Telemetry", "Microsoft telemetry scan. Heavy disk+CPU bursts, no benefit to you.", None, Safe),
    k("devicecensus.exe", "Device Census", "Telemetry collector.", None, Safe),
    k("cortana.exe", "Cortana", "Dead assistant that still loads.", None, Safe),
    k("searchapp.exe", "Windows Search UI", "Start-menu search UI. Reloads when you press Win.", None, Likely),
    k("searchhost.exe", "Windows Search UI (Win11)", "Start-menu search UI. Reloads when you press Win.", None, Likely),
    k("searchindexer.exe", "Windows Search Indexer", "Indexes files. Heavy on big disks; stopping makes search slower.", Some("WSearch"), Likely),
    k("copilot.exe", "Windows Copilot", "AI sidebar. Idle until you call it.", None, Safe),
    k("hxtsr.exe", "Mail & Calendar", "Old Mail app background task.", None, Safe),
    k("hxoutlook.exe", "Mail & Calendar", "Old Mail app.", None, Safe),
    k("skypehost.exe", "Skype host", "Skype background host.", None, Safe),
    k("skypeapp.exe", "Skype", "Skype UWP app.", None, Safe),
    k("microsoftedgeupdate.exe", "Edge updater", "Updater that lingers in memory.", Some("edgeupdate"), Safe),
    k("msedgewebview2.exe", "Edge WebView2", "Embedded browser used by apps (Teams, Widgets, Office...). Often dozens of instances.", None, Careful),
    // --- Microsoft apps ---
    k("onedrive.exe", "OneDrive", "Cloud sync client. Killing pauses sync until restart.", None, Likely),
    k("teams.exe", "Microsoft Teams (classic)", "Auto-starts and sits on hundreds of MB.", None, Likely),
    k("ms-teams.exe", "Microsoft Teams", "Auto-starts and sits on hundreds of MB.", None, Likely),
    k("officeclicktorun.exe", "Office Click-to-Run", "Office updater/streaming service.", Some("ClickToRunSvc"), Likely),
    // --- Updaters / launchers ---
    k("googleupdate.exe", "Google Updater", "Updater process.", Some("gupdate"), Safe),
    k("googlecrashhandler.exe", "Google Crash Handler", "Crash reporter.", None, Safe),
    k("googlecrashhandler64.exe", "Google Crash Handler", "Crash reporter.", None, Safe),
    k("jusched.exe", "Java Update Scheduler", "Java auto-updater.", None, Safe),
    k("adobeupdateservice.exe", "Adobe Update Service", "Adobe updater.", Some("AdobeUpdateService"), Safe),
    k("armsvc.exe", "Adobe Acrobat Update", "Acrobat updater service.", Some("AdobeARMservice"), Safe),
    k("acrotray.exe", "Adobe Acrobat Tray", "Tray helper.", None, Safe),
    k("adobeipcbroker.exe", "Adobe IPC Broker", "Adobe background broker.", None, Safe),
    k("ccxprocess.exe", "Creative Cloud Experience", "Creative Cloud background UI.", None, Likely),
    k("cclibrary.exe", "Creative Cloud Libraries", "Creative Cloud background app.", None, Likely),
    k("adobecollabsync.exe", "Adobe Collab Sync", "Acrobat collaboration sync.", None, Safe),
    k("steamwebhelper.exe", "Steam web helper", "Chromium inside Steam. Many instances, restarts with Steam.", None, Likely),
    k("epicwebhelper.exe", "Epic web helper", "Chromium inside Epic launcher.", None, Likely),
    k("epicgameslauncher.exe", "Epic Games Launcher", "Launcher left open in background.", None, Likely),
    k("lghub_updater.exe", "Logitech G HUB updater", "Updater.", None, Safe),
    k("lghub_agent.exe", "Logitech G HUB agent", "Background agent; only needed for custom profiles.", None, Likely),
    k("ituneshelper.exe", "iTunes Helper", "iTunes launch helper.", None, Safe),
    // --- OEM bloat ---
    k("hptouchpointanalyticsservice.exe", "HP Touchpoint Analytics", "HP telemetry service.", Some("HpTouchpointAnalyticsService"), Safe),
    k("supportassistagent.exe", "Dell SupportAssist", "Dell diagnostics/telemetry agent.", None, Likely),
    k("lenovovantageservice.exe", "Lenovo Vantage service", "Lenovo utility background service.", Some("LenovoVantageService"), Likely),
    k("armourycrate.service.exe", "ASUS Armoury Crate", "ASUS control suite service. Famous for RAM use.", None, Likely),
    k("lightingservice.exe", "ASUS Aura lighting", "RGB lighting service.", None, Likely),
    k("nvidia web helper.exe", "NVIDIA Web Helper", "GeForce Experience helper.", None, Likely),
    k("nvcontainer.exe", "NVIDIA Container", "Hosts GeForce Experience / overlay. Some features need it.", None, Careful),
];

/// Never offered for clearing, and refused by End Task unless forced.
pub const CRITICAL: &[&str] = &[
    "system", "system idle process", "registry", "memory compression", "secure system",
    "smss.exe", "csrss.exe", "wininit.exe", "winlogon.exe", "services.exe", "lsass.exe",
    "lsaiso.exe", "svchost.exe", "fontdrvhost.exe", "dwm.exe", "explorer.exe", "audiodg.exe",
    "sihost.exe", "ctfmon.exe", "conhost.exe", "runtimebroker.exe", "taskhostw.exe",
    "msmpeng.exe", "nissrv.exe", "securityhealthservice.exe", "securityhealthsystray.exe",
    "wudfhost.exe", "dllhost.exe", "spoolsv.exe", "startmenuexperiencehost.exe",
    "shellexperiencehost.exe", "textinputhost.exe", "taskmgr.exe", "wmiprvse.exe",
    "taskr.exe", "taskr",
];

pub fn is_critical(lname: &str) -> bool {
    CRITICAL.contains(&lname)
}

pub fn lookup(lname: &str) -> Option<&'static Known> {
    KNOWN.iter().find(|k| k.exe == lname)
}
