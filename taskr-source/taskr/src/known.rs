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

    // --- Optional Windows components ---
    k("clipchamp.exe", "Microsoft Clipchamp", "Video editor background app; only needed while editing.", None, Safe),
    k("gamingservices.exe", "Xbox Gaming Services", "Supports Xbox app game installs and launches.", Some("GamingServices"), Careful),
    k("gamingservicesnet.exe", "Xbox Gaming Services network", "Networking component for Xbox app games.", Some("GamingServicesNet"), Careful),
    k("wsqmcons.exe", "Windows Customer Experience", "Windows telemetry enrollment task.", None, Safe),
    k("officebackgroundtaskhandler.exe", "Office background task handler", "Office telemetry and maintenance task.", None, Safe),
    // --- OEM utilities and telemetry ---
    k("delltechhub.exe", "Dell TechHub", "Dell diagnostics and support background component.", None, Likely),
    k("dellsupportassistremediationservice.exe", "Dell SupportAssist Remediation", "Dell recovery and diagnostics helper.", None, Likely),
    k("hpsupportassistant.exe", "HP Support Assistant", "HP device support and update utility.", None, Likely),
    k("hpseuhost.exe", "HP System Event Utility", "Handles HP hotkeys and device notifications.", None, Careful),
    k("hpseuhostlauncher.exe", "HP System Event Utility launcher", "Starts HP hotkey and device notification support.", None, Careful),
    k("lenovovantage.exe", "Lenovo Vantage", "Lenovo device settings and update app.", None, Likely),
    k("imcontroller.service.exe", "Lenovo System Interface Foundation", "Backend used by Lenovo Vantage features.", Some("ImControllerService"), Careful),
    k("lenovosystemupdate.exe", "Lenovo System Update", "Lenovo driver and firmware update utility.", None, Likely),
    k("asusframework.exe", "ASUS Framework Service", "Backend for ASUS device-control utilities.", None, Likely),
    k("asuscertservice.exe", "ASUS Certificate Service", "ASUS utility support service.", None, Likely),
    k("asusoptimizationstartup.exe", "ASUS Optimization startup", "Starts ASUS performance and device utilities.", None, Likely),
    k("carecenter.exe", "Acer Care Center", "Acer diagnostics and update utility.", None, Likely),
    k("quick access.exe", "Acer Quick Access", "Acer hotkey and device-settings helper.", None, Likely),

    // --- Gaming launchers ---
    k("steam.exe", "Steam", "Game launcher can remain open after closing a game.", None, Likely),
    k("battle.net.exe", "Battle.net", "Game launcher and update client.", None, Likely),
    k("eadesktop.exe", "EA app", "Game launcher and background update client.", None, Likely),
    k("origin.exe", "EA Origin", "Legacy game launcher; may remain after closing a game.", None, Likely),
    k("originwebhelperservice.exe", "EA Origin web helper", "Embedded web component for the Origin client.", None, Likely),
    k("ubisoftconnect.exe", "Ubisoft Connect", "Game launcher and background update client.", None, Likely),
    k("upc.exe", "Ubisoft Connect helper", "Legacy Ubisoft Connect launcher component.", None, Likely),
    k("galaxyclient.exe", "GOG Galaxy", "Game launcher that can remain open in the tray.", None, Likely),
    k("galaxyclientservice.exe", "GOG Galaxy service", "Background support for GOG Galaxy features.", None, Likely),
    k("riotclientservices.exe", "Riot Client services", "Riot game launcher and update background process.", None, Likely),
    k("riotclientux.exe", "Riot Client", "Riot game launcher interface.", None, Likely),
    k("riotclientuxrender.exe", "Riot Client renderer", "Embedded web renderer for the Riot launcher.", None, Likely),
    k("leagueclient.exe", "League of Legends client", "Game launcher can remain open after a match.", None, Likely),
    k("overwolf.exe", "Overwolf", "Game overlay platform and app launcher.", None, Likely),
    k("curseforge.exe", "CurseForge", "Game add-on manager that can stay open in the tray.", None, Likely),

    // --- Browser background processes ---
    k("chrome.exe", "Google Chrome", "Browser background apps and startup boost can keep it running.", None, Careful),
    k("msedge.exe", "Microsoft Edge", "Browser background mode and startup boost can keep it running.", None, Careful),
    k("firefox.exe", "Mozilla Firefox", "Browser process; close only if you are not using Firefox.", None, Careful),
    k("brave.exe", "Brave Browser", "Browser background apps can keep it running.", None, Careful),
    k("opera.exe", "Opera Browser", "Browser and sidebar helpers can remain active in the background.", None, Careful),
    k("vivaldi.exe", "Vivaldi Browser", "Browser background process; close only if you are not using Vivaldi.", None, Careful),
    k("browser_assistant.exe", "Opera Browser Assistant", "Opera background assistant and update notifications.", None, Safe),
    k("opera_autoupdate.exe", "Opera updater", "Checks for Opera browser updates.", None, Safe),

    // --- Cloud sync clients ---
    k("dropbox.exe", "Dropbox", "Cloud sync pauses until the client is restarted.", None, Likely),
    k("googledrivefs.exe", "Google Drive for desktop", "Cloud file sync and virtual-drive client.", None, Likely),
    k("googledrivesync.exe", "Google Drive (legacy)", "Legacy cloud sync client; stopping pauses sync.", None, Likely),
    k("box.exe", "Box Drive", "Cloud file sync and virtual-drive client.", None, Likely),
    k("icloud.exe", "iCloud for Windows", "Apple cloud sync and device integration.", None, Likely),
    k("icloudservices.exe", "iCloud services", "Background sync for iCloud features.", None, Likely),
    k("nextcloud.exe", "Nextcloud", "Cloud sync client; stopping pauses file synchronization.", None, Likely),
    k("owncloud.exe", "ownCloud", "Cloud sync client; stopping pauses file synchronization.", None, Likely),
    k("syncthing.exe", "Syncthing", "Peer-to-peer file synchronization client.", None, Likely),
    k("megasync.exe", "MEGA", "Cloud storage sync client; stopping pauses sync.", None, Likely),
    k("pcloud.exe", "pCloud", "Cloud storage sync client; stopping pauses sync.", None, Likely),
    k("resilio sync.exe", "Resilio Sync", "Peer-to-peer file synchronization client.", None, Likely),
    k("egnyteclient.exe", "Egnyte", "Business cloud-drive sync client.", None, Likely),

    // --- Audio, video, and peripheral utilities ---
    k("spotify.exe", "Spotify", "Music client can stay active after closing its window.", None, Likely),
    k("spotifywebhelper.exe", "Spotify web helper", "Web integration helper for the Spotify client.", None, Likely),
    k("obs64.exe", "OBS Studio", "Recording and streaming utility; active capture will stop.", None, Careful),
    k("obs32.exe", "OBS Studio (32-bit)", "Recording and streaming utility; active capture will stop.", None, Careful),
    k("voicemeeter.exe", "VoiceMeeter", "Virtual audio mixer; stopping may interrupt audio routing.", None, Careful),
    k("voicemeeterpro.exe", "VoiceMeeter Banana", "Virtual audio mixer; stopping may interrupt audio routing.", None, Careful),
    k("nahimicservice.exe", "Nahimic audio service", "Audio effects and enhancements; stopping may disable them.", Some("NahimicService"), Careful),
    k("logioptionsplus.exe", "Logi Options+", "Logitech device customization utility.", None, Likely),
    k("logioptionsplus_agent.exe", "Logi Options+ agent", "Applies Logitech device settings and actions.", None, Likely),
    k("lghub.exe", "Logitech G HUB", "Gaming-device profiles and macro support.", None, Likely),
    k("logi_overlay.exe", "Logitech overlay", "Overlay helper for Logitech gaming features.", None, Likely),
    k("steelseriesgg.exe", "SteelSeries GG", "Gaming-device configuration and overlay utility.", None, Likely),
    k("steelseriesengine.exe", "SteelSeries Engine", "Applies SteelSeries device lighting and profiles.", None, Likely),
    k("icue.exe", "Corsair iCUE", "Controls Corsair device lighting, cooling, and profiles.", None, Likely),
    k("corsair.service.exe", "Corsair Service", "Backend for Corsair device-control features.", None, Likely),
    k("msiafterburner.exe", "MSI Afterburner", "GPU monitoring, tuning, and overlay utility.", None, Careful),
    k("rtss.exe", "RivaTuner Statistics Server", "Provides frame-rate overlays and monitoring.", None, Careful),
    k("razercentral.exe", "Razer Central", "Razer device utility and launcher.", None, Likely),
    k("razer synapse.exe", "Razer Synapse", "Razer device profiles, macros, and lighting.", None, Likely),
    k("razercortex.exe", "Razer Cortex", "Game launcher and performance overlay utility.", None, Likely),
    k("discord.exe", "Discord", "Chat and voice client; stopping ends active calls.", None, Careful),

    // --- Security vendor helpers ---
    k("avastui.exe", "Avast user interface", "Security dashboard; stopping the UI does not disable protection.", None, Safe),
    k("avgui.exe", "AVG user interface", "Security dashboard; stopping the UI does not disable protection.", None, Safe),
    k("bdagent.exe", "Bitdefender Agent", "Security tray and notification helper.", None, Likely),
    k("bdservicehost.exe", "Bitdefender service host", "Security suite background component; protection may be affected.", None, Careful),
    k("egui.exe", "ESET user interface", "Security dashboard; stopping it can hide alerts.", None, Likely),
    k("ekrn.exe", "ESET service", "Core security service; stopping it may interrupt protection.", Some("ekrn"), Careful),
    k("mbam.exe", "Malwarebytes", "Security client; stopping it may interrupt active scans.", None, Careful),
    k("mbamservice.exe", "Malwarebytes service", "Background malware protection and scanning service.", Some("MBAMService"), Careful),
    k("ccsvchst.exe", "Norton Security service host", "Norton security component; stopping it may interrupt protection.", None, Careful),
    k("sophosui.exe", "Sophos user interface", "Security dashboard and notifications.", None, Likely),
    k("savservice.exe", "Sophos Anti-Virus service", "Core security service; stopping it may interrupt protection.", Some("SAVService"), Careful),
    k("avguard.exe", "Avira real-time protection", "Core security service; stopping it may interrupt protection.", Some("AntiVirService"), Careful),
    k("avastsvc.exe", "Avast service", "Core security service; stopping it may interrupt protection.", None, Careful),

    // --- Third-party update and telemetry helpers ---
    k("dsatray.exe", "Intel Driver & Support Assistant", "Tray notifier for Intel driver updates.", None, Safe),
    k("dsaservice.exe", "Intel Driver & Support Assistant service", "Checks for Intel driver updates.", Some("DSAService"), Safe),
    k("nvidia share.exe", "NVIDIA Share", "GeForce Experience recording and overlay helper.", None, Likely),
    k("nvsphelper64.exe", "NVIDIA ShadowPlay helper", "Supports GeForce recording and in-game overlay features.", None, Likely),
    k("agsservice.exe", "Adobe Genuine Service", "Adobe software validation service.", Some("AGSService"), Careful),
    k("adobegcclient.exe", "Adobe Genuine Client", "Adobe software validation helper.", None, Careful),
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
