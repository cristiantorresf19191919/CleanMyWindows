#[path = "investigate_view.rs"]
mod investigate_view;
#[path = "lab.rs"]
mod lab;
use cleanmywindows::{
    cleanup::{self, Scan},
    inventory::{self, Tool},
    model::{self, Activity, Inventory, Level, Snapshot, Startup},
    monitor::Monitor,
    security::{self, SecurityStatus, ThreatReport, Verdict},
    startup::{self, PausedEntry},
    storage::{self, Analysis, Duplicates},
    vault::{self, Entry, Kind},
};
use cleanmywindows::{i18n::Language, tr, trf};
use eframe::egui::{self, Align, Color32, FontFamily, FontId, Layout, RichText, Stroke, Vec2};
use std::{
    path::PathBuf,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
        mpsc,
    },
    thread,
    time::{Duration, Instant},
};
const INK: Color32 = Color32::from_rgb(238, 239, 246);
const MUTED: Color32 = Color32::from_rgb(158, 166, 185);
const BG: Color32 = Color32::from_rgb(12, 15, 23);
const NAV: Color32 = Color32::from_rgb(16, 19, 29);
const PURPLE: Color32 = Color32::from_rgb(226, 191, 126);
const GREEN: Color32 = Color32::from_rgb(99, 210, 173);
const BORDER: Color32 = Color32::from_rgb(53, 59, 73);
const RED: Color32 = Color32::from_rgb(238, 119, 135);
const AMBER: Color32 = Color32::from_rgb(231, 178, 100);
#[derive(Clone, Copy, PartialEq, Eq)]
enum Page {
    Smart,
    Lab,
    Investigate,
    Protection,
    Performance,
    Cleanup,
    Storage,
    Startup,
    Apps,
    Recovery,
    Maintenance,
    Activity,
}
impl Page {
    fn all(lang: Language) -> [(Self, &'static str, &'static str); 12] {
        [
            (
                Self::Smart,
                tr!(lang, "Smart Scan", "Análisis inteligente"),
                tr!(
                    lang,
                    "A checkup. No lab coat required.",
                    "Una revisión, sin bata de laboratorio."
                ),
            ),
            (
                Self::Lab,
                tr!(lang, "Performance Lab", "Laboratorio"),
                tr!(
                    lang,
                    "Less guesswork. More receipts.",
                    "Menos suposiciones. Más pruebas."
                ),
            ),
            (
                Self::Investigate,
                tr!(lang, "Investigate", "Investigar"),
                tr!(
                    lang,
                    "Find the workload. Follow the evidence.",
                    "Encuentra la carga. Sigue las pistas."
                ),
            ),
            (
                Self::Protection,
                tr!(lang, "Protection", "Protección"),
                tr!(
                    lang,
                    "Threat checks, minus the jump scares.",
                    "Revisa amenazas, sin sustos de película."
                ),
            ),
            (
                Self::Performance,
                tr!(lang, "App monitor", "Monitor de apps"),
                tr!(lang, "Who ate all the RAM?", "¿Quién se comió toda la RAM?"),
            ),
            (
                Self::Cleanup,
                tr!(lang, "Cleanup", "Limpieza"),
                tr!(
                    lang,
                    "Your PC’s junk drawer, politely inspected.",
                    "El cajón del desorden de tu PC."
                ),
            ),
            (
                Self::Storage,
                tr!(lang, "Storage map", "Mapa de espacio"),
                tr!(
                    lang,
                    "Where did the gigabytes move in?",
                    "¿Dónde se mudaron los gigabytes?"
                ),
            ),
            (
                Self::Startup,
                tr!(lang, "Startup", "Inicio"),
                tr!(
                    lang,
                    "Not every app needs a front-row seat.",
                    "No todas las apps necesitan primera fila."
                ),
            ),
            (
                Self::Apps,
                tr!(lang, "Applications", "Aplicaciones"),
                tr!(
                    lang,
                    "Your apps. Some guests overstay.",
                    "Tus apps. Algunas alargan la visita."
                ),
            ),
            (
                Self::Recovery,
                tr!(lang, "Recovery", "Recuperación"),
                tr!(
                    lang,
                    "Because “oops” deserves a second chance.",
                    "Porque «ups» merece otra oportunidad."
                ),
            ),
            (
                Self::Maintenance,
                tr!(lang, "Maintenance", "Mantenimiento"),
                tr!(
                    lang,
                    "A little care. Fewer dramatic sighs.",
                    "Un poco de cuidado. Menos suspiros."
                ),
            ),
            (
                Self::Activity,
                tr!(lang, "Activity", "Actividad"),
                tr!(
                    lang,
                    "The receipts. Minus the tiny print.",
                    "Las cuentas claras, sin letra diminuta."
                ),
            ),
        ]
    }
    fn title(self, lang: Language) -> &'static str {
        Self::all(lang).iter().find(|p| p.0 == self).unwrap().1
    }
    fn subtitle(self, lang: Language) -> &'static str {
        Self::all(lang).iter().find(|p| p.0 == self).unwrap().2
    }
}
enum Message {
    Inventory(Inventory),
    Security(Result<SecurityStatus, String>),
    Investigation(Result<Box<cleanmywindows::investigation::Report>, String>),
    InvestigationProgress(cleanmywindows::investigation::Progress),
    Cleanup(Result<Scan, String>),
    Storage(Result<Analysis, String>),
    Duplicates(Duplicates),
    Threat(Result<ThreatReport, String>),
    Action(Result<String, String>),
    Stage(usize, String),
    Finished(bool, f32),
}
#[derive(Clone)]
enum Review {
    HoldCleanup,
    HoldThreat(PathBuf),
    Pause(Startup),
    RestoreStartup(String),
    RestoreFile(String, bool),
    Purge(String),
}
pub struct CleanApp {
    language: Language,
    page: Page,
    monitor: Monitor,
    snapshot: Snapshot,
    inventory: Inventory,
    security: Option<SecurityStatus>,
    tx: mpsc::SyncSender<Message>,
    rx: mpsc::Receiver<Message>,
    busy: Option<String>,
    smart_active: bool,
    stage: usize,
    stages: usize,
    stage_label: String,
    last_scan: Option<String>,
    cancel: Arc<AtomicBool>,
    scan: Option<Scan>,
    disk: Option<Analysis>,
    duplicates: Option<Duplicates>,
    threat: Option<ThreatReport>,
    browser_caches: bool,
    include_threat: bool,
    scope: String,
    threat_target: String,
    review_file: String,
    entries: Vec<Entry>,
    paused: Vec<PausedEntry>,
    activity: Vec<Activity>,
    notice: Option<(String, bool)>,
    filter: String,
    memory_sort: bool,
    group_apps: bool,
    review: Option<Review>,
    ack: bool,
    last_sample: Option<Instant>,
    app_details: Option<model::InstalledApp>,
    timeline: cleanmywindows::pulse::Timeline,
    baseline: Option<cleanmywindows::pulse::Baseline>,
    session_start: Instant,
    motion: bool,
    investigation: Option<cleanmywindows::investigation::Report>,
    investigation_progress: Option<cleanmywindows::investigation::Progress>,
    investigation_seconds: u64,
    investigation_context: cleanmywindows::investigation::Context,
    investigation_scan_files: bool,
    include_investigation: bool,
}
impl CleanApp {
    pub fn new(cc: &eframe::CreationContext<'_>) -> Self {
        let lang = Language::load();
        dark_caption(cc);
        cc.egui_ctx.set_theme(egui::ThemePreference::Dark);
        let mut fonts = egui::FontDefinitions::default();
        if let Ok(data) = std::fs::read(r"C:\Windows\Fonts\segoeui.ttf") {
            fonts
                .font_data
                .insert("Segoe".into(), egui::FontData::from_owned(data).into());
            fonts
                .families
                .get_mut(&FontFamily::Proportional)
                .unwrap()
                .insert(0, "Segoe".into());
        }
        cc.egui_ctx.set_fonts(fonts);
        let mut style = (*cc.egui_ctx.style()).clone();
        style.visuals = egui::Visuals::dark();
        style.visuals.override_text_color = Some(INK);
        style.visuals.panel_fill = BG;
        style.visuals.window_fill = Color32::from_rgb(29, 33, 45);
        style.visuals.selection.bg_fill = Color32::from_rgb(68, 58, 43);
        style.visuals.selection.stroke = Stroke::new(1.0_f32, PURPLE);
        style.visuals.widgets.inactive.bg_fill = Color32::from_rgb(38, 43, 56);
        style.visuals.widgets.inactive.fg_stroke.color = INK;
        style.visuals.widgets.hovered.bg_fill = Color32::from_rgb(57, 58, 68);
        style.visuals.widgets.hovered.fg_stroke.color = PURPLE;
        style.spacing.item_spacing = Vec2::new(12., 11.);
        style.spacing.button_padding = Vec2::new(15., 10.);
        for (kind, size) in [
            (egui::TextStyle::Body, 15.),
            (egui::TextStyle::Button, 14.),
            (egui::TextStyle::Small, 12.),
        ] {
            style.text_styles.insert(kind, FontId::proportional(size));
        }
        cc.egui_ctx.set_style(style);
        crate::design::configure(&cc.egui_ctx, PURPLE, true);
        let (tx, rx) = mpsc::sync_channel(8);
        let wake = cc.egui_ctx.clone();
        let scope = storage::downloads().display().to_string();
        let mut app = Self {
            language: lang,
            page: Page::Smart,
            monitor: Monitor::start(move || wake.request_repaint()),
            snapshot: Snapshot::default(),
            inventory: Inventory::default(),
            security: None,
            tx,
            rx,
            busy: None,
            smart_active: false,
            stage: 0,
            stages: 4,
            stage_label: String::new(),
            last_scan: None,
            cancel: Arc::new(AtomicBool::new(false)),
            scan: None,
            disk: None,
            duplicates: None,
            threat: None,
            browser_caches: false,
            include_threat: false,
            scope: scope.clone(),
            threat_target: scope,
            review_file: String::new(),
            entries: vec![],
            paused: vec![],
            activity: load_activity(),
            notice: None,
            filter: String::new(),
            memory_sort: false,
            group_apps: true,
            review: None,
            ack: false,
            last_sample: None,
            app_details: None,
            timeline: Default::default(),
            baseline: lab::load_baseline(),
            session_start: Instant::now(),
            motion: lab::load_motion(),
            investigation: cleanmywindows::investigation::load(),
            investigation_progress: None,
            investigation_seconds: 60,
            investigation_context: Default::default(),
            investigation_scan_files: true,
            include_investigation: true,
        };
        app.reload_recovery();
        let tx = app.tx.clone();
        let wake = cc.egui_ctx.clone();
        thread::spawn(move || {
            let _ = tx.send(Message::Inventory(inventory::collect()));
            wake.request_repaint();
        });
        app
    }
    fn reload_recovery(&mut self) {
        match vault::load() {
            Ok(e) => self.entries = e,
            Err(e) => self.notice = Some((e, true)),
        }
        match startup::load() {
            Ok(e) => self.paused = e,
            Err(e) => self.notice = Some((e, true)),
        }
    }
    fn record(&mut self, message: String) {
        let lang = self.language;
        self.activity.insert(
            0,
            Activity {
                time: chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string(),
                message,
            },
        );
        self.activity.truncate(100);
        if let Some(path) = activity_path()
            && let Err(e) = vault::save_json(&path, &self.activity)
        {
            self.notice = Some((
                trf!(
                    lang,
                    "Action completed, but activity could not be saved: {e}",
                    "La acción terminó, pero no se pudo guardar el registro: {e}"
                ),
                true,
            ));
        }
    }
    fn launch(&mut self, tool: Tool, name: &str) {
        let lang = self.language;
        match inventory::open(tool) {
            Ok(()) => self.record(trf!(
                lang,
                "Opened {name}; changes there are managed by Windows.",
                "Se abrió {name}; Windows administra los cambios allí."
            )),
            Err(e) => self.notice = Some((e, true)),
        }
    }
    fn worker(
        &mut self,
        ctx: &egui::Context,
        label: &str,
        work: impl FnOnce(Arc<AtomicBool>) -> Message + Send + 'static,
    ) {
        if self.busy.is_some() {
            return;
        }
        self.cancel = Arc::new(AtomicBool::new(false));
        self.busy = Some(label.into());
        self.notice = None;
        let tx = self.tx.clone();
        let wake = ctx.clone();
        let stop = self.cancel.clone();
        thread::spawn(move || {
            let _ = tx.send(work(stop));
            wake.request_repaint();
        });
    }
    fn start_smart(&mut self, ctx: &egui::Context) {
        let lang = self.language;
        if self.busy.is_some() {
            return;
        }
        self.smart_active = true;
        self.stage = 0;
        self.stages =
            4 + usize::from(self.include_threat) + usize::from(self.include_investigation);
        self.stage_label = tr!(lang, "Preparing your review", "Preparando tu revisión").into();
        self.scan = None;
        self.disk = None;
        self.duplicates = None;
        self.security = None;
        self.threat = None;
        self.notice = None;
        self.cancel = Arc::new(AtomicBool::new(false));
        self.busy = Some(tr!(lang, "Smart Scan", "Análisis inteligente").into());
        let tx = self.tx.clone();
        let wake = ctx.clone();
        let stop = self.cancel.clone();
        let scope = PathBuf::from(&self.scope);
        let target = PathBuf::from(&self.threat_target);
        let caches = self.browser_caches;
        let threat = self.include_threat;
        let investigate = self.include_investigation;
        let scan_candidates = self.investigation_scan_files;
        if investigate {
            self.investigation = None;
            self.investigation_progress = None;
        }
        thread::spawn(move || {
            let start = Instant::now();
            let send = |message| {
                let ok = tx.send(message).is_ok();
                wake.request_repaint();
                ok
            };
            send(Message::Stage(
                0,
                tr!(
                    lang,
                    "Reviewing startup apps and installed applications",
                    "Revisando apps de inicio y aplicaciones instaladas"
                )
                .into(),
            ));
            if !send(Message::Inventory(inventory::collect())) {
                return;
            }
            if !stop.load(Ordering::Relaxed) {
                send(Message::Stage(
                    1,
                    tr!(
                        lang,
                        "Reading Defender, firewall and background-start status",
                        "Consultando Defender, firewall y arranque en segundo plano"
                    )
                    .into(),
                ));
                send(Message::Security(security::status(&stop)));
            }
            if investigate && !stop.load(Ordering::Relaxed) {
                send(Message::Stage(
                    2,
                    tr!(
                        lang,
                        "Observing resource use and checking mining indicators",
                        "Observando recursos y revisando indicios de minería"
                    )
                    .into(),
                ));
                let result = cleanmywindows::investigation::run(
                    cleanmywindows::investigation::Options {
                        seconds: 60,
                        context: Default::default(),
                        scan_candidates,
                    },
                    &stop,
                    |p| {
                        let _ = tx.try_send(Message::InvestigationProgress(p));
                        wake.request_repaint();
                    },
                );
                send(Message::Investigation(result.map(Box::new)));
            }
            if !stop.load(Ordering::Relaxed) {
                send(Message::Stage(
                    2 + usize::from(investigate),
                    tr!(
                        lang,
                        "Previewing old temporary files and selected caches",
                        "Revisando archivos temporales antiguos y cachés elegidas"
                    )
                    .into(),
                ));
                send(Message::Cleanup(cleanup::scan_scopes(caches, &stop)));
            }
            if !stop.load(Ordering::Relaxed) {
                send(Message::Stage(
                    3 + usize::from(investigate),
                    tr!(
                        lang,
                        "Mapping your selected storage folder",
                        "Analizando el espacio de la carpeta elegida"
                    )
                    .into(),
                ));
                send(Message::Storage(storage::analyze(&scope, &stop)));
            }
            if threat && !stop.load(Ordering::Relaxed) {
                send(Message::Stage(
                    4 + usize::from(investigate),
                    tr!(
                        lang,
                        "Running a detection-only Defender scan",
                        "Ejecutando análisis de Defender solo para detectar"
                    )
                    .into(),
                ));
                send(Message::Threat(security::scan(&target, stop.clone())));
            }
            send(Message::Finished(
                stop.load(Ordering::Relaxed),
                start.elapsed().as_secs_f32(),
            ));
        });
    }
    fn poll(&mut self) {
        let lang = self.language;
        while let Ok(s) = self.monitor.rx.try_recv() {
            self.timeline
                .push(self.session_start.elapsed().as_secs_f64(), &s);
            self.snapshot = s;
            self.last_sample = Some(Instant::now());
        }
        while let Ok(message) = self.rx.try_recv() {
            match message {
                Message::Inventory(i) => self.inventory = i,
                Message::InvestigationProgress(p) => self.investigation_progress = Some(p),
                Message::Investigation(result) => {
                    self.investigation_progress = None;
                    if !self.smart_active {
                        self.busy = None;
                    }
                    match result {
                        Ok(report) => {
                            if let Err(e) = cleanmywindows::investigation::save(&report) {
                                self.notice = Some((e, true));
                            }
                            self.record(trf!(lang,"Resource investigation: {} mining-related indicators, {} resource hotspots. Observation complete: {}. No remediation requested.","Investigación de recursos: {} indicios relacionados con minería, {} cargas elevadas. Observación completa: {}. Sin solicitar corrección.",report.mining_count(),report.hotspot_count(),report.completed));
                            self.investigation = Some(*report);
                        }
                        Err(e) => self.notice = Some((e, true)),
                    }
                }
                Message::Security(result) => {
                    if !self.smart_active {
                        self.busy = None;
                    }
                    match result {
                        Ok(s) => self.security = Some(s),
                        Err(e) => self.notice = Some((e, true)),
                    }
                }
                Message::Cleanup(result) => {
                    if !self.smart_active {
                        self.busy = None;
                    }
                    match result {
                        Ok(scan) => {
                            self.record(trf!(
                                lang,
                                "Cleanup preview: {} eligible files, {}. No files moved.",
                                "Vista previa: {} archivos aptos, {}. No se movió ningún archivo.",
                                scan.files.len(),
                                model::bytes(scan.files.iter().map(|f| f.size).sum())
                            ));
                            self.scan = Some(scan)
                        }
                        Err(e) => self.notice = Some((e, true)),
                    }
                }
                Message::Storage(result) => {
                    if !self.smart_active {
                        self.busy = None;
                    }
                    match result {
                        Ok(d) => {
                            self.record(trf!(
                                lang,
                                "Storage map: {} files in {}{}.",
                                "Mapa de espacio: {} archivos en {}{}.",
                                d.files.len(),
                                d.root.display(),
                                if d.partial {
                                    tr!(lang, " (partial)", " (parcial)")
                                } else {
                                    ""
                                }
                            ));
                            self.disk = Some(d);
                            self.duplicates = None;
                        }
                        Err(e) => self.notice = Some((e, true)),
                    }
                }
                Message::Duplicates(d) => {
                    self.busy = None;
                    self.record(trf!(lang, "Duplicate review: {} content-matched groups. No files changed.", "Revisión de duplicados: {} grupos con contenido idéntico. No se modificaron archivos.",
                        d.groups.len()
                    ));
                    self.duplicates = Some(d);
                }
                Message::Threat(result) => {
                    if !self.smart_active {
                        self.busy = None;
                    }
                    match result {
                        Ok(report) => {
                            self.record(trf!(lang, "Detection-only scan of {}: {:?}. No remediation requested.", "Análisis solo de detección en {}: {:?}. No se solicitó corrección.",
                                report.target.display(),
                                report.verdict
                            ));
                            self.threat = Some(report);
                        }
                        Err(e) => self.notice = Some((e, true)),
                    }
                }
                Message::Action(result) => {
                    self.busy = None;
                    self.reload_recovery();
                    match result {
                        Ok(message) => {
                            self.record(message.clone());
                            self.notice = Some((message, false));
                            self.scan = None;
                        }
                        Err(e) => self.notice = Some((e, true)),
                    }
                    self.inventory = inventory::collect();
                }
                Message::Stage(step, label) => {
                    self.stage = step;
                    self.stage_label = label;
                }
                Message::Finished(cancelled, seconds) => {
                    self.busy = None;
                    self.smart_active = false;
                    self.stage = self.stages;
                    let label =
                        format!("{} · {:.1}s", chrono::Local::now().format("%H:%M"), seconds);
                    self.last_scan = Some(label);
                    self.record(if cancelled{tr!(lang, "Smart Scan cancelled. Completed results remain available; uncompleted checks are unknown.", "Se canceló el análisis. Los resultados completados siguen disponibles; las comprobaciones pendientes quedan sin evaluar.").into()}else{trf!(lang, "Smart Scan finished in {seconds:.1}s. Review each module for its results and any unavailable checks.", "El análisis terminó en {seconds:.1}s. Revisa los resultados de cada módulo y las comprobaciones no disponibles.")});
                }
            }
        }
    }
    fn sidebar(&mut self, ctx: &egui::Context) {
        let lang = self.language;
        egui::SidePanel::left("navigation_v2")
            .exact_width(236.)
            .resizable(false)
            .frame(egui::Frame::new().fill(NAV).inner_margin(19))
            .show(ctx, |ui| {
                ui.spacing_mut().item_spacing.y = 4.;
                if self.review.is_some() {
                    ui.disable();
                }
                ui.add_space(10.);
                ui.horizontal(|ui| {
                    let (r, _) = ui.allocate_exact_size(Vec2::splat(38.), egui::Sense::hover());
                    ui.painter()
                        .circle_filled(r.center(), 18., Color32::from_rgb(231, 198, 142));
                    draw_mark(ui.painter(), r.center(), 10., NAV);
                    ui.label(
                        RichText::new("CleanMyWindows")
                            .size(16.)
                            .strong()
                            .color(Color32::WHITE),
                    );
                });
                ui.add_space(20.);
                ui.label(
                    RichText::new(tr!(lang, "CARE, ON YOUR TERMS", "TU PC, TUS DECISIONES"))
                        .size(9.)
                        .color(Color32::from_rgb(137, 144, 171)),
                );
                ui.add_space(10.);
                egui::ScrollArea::vertical()
                    .id_salt("navigation-pages")
                    .max_height((ui.available_height() - 95.).max(180.))
                    .show(ui, |ui| {
                        for (index, (page, name, _)) in Page::all(lang).iter().enumerate() {
                            let name = if *page == Page::Smart && lang == Language::Es {
                                "Análisis"
                            } else {
                                name
                            };
                            let active = self.page == *page;
                            if lab::navigation(
                                ui,
                                index,
                                name,
                                active,
                                crate::design::motion_enabled(ctx),
                            )
                            .clicked()
                            {
                                self.page = *page;
                                self.filter.clear();
                            }
                            ui.add_space(2.);
                        }
                    });
                ui.with_layout(Layout::bottom_up(Align::LEFT), |ui| {
                    if ui
                        .checkbox(
                            &mut self.motion,
                            tr!(lang, "Interface animations", "Animaciones de interfaz"),
                        )
                        .changed()
                        && let Err(e) = lab::save_motion(self.motion)
                    {
                        self.notice = Some((e, true));
                    }
                    ui.label(
                        RichText::new(tr!(
                            lang,
                            "0.5 PREVIEW  ·  NATIVE RUST",
                            "0.5 VISTA PREVIA  ·  RUST NATIVO"
                        ))
                        .size(9.)
                        .color(Color32::from_rgb(132, 142, 169)),
                    );
                    ui.label(
                        RichText::new(tr!(
                            lang,
                            "Review first. You decide.",
                            "Primero revisas. Tú decides."
                        ))
                        .size(12.)
                        .color(Color32::from_rgb(213, 184, 134)),
                    );
                });
            });
    }
    fn header(&mut self, ui: &mut egui::Ui) {
        let lang = self.language;
        ui.horizontal(|ui| {
            ui.vertical(|ui| {
                ui.set_max_width((ui.available_width() - 190.).max(430.));
                ui.label(
                    RichText::new(self.page.title(lang).to_uppercase())
                        .size(10.)
                        .strong()
                        .color(PURPLE),
                );
                ui.label(RichText::new(self.page.subtitle(lang)).size(30.));
            });
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                let live = self
                    .last_sample
                    .is_some_and(|t| t.elapsed() < Duration::from_secs(8));
                let previous = self.language;
                ui.add_enabled_ui(self.busy.is_none() && self.review.is_none(), |ui| {
                    egui::ComboBox::from_id_salt("app_language")
                        .selected_text(match self.language {
                            Language::En => "English",
                            Language::Es => "Español",
                        })
                        .width(105.)
                        .show_ui(ui, |ui| {
                            ui.selectable_value(&mut self.language, Language::En, "English");
                            ui.selectable_value(&mut self.language, Language::Es, "Español");
                        });
                })
                .response
                .on_hover_text(tr!(
                    lang,
                    "Language / Idioma · saved on this PC",
                    "Idioma / Language · guardado en este PC"
                ));
                if previous != self.language {
                    if let Err(e) = self.language.save() {
                        self.notice = Some((e, true));
                    }
                    ui.ctx().request_repaint();
                }
                ui.label(
                    RichText::new(if live {
                        tr!(lang, "● LIVE", "● EN VIVO")
                    } else {
                        tr!(lang, "○ WARMING UP", "○ PREPARANDO")
                    })
                    .small()
                    .color(if live { GREEN } else { MUTED }),
                );
            });
        });
        ui.add_space(22.);
        if let Some((message, error)) = &self.notice {
            panel(
                ui,
                if *error {
                    Color32::from_rgb(255, 238, 237)
                } else {
                    Color32::from_rgb(231, 246, 238)
                },
                |ui| {
                    if *error {
                        ui.label(tr!(
                            lang,
                            "This action could not be completed.",
                            "No se pudo completar esta acción."
                        ));
                        ui.collapsing(
                            tr!(
                                lang,
                                "Technical details (original language)",
                                "Detalles técnicos (idioma original)"
                            ),
                            |ui| {
                                ui.label(message);
                            },
                        );
                    } else {
                        ui.label(message);
                    }
                },
            );
            ui.add_space(12.);
        }
        if let Some(busy) = &self.busy {
            let label = if self.smart_active {
                format!(
                    "{} / {} · {}",
                    self.stage + 1,
                    self.stages,
                    self.stage_label
                )
            } else {
                busy.clone()
            };
            panel(ui, Color32::from_rgb(239, 234, 254), |ui| {
                ui.horizontal(|ui| {
                    if crate::design::motion_enabled(ui.ctx()) {
                        ui.spinner();
                    } else {
                        ui.label("●");
                    }
                    ui.label(label);
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if ui
                            .button(tr!(lang, "Cancel request", "Cancelar solicitud"))
                            .clicked()
                        {
                            self.cancel.store(true, Ordering::Relaxed);
                        }
                    });
                });
            });
            ui.add_space(12.);
        }
    }
    fn smart(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        let lang = self.language;
        self.dashboard_hero(ui, ctx);
        ui.add_space(12.);
        self.investigation_summary(ui);
        ui.add_space(14.);
        ui.horizontal_wrapped(|ui| {
            ui.checkbox(
                &mut self.browser_caches,
                tr!(
                    lang,
                    "Include old Edge / Chrome caches",
                    "Incluir cachés antiguas de Edge / Chrome"
                ),
            );
            ui.checkbox(
                &mut self.include_investigation,
                tr!(
                    lang,
                    "Investigate resource use (60s)",
                    "Investigar recursos (60s)"
                ),
            );
            ui.checkbox(
                &mut self.include_threat,
                tr!(
                    lang,
                    "Include detection-only threat scan",
                    "Incluir detección de amenazas sin corrección"
                ),
            );
        });
        ui.label(
            RichText::new(trf!(
                lang,
                "Storage scope: {}",
                "Carpeta de almacenamiento: {}",
                self.scope
            ))
            .small()
            .color(MUTED),
        );
        if self.include_threat {
            ui.label(
                RichText::new(trf!(
                    lang,
                    "Threat target: {} · Defender remediation disabled",
                    "Destino del análisis: {} · corrección de Defender desactivada",
                    self.threat_target
                ))
                .small()
                .color(PURPLE),
            );
        }
        ui.add_space(18.);
        let drive = system_drive(&self.snapshot);
        ui.columns(4, |c| {
            metric(
                &mut c[0],
                tr!(lang, "CPU NOW", "CPU AHORA"),
                &format!("{:.0}%", self.snapshot.cpu),
                &trf!(
                    lang,
                    "{:.0}% rolling average",
                    "{:.0}% de promedio reciente",
                    self.snapshot.cpu_average
                ),
                self.snapshot.cpu / 100.,
                PURPLE,
            );
            let m = model::percent(self.snapshot.memory_used, self.snapshot.memory_total);
            metric(
                &mut c[1],
                tr!(lang, "MEMORY", "MEMORIA"),
                &format!("{m:.0}%"),
                &format!(
                    "{} / {}",
                    model::bytes(self.snapshot.memory_used),
                    model::bytes(self.snapshot.memory_total)
                ),
                m / 100.,
                Color32::from_rgb(64, 146, 191),
            );
            metric(
                &mut c[2],
                tr!(lang, "DRIVE FREE", "ESPACIO LIBRE"),
                &drive
                    .map(|d| model::bytes(d.free))
                    .unwrap_or_else(|| tr!(lang, "Reading…", "Leyendo…").into()),
                &drive.map(|d| d.mount.clone()).unwrap_or_default(),
                drive
                    .map(|d| 1. - model::percent(d.free, d.total) / 100.)
                    .unwrap_or(0.),
                GREEN,
            );
            let status = self.security.as_ref().and_then(|s| s.realtime);
            metric(
                &mut c[3],
                "DEFENDER",
                match status {
                    Some(true) => tr!(lang, "On", "Activado"),
                    Some(false) => tr!(lang, "Review", "Revisar"),
                    None => tr!(lang, "Not checked", "Sin comprobar"),
                },
                tr!(lang, "Real-time status", "Estado en tiempo real"),
                0.,
                PURPLE,
            );
        });
        ui.add_space(24.);
        self.spotlight(ui);
        ui.add_space(20.);
        ui.label(
            RichText::new(tr!(lang, "Your review workspace", "Tu espacio de revisión")).size(21.),
        );
        ui.add_space(9.);
        let cleanup = self
            .scan
            .as_ref()
            .map(|s| {
                trf!(
                    lang,
                    "{} candidates · {}",
                    "{} candidatos · {}",
                    s.files.len(),
                    model::bytes(s.files.iter().map(|f| f.size).sum())
                )
            })
            .unwrap_or_else(|| {
                tr!(
                    lang,
                    "Look first. Then decide what moves out.",
                    "Primero miramos; luego decides qué se muda"
                )
                .into()
            });
        let startup_signals = self
            .inventory
            .startup
            .iter()
            .filter(|s| !startup::review(s).is_empty())
            .count();
        let destinations = [
            (
                tr!(lang, "Cleanup", "Limpieza"),
                cleanup,
                Page::Cleanup,
                GREEN,
            ),
            (
                tr!(lang, "Startup apps", "Apps de inicio"),
                trf!(
                    lang,
                    "{} entries · {startup_signals} to review",
                    "{} entradas · {startup_signals} para revisar",
                    self.inventory.startup.len()
                ),
                Page::Startup,
                AMBER,
            ),
            (
                tr!(lang, "Storage map", "Mapa de espacio"),
                self.disk
                    .as_ref()
                    .map(|d| {
                        trf!(
                            lang,
                            "{} in {} files{}",
                            "{} en {} archivos{}",
                            model::bytes(d.total),
                            d.files.len(),
                            if d.partial {
                                tr!(lang, " · partial", " · parcial")
                            } else {
                                ""
                            }
                        )
                    })
                    .unwrap_or_else(|| {
                        tr!(
                            lang,
                            "Explore large files, types and duplicate content",
                            "Archivos grandes, tipos y copias con el mismo contenido"
                        )
                        .into()
                    }),
                Page::Storage,
                Color32::from_rgb(183, 95, 164),
            ),
            (
                tr!(lang, "Threat review", "Revisión de amenazas"),
                self.threat
                    .as_ref()
                    .map(|r| verdict_label(r.verdict, lang).to_string())
                    .unwrap_or_else(|| {
                        tr!(
                            lang,
                            "Optional, detection-only. No scan result yet.",
                            "Opcional, solo detección. Todavía no hay resultados."
                        )
                        .into()
                    }),
                Page::Protection,
                Color32::from_rgb(58, 132, 181),
            ),
        ];
        for row in destinations.chunks(2) {
            ui.columns(2, |cols| {
                for (column, (title, detail, page, color)) in row.iter().enumerate() {
                    crate::design::card(&mut cols[column], *color, |ui| {
                        ui.label(RichText::new(*title).size(20.).strong().color(*color));
                        ui.add_space(5.);
                        ui.set_min_height(115.);
                        ui.label(RichText::new(detail).color(MUTED));
                        if ui.button(tr!(lang, "Explore  →", "Explorar  →")).clicked() {
                            self.page = *page;
                        }
                    });
                }
            });
            ui.add_space(12.);
        }
        ui.add_space(14.);
        for f in model::findings_in(&self.snapshot, &self.inventory, lang) {
            panel(ui, Color32::WHITE, |ui| {
                ui.horizontal(|ui| {
                    ui.colored_label(
                        match f.level {
                            Level::Attention => AMBER,
                            Level::Suggestion => PURPLE,
                            Level::Clear => GREEN,
                        },
                        "●",
                    );
                    ui.vertical(|ui| {
                        ui.set_max_width(ui.available_width() - 90.);
                        ui.label(RichText::new(&f.title).strong());
                        ui.label(RichText::new(&f.detail).small().color(MUTED));
                    });
                    if ui.button(tr!(lang, "Review", "Revisar")).clicked() {
                        self.page = match f.action {
                            "Cleanup" => Page::Cleanup,
                            "Startup" => Page::Startup,
                            "Maintenance" => Page::Maintenance,
                            _ => Page::Performance,
                        };
                    }
                });
            });
            ui.add_space(8.);
        }
    }
    fn protection(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        let lang = self.language;
        panel(ui, Color32::WHITE, |ui| {
            ui.horizontal(|ui|{ui.vertical(|ui|{ui.label(RichText::new(tr!(lang, "Protection, without automatic removal", "Protección sin eliminación automática")).size(23.));ui.label(RichText::new(tr!(lang, "Defender custom scans report findings. CleanMyWindows never requests remediation.", "Los análisis personalizados de Defender informan los hallazgos. CleanMyWindows nunca solicita corrección automática.")).color(MUTED));});ui.with_layout(Layout::right_to_left(Align::Center),|ui|{if primary(ui,tr!(lang, "Refresh status", "Actualizar estado"),self.busy.is_none()).clicked(){self.worker(ctx,tr!(lang, "Reading Windows security status", "Consultando el estado de seguridad de Windows"),|stop|Message::Security(security::status(&stop)));}});});
            ui.add_space(8.);
            ui.label(RichText::new(tr!(lang, "Windows real-time protection remains independent and can act according to your existing policy. Defender may use its configured cloud protection.", "La protección en tiempo real de Windows es independiente y puede actuar según su configuración actual. Defender puede usar su protección en la nube configurada.")).small().color(MUTED));
        });
        ui.add_space(15.);
        if let Some(status) = &self.security {
            ui.columns(3, |c| {
                metric(
                    &mut c[0],
                    "DEFENDER",
                    option_bool(status.antivirus, lang),
                    &status.mode,
                    0.,
                    GREEN,
                );
                metric(
                    &mut c[1],
                    tr!(lang, "REAL-TIME", "TIEMPO REAL"),
                    option_bool(status.realtime, lang),
                    tr!(
                        lang,
                        "Status from last check",
                        "Estado de la última comprobación"
                    ),
                    0.,
                    GREEN,
                );
                metric(
                    &mut c[2],
                    tr!(lang, "SIGNATURE AGE", "EDAD DE FIRMAS"),
                    &status
                        .signatures_age
                        .map(|a| trf!(lang, "{a} days", "{a} días"))
                        .unwrap_or_else(|| tr!(lang, "Unavailable", "No disponible").into()),
                    tr!(
                        lang,
                        "Windows security intelligence",
                        "Inteligencia de seguridad de Windows"
                    ),
                    0.,
                    PURPLE,
                );
            });
            ui.add_space(10.);
            panel(ui, Color32::WHITE, |ui| {
                ui.label(
                    RichText::new(tr!(
                        lang,
                        "Registered antivirus providers",
                        "Antivirus registrados"
                    ))
                    .strong(),
                );
                ui.label(if status.providers.is_empty() {
                    tr!(lang, "Not available", "No disponible").into()
                } else {
                    status.providers.join(" · ")
                });
                ui.add_space(7.);
                ui.label(
                    RichText::new(tr!(lang, "Firewall profiles", "Perfiles del firewall")).strong(),
                );
                for profile in &status.firewalls {
                    ui.horizontal(|ui| {
                        ui.label(&profile.name);
                        ui.colored_label(
                            if profile.enabled { GREEN } else { AMBER },
                            if profile.enabled {
                                tr!(lang, "Enabled", "Activado")
                            } else {
                                tr!(
                                    lang,
                                    "Disabled · review in Windows",
                                    "Desactivado · revisar en Windows"
                                )
                            },
                        );
                    });
                }
                ui.label(RichText::new(tr!(lang, "A disabled inactive profile does not establish whether your current connection is unprotected.", "Un perfil inactivo desactivado no demuestra que la conexión actual esté desprotegida.")).small().color(MUTED));
                for error in &status.errors {
                    ui.colored_label(AMBER, error);
                }
            });
            ui.add_space(15.);
        } else {
            panel(ui, Color32::WHITE, |ui| {
                ui.label(tr!(lang, "Security configuration has not been checked yet. Start Smart Scan or refresh status.", "Todavía no se ha comprobado la seguridad. Inicia un análisis inteligente o actualiza el estado."));
            });
        }
        panel(ui, Color32::WHITE, |ui| {
            ui.label(
                RichText::new(tr!(
                    lang,
                    "Detection-only file or folder scan",
                    "Analizar un archivo o carpeta solo para detectar"
                ))
                .size(22.),
            );
            ui.label(RichText::new(tr!(lang, "Choose the target. Archive files are scanned by Defender; exclusions are ignored in this custom mode.", "Elige el destino. Defender analiza archivos comprimidos; en este modo personalizado no aplica exclusiones.")).small().color(MUTED));
            ui.horizontal(|ui| {
                ui.add(
                    egui::TextEdit::singleline(&mut self.threat_target)
                        .desired_width((ui.available_width() - 210.).max(350.))
                        .hint_text(tr!(
                            lang,
                            "File or folder path",
                            "Ruta de archivo o carpeta"
                        )),
                );
                if ui.button(tr!(lang, "Folder…", "Carpeta…")).clicked() {
                    match inventory::browse(true) {
                        Ok(Some(path)) => self.threat_target = path.display().to_string(),
                        Err(e) => self.notice = Some((e, true)),
                        _ => {}
                    }
                }
                if ui.button(tr!(lang, "File…", "Archivo…")).clicked() {
                    match inventory::browse(false) {
                        Ok(Some(path)) => self.threat_target = path.display().to_string(),
                        Err(e) => self.notice = Some((e, true)),
                        _ => {}
                    }
                }
            });
            ui.horizontal(|ui| {
                if primary(
                    ui,
                    tr!(lang, "Scan & report only", "Solo analizar e informar"),
                    self.busy.is_none(),
                )
                .clicked()
                {
                    let path = PathBuf::from(&self.threat_target);
                    self.worker(
                        ctx,
                        tr!(
                            lang,
                            "Defender detection-only scan",
                            "Detección de Defender sin corrección"
                        ),
                        move |stop| Message::Threat(security::scan(&path, stop)),
                    );
                }
                if ui
                    .button(tr!(
                        lang,
                        "Open Windows Security",
                        "Abrir Seguridad de Windows"
                    ))
                    .clicked()
                {
                    self.launch(
                        Tool::Security,
                        tr!(lang, "Windows Security", "Seguridad de Windows"),
                    );
                }
            });
            ui.label(RichText::new(tr!(lang, "Scan CPU use follows your existing Defender throttling policy. Cancelling stops this command; Defender may finish work already in progress.", "El uso de CPU sigue la limitación actual de Defender. Cancelar detiene este comando; Defender puede terminar tareas que ya estén en curso.")).small().color(MUTED));
        });
        if let Some(report) = &self.threat {
            ui.add_space(15.);
            panel(ui, Color32::WHITE, |ui| {
                let color = match report.verdict {
                    Verdict::NoDetectionsReported => GREEN,
                    Verdict::ReviewRequired => AMBER,
                    Verdict::Incomplete => RED,
                };
                ui.colored_label(
                    color,
                    RichText::new(verdict_label(report.verdict, lang)).size(23.),
                );
                ui.label(
                    RichText::new(trf!(
                        lang,
                        "Target: {} · {:.1}s · exit {:?}",
                        "Destino: {} · {:.1}s · código {:?}",
                        report.target.display(),
                        report.seconds,
                        report.exit_code
                    ))
                    .small()
                    .color(MUTED),
                );
                ui.label(match report.verdict{Verdict::NoDetectionsReported=>tr!(lang, "No detections were reported for this target. This does not certify the entire PC as malware-free.", "No se informaron detecciones en este destino. Esto no certifica que todo el PC esté libre de malware."),Verdict::ReviewRequired=>tr!(lang, "Defender returned a review-required code: this can mean an unremediated detection or a scan error. Read the report before deciding.", "Defender devolvió un código que requiere revisión: puede indicar una detección sin corregir o un error del análisis. Lee el informe antes de decidir."),Verdict::Incomplete=>tr!(lang, "The scan did not finish successfully. Its result must not be treated as clean.", "El análisis no terminó correctamente. El resultado no debe considerarse limpio.")});
                if report.cancelled {
                    ui.colored_label(
                        AMBER,
                        tr!(
                            lang,
                            "Stopped or timed out; remaining coverage is unknown.",
                            "Se detuvo o agotó el tiempo; no se conoce la cobertura restante."
                        ),
                    );
                }
                egui::CollapsingHeader::new(tr!(lang, "Defender report", "Informe de Defender"))
                    .default_open(report.verdict != Verdict::NoDetectionsReported)
                    .show(ui, |ui| {
                        if ui
                            .button(tr!(lang, "Copy report", "Copiar informe"))
                            .clicked()
                        {
                            ui.ctx().copy_text(report.output.clone());
                        }
                        egui::ScrollArea::vertical()
                            .max_height(220.)
                            .show(ui, |ui| {
                                ui.add(
                                    egui::Label::new(
                                        RichText::new(&report.output).monospace().size(12.),
                                    )
                                    .selectable(true),
                                );
                            });
                    });
            });
        }
        ui.add_space(15.);
        panel(ui, Color32::WHITE, |ui| {
            ui.label(
                RichText::new(tr!(
                    lang,
                    "You choose what happens next",
                    "Tú eliges el siguiente paso"
                ))
                .size(21.),
            );
            ui.label(RichText::new(tr!(lang, "To hold a file you identified in the report, choose its exact path. Files are moved to a local .held store; they are not executed or deleted. This is a recovery hold, not an isolated malware sandbox.", "Para retener un archivo identificado en el informe, elige su ruta exacta. Se moverá al almacén local .held; no se ejecuta ni elimina. Es una retención recuperable, no un entorno aislado contra malware.")).small().color(MUTED));
            ui.horizontal(|ui| {
                ui.add(
                    egui::TextEdit::singleline(&mut self.review_file)
                        .desired_width((ui.available_width() - 230.).max(300.))
                        .hint_text(tr!(
                            lang,
                            "Exact file path to review",
                            "Ruta exacta del archivo que vas a revisar"
                        )),
                );
                if ui
                    .button(tr!(lang, "Choose file…", "Elegir archivo…"))
                    .clicked()
                {
                    match inventory::browse(false) {
                        Ok(Some(p)) => self.review_file = p.display().to_string(),
                        Err(e) => self.notice = Some((e, true)),
                        _ => {}
                    }
                }
                if primary(
                    ui,
                    tr!(lang, "Review hold", "Revisar retención"),
                    self.busy.is_none() && !self.review_file.trim().is_empty(),
                )
                .clicked()
                {
                    self.review = Some(Review::HoldThreat(PathBuf::from(self.review_file.trim())));
                    self.ack = false;
                }
            });
            ui.label(RichText::new(tr!(lang, "Only regular files in your user profile can be held here. Use Windows Security for protected system files. Do not restore a suspected threat unless you have established that it is safe.", "Solo se pueden retener archivos normales de tu perfil de usuario. Usa Seguridad de Windows para archivos protegidos del sistema. No restaures una posible amenaza sin haber comprobado que es segura.")).small().color(MUTED));
        });
    }
    fn performance(&mut self, ui: &mut egui::Ui) {
        let lang = self.language;
        ui.columns(4, |c| {
            metric(
                &mut c[0],
                "CPU",
                &format!("{:.0}%", self.snapshot.cpu),
                &trf!(
                    lang,
                    "{:.0}% rolling average",
                    "{:.0}% de promedio reciente",
                    self.snapshot.cpu_average
                ),
                self.snapshot.cpu / 100.,
                PURPLE,
            );
            let memory = model::percent(self.snapshot.memory_used, self.snapshot.memory_total);
            metric(
                &mut c[1],
                tr!(lang, "MEMORY", "MEMORIA"),
                &format!("{memory:.0}%"),
                &model::bytes(self.snapshot.memory_used),
                memory / 100.,
                GREEN,
            );
            metric(
                &mut c[2],
                tr!(lang, "GPU ENGINE", "MOTOR GPU"),
                &self
                    .snapshot
                    .gpu
                    .map(|g| format!("{g:.0}%"))
                    .unwrap_or_else(|| tr!(lang, "Unavailable", "No disponible").into()),
                tr!(lang, "Busiest physical engine", "Motor físico más ocupado"),
                self.snapshot.gpu.unwrap_or(0.) / 100.,
                Color32::from_rgb(134, 164, 237),
            );
            metric(
                &mut c[3],
                tr!(lang, "UPTIME", "TIEMPO ACTIVO"),
                &model::uptime(self.snapshot.uptime),
                &trf!(
                    lang,
                    "{} processes",
                    "{} procesos",
                    self.snapshot.process_count
                ),
                0.,
                AMBER,
            );
        });
        ui.add_space(15.);
        panel(ui, Color32::WHITE, |ui| {
            ui.horizontal(|ui| {
                ui.label(
                    RichText::new(tr!(
                        lang,
                        "CPU over recent samples",
                        "CPU en las muestras recientes"
                    ))
                    .strong(),
                );
                let (r, _) = ui.allocate_exact_size(
                    Vec2::new((ui.available_width() - 20.).max(300.), 55.),
                    egui::Sense::hover(),
                );
                sparkline(ui.painter(), r, &self.snapshot.history);
            });
        });
        ui.add_space(13.);
        ui.horizontal(|ui| {
            ui.add(
                egui::TextEdit::singleline(&mut self.filter)
                    .hint_text(tr!(lang, "Find an app or process", "Buscar app o proceso"))
                    .desired_width(260.),
            );
            ui.checkbox(
                &mut self.group_apps,
                tr!(lang, "Group by app name", "Agrupar por nombre de app"),
            );
            ui.selectable_value(&mut self.memory_sort, false, "CPU");
            ui.selectable_value(&mut self.memory_sort, true, tr!(lang, "Memory", "Memoria"));
            if ui
                .button(tr!(lang, "Task Manager", "Administrador de tareas"))
                .clicked()
            {
                self.launch(
                    Tool::TaskManager,
                    tr!(lang, "Task Manager", "Administrador de tareas"),
                );
            }
        });
        ui.label(RichText::new(tr!(lang, "Sustained CPU uses multiple samples. Memory growth is an observation, not a leak diagnosis. Related names can still belong to separate app instances. No app is closed automatically.", "La CPU sostenida usa varias muestras. El crecimiento de memoria es una observación, no un diagnóstico de fuga. Un mismo nombre puede corresponder a instancias distintas. No se cierra ninguna app automáticamente.")).small().color(MUTED));
        ui.add_space(10.);
        let filter = self.filter.to_lowercase();
        panel(ui, Color32::WHITE, |ui| {
            if self.group_apps {
                let mut apps: Vec<_> = self
                    .snapshot
                    .apps
                    .iter()
                    .filter(|a| a.name.to_lowercase().contains(&filter))
                    .collect();
                if self.memory_sort {
                    apps.sort_by_key(|a| std::cmp::Reverse(a.memory));
                }
                for app in apps.into_iter().take(80) {
                    ui.horizontal(|ui| {
                        ui.vertical(|ui| {
                            ui.set_width((ui.available_width() - 360.).max(240.));
                            ui.label(RichText::new(&app.name).strong());
                            ui.label(
                                RichText::new(trf!(
                                    lang,
                                    "{} processes · {:.0}s observed",
                                    "{} procesos · {:.0}s observados",
                                    app.count,
                                    app.observation_seconds
                                ))
                                .small()
                                .color(MUTED),
                            );
                            if let Some(note) = app.insight_in(self.snapshot.memory_total, lang) {
                                ui.colored_label(AMBER, RichText::new(note).small());
                            }
                        });
                        ui.label(trf!(
                            lang,
                            "{:.1}% now\n{:.1}% avg",
                            "{:.1}% ahora\n{:.1}% prom.",
                            app.cpu,
                            app.average_cpu
                        ));
                        ui.label(format!("{} RAM", model::bytes(app.memory)));
                        ui.label(trf!(
                            lang,
                            "{}/s I/O",
                            "{}/s de E/S",
                            model::bytes(app.io_per_sec)
                        ));
                    });
                    ui.add_space(7.);
                    ui.separator();
                }
            } else {
                let mut rows: Vec<_> = self
                    .snapshot
                    .processes
                    .iter()
                    .filter(|p| p.pid != 0 && p.name.to_lowercase().contains(&filter))
                    .collect();
                if self.memory_sort {
                    rows.sort_by_key(|p| std::cmp::Reverse(p.memory));
                }
                egui::Grid::new("raw_processes")
                    .striped(true)
                    .spacing([18., 13.])
                    .show(ui, |ui| {
                        for name in [
                            tr!(lang, "PROCESS", "PROCESO"),
                            "PID",
                            "CPU",
                            "RAM",
                            tr!(lang, "I/O / SAMPLE", "E/S / MUESTRA"),
                        ] {
                            ui.label(RichText::new(name).small().color(MUTED));
                        }
                        ui.end_row();
                        for p in rows.into_iter().take(100) {
                            ui.add_sized([290., 23.], egui::Label::new(&p.name).truncate());
                            ui.label(p.pid.to_string());
                            ui.label(format!("{:.1}%", p.cpu));
                            ui.label(model::bytes(p.memory));
                            ui.label(model::bytes(p.disk_bytes));
                            ui.end_row();
                        }
                    });
            }
        });
        ui.add_space(18.);
        ui.columns(2, |cols| {
            panel(&mut cols[0], Color32::WHITE, |ui| {
                ui.label(RichText::new(tr!(lang, "Network interfaces", "Interfaces de red")).size(20.));
                for n in self
                    .snapshot
                    .networks
                    .iter()
                    .filter(|n| n.received_per_sec > 0 || n.sent_per_sec > 0)
                    .take(12)
                {
                    ui.label(&n.name);
                    ui.label(
                        RichText::new(format!(
                            "↓ {}/s   ↑ {}/s",
                            model::bytes(n.received_per_sec),
                            model::bytes(n.sent_per_sec)
                        ))
                        .small()
                        .color(MUTED),
                    );
                }
                ui.label(
                    RichText::new(
                        tr!(lang, "Per-interface rates; virtual interfaces may carry overlapping traffic.", "Tasas por interfaz; las interfaces virtuales pueden transportar tráfico superpuesto."),
                    )
                    .small()
                    .color(MUTED),
                );
            });
            panel(&mut cols[1], Color32::WHITE, |ui| {
                ui.label(RichText::new(tr!(lang, "Hardware sensors", "Sensores del equipo")).size(20.));
                if self.snapshot.temperatures.is_empty() {
                    ui.label(tr!(lang, "Temperature readings are not exposed by this hardware / driver.", "Este hardware o controlador no expone lecturas de temperatura."));
                }
                for (name, value) in &self.snapshot.temperatures {
                    ui.label(format!("{name}: {value:.1}°C"));
                }
                ui.label(
                    RichText::new(
                        tr!(lang, "Sensor labels come from Windows. SMART drive health is not assessed here.", "Windows proporciona los nombres de sensores. Aquí no se evalúa el estado SMART de las unidades."),
                    )
                    .small()
                    .color(MUTED),
                );
            });
        });
    }
    fn cleanup(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        let lang = self.language;
        panel(ui, Color32::WHITE, |ui| {
            ui.label(
                RichText::new(tr!(
                    lang,
                    "Preview → hold → decide",
                    "Revisar → retener → decidir"
                ))
                .size(23.),
            );
            ui.label(RichText::new(tr!(lang, "Old Temp files, crash dumps and archived error reports. Browser cache scanning is optional. Windows Update leftovers and protected system cleanup stay with Windows Storage.", "Temporales antiguos, volcados de fallos e informes archivados. La caché del navegador es opcional. Windows administra sus restos de actualizaciones y la limpieza de archivos protegidos.")).color(MUTED));
            ui.horizontal(|ui| {
                ui.checkbox(
                    &mut self.browser_caches,
                    tr!(
                        lang,
                        "Include old Edge / Chrome cache files",
                        "Incluir cachés antiguas de Edge / Chrome"
                    ),
                );
                if primary(
                    ui,
                    tr!(lang, "Preview cleanup", "Vista previa de limpieza"),
                    self.busy.is_none(),
                )
                .clicked()
                {
                    let caches = self.browser_caches;
                    self.worker(
                        ctx,
                        tr!(lang, "Previewing cleanup", "Preparando la vista previa"),
                        move |stop| Message::Cleanup(cleanup::scan_scopes(caches, &stop)),
                    );
                }
                if ui
                    .button(tr!(lang, "Windows Storage", "Almacenamiento de Windows"))
                    .clicked()
                {
                    self.launch(
                        Tool::Storage,
                        tr!(lang, "Windows Storage", "Almacenamiento de Windows"),
                    );
                }
            });
            ui.label(RichText::new(tr!(lang, "Temporary/cache files need old creation and modification dates (7 days); dumps and archived reports need 30 days. Cookies, history and saved sessions are excluded.", "Los temporales y cachés requieren fechas de creación y modificación de al menos 7 días; los volcados e informes, 30 días. Se excluyen cookies, historial y sesiones guardadas.")).small().color(MUTED));
        });
        if let Some(scan) = &mut self.scan {
            ui.add_space(16.);
            let total: u64 = scan.files.iter().map(|f| f.size).sum();
            let count = scan.files.iter().filter(|f| f.selected).count();
            let selected: u64 = scan
                .files
                .iter()
                .filter(|f| f.selected)
                .map(|f| f.size)
                .sum();
            panel(ui, Color32::WHITE, |ui| {
                ui.horizontal(|ui| {
                    ui.vertical(|ui| {
                        ui.label(RichText::new(model::bytes(total)).size(32.));
                        ui.label(
                            RichText::new(trf!(
                                lang,
                                "{} candidates · {} entries reviewed",
                                "{} candidatos · {} entradas revisadas",
                                scan.files.len(),
                                scan.visited
                            ))
                            .color(MUTED),
                        );
                    });
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if primary(
                            ui,
                            tr!(lang, "Review & hold", "Revisar y retener"),
                            count > 0 && self.busy.is_none(),
                        )
                        .clicked()
                        {
                            self.review = Some(Review::HoldCleanup);
                            self.ack = false;
                        }
                        if ui.button(tr!(lang, "Clear", "Desmarcar")).clicked() {
                            for f in &mut scan.files {
                                f.selected = false;
                            }
                        }
                        if ui
                            .button(tr!(lang, "Select all", "Seleccionar todo"))
                            .clicked()
                        {
                            for f in &mut scan.files {
                                f.selected = true;
                            }
                        }
                    });
                });
                ui.colored_label(
                    GREEN,
                    trf!(
                        lang,
                        "{count} selected · {}",
                        "{count} seleccionados · {}",
                        model::bytes(selected)
                    ),
                );
                ui.label(RichText::new(tr!(lang, "Holding is reversible and does not free disk space. Space is reclaimed only after you separately confirm permanent removal in Recovery.", "Retener es reversible y no libera espacio. El espacio se libera solo al confirmar por separado la eliminación permanente en Recuperación.")).small().color(MUTED));
                if scan.incomplete {
                    ui.colored_label(
                        AMBER,
                        tr!(lang, "Partial or cancelled scan; only listed candidates were reviewed.", "Análisis parcial o cancelado; solo se revisaron los candidatos listados."),
                    );
                }
                if scan.skipped > 0 {
                    ui.label(
                        RichText::new(trf!(
                            lang,
                            "{} inaccessible or linked entries skipped",
                            "{} entradas inaccesibles o enlazadas omitidas",
                            scan.skipped
                        ))
                        .small()
                        .color(MUTED),
                    );
                }
            });
            ui.add_space(12.);
            panel(ui, Color32::WHITE, |ui| {
                if scan.files.is_empty() {
                    ui.label(tr!(
                        lang,
                        "No eligible old files here. The junk drawer can wait.",
                        "No hay archivos antiguos aptos aquí. El cajón puede esperar."
                    ));
                }
                egui::ScrollArea::vertical()
                    .id_salt("cleanup_rows_v2")
                    .max_height(370.)
                    .show_rows(ui, 32., scan.files.len(), |ui, range| {
                        for index in range {
                            let f = &mut scan.files[index];
                            ui.horizontal(|ui| {
                                ui.checkbox(&mut f.selected, "");
                                ui.add_sized(
                                    [(ui.available_width() - 120.).max(300.), 25.],
                                    egui::Label::new(f.path.display().to_string()).truncate(),
                                )
                                .on_hover_text(f.path.display().to_string());
                                ui.label(model::bytes(f.size));
                            });
                        }
                    });
            });
        } else {
            ui.add_space(16.);
            panel(ui, Color32::WHITE, |ui| {
                ui.label(
                    tr!(lang, "Nothing is selected or moved automatically. Run a preview or use Smart Scan.", "No se selecciona ni mueve nada automáticamente. Abre una vista previa o usa el análisis inteligente."),
                );
            });
        }
    }
    fn storage(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        let lang = self.language;
        panel(ui, Color32::WHITE, |ui| {
            ui.label(
                tr!(lang, "Choose a folder to see who claimed the digital sofa. Analysis and duplicate checks never delete files.", "Elige una carpeta para ver quién ocupa el sofá digital. El análisis y la comparación de duplicados no eliminan archivos."),
            );
            ui.horizontal(|ui| {
                ui.add(egui::TextEdit::singleline(&mut self.scope).desired_width(400.));
                if ui.button(tr!(lang, "Browse…", "Examinar…")).clicked() {
                    match inventory::browse(true) {
                        Ok(Some(p)) => self.scope = p.display().to_string(),
                        Err(e) => self.notice = Some((e, true)),
                        _ => {}
                    }
                }
                if primary(ui, tr!(lang, "Analyze", "Analizar"), self.busy.is_none()).clicked() {
                    let p = PathBuf::from(&self.scope);
                    self.worker(
                        ctx,
                        tr!(lang, "Mapping storage", "Analizando el espacio"),
                        move |s| Message::Storage(storage::analyze(&p, &s)),
                    );
                }
            });
        });
        let mut reveal = None;
        let mut compare = false;
        if let Some(d) = &self.disk {
            ui.add_space(16.);
            panel(ui, Color32::WHITE, |ui| {
                ui.label(
                    RichText::new(trf!(
                        lang,
                        "{} · {} files",
                        "{} · {} archivos",
                        model::bytes(d.total),
                        d.files.len()
                    ))
                    .size(27.),
                );
                ui.label(d.root.display().to_string());
                if d.partial {
                    ui.colored_label(AMBER,tr!(lang, "Partial analysis: a limit, cancellation or inaccessible folder was encountered.", "Análisis parcial: se alcanzó un límite, se canceló o hubo una carpeta inaccesible."));
                }
                ui.label(
                    RichText::new(trf!(
                        lang,
                        "{} skipped entries · {} empty folders",
                        "{} entradas omitidas · {} carpetas vacías",
                        d.skipped,
                        d.empty_folders.len()
                    ))
                    .small()
                    .color(MUTED),
                );
                if primary(
                    ui,
                    tr!(
                        lang,
                        "Compare duplicate content",
                        "Comparar contenido duplicado"
                    ),
                    self.busy.is_none(),
                )
                .clicked()
                {
                    compare = true;
                }
            });
            ui.add_space(14.);
            ui.columns(2, |c| {
                for (i, title, buckets) in [
                    (0, tr!(lang, "Folders", "Carpetas"), &d.folders),
                    (1, tr!(lang, "File types", "Tipos de archivo"), &d.types),
                ] {
                    panel(&mut c[i], Color32::WHITE, |ui| {
                        ui.label(RichText::new(title).size(20.));
                        for b in buckets.iter().take(12) {
                            ui.label(format!("{} · {}", b.name, model::bytes(b.bytes)));
                            ui.add(
                                egui::ProgressBar::new(b.bytes as f32 / d.total.max(1) as f32)
                                    .fill(PURPLE)
                                    .desired_height(4.),
                            );
                        }
                    });
                }
            });
            ui.add_space(14.);
            panel(ui, Color32::WHITE, |ui| {
                ui.label(
                    RichText::new(tr!(lang, "Largest files", "Archivos más grandes")).size(20.),
                );
                for f in d.files.iter().take(35) {
                    ui.horizontal(|ui| {
                        ui.add_sized(
                            [(ui.available_width() - 180.).max(260.), 24.],
                            egui::Label::new(f.path.display().to_string()).truncate(),
                        )
                        .on_hover_text(f.path.display().to_string());
                        ui.label(model::bytes(f.size));
                        if ui.small_button(tr!(lang, "Show", "Mostrar")).clicked() {
                            reveal = Some(f.path.clone());
                        }
                    });
                }
            });
        }
        if let Some(d) = &self.duplicates {
            ui.add_space(16.);
            panel(ui, Color32::WHITE, |ui| {
                ui.label(
                    RichText::new(trf!(
                        lang,
                        "{} content-matched groups",
                        "{} grupos con contenido idéntico",
                        d.groups.len()
                    ))
                    .size(22.),
                );
                ui.label(
                    RichText::new(trf!(
                        lang,
                        "{} budgeted for comparison · {} skipped{}",
                        "{} de presupuesto de comparación · {} omitidos{}",
                        model::bytes(d.read_bytes),
                        d.skipped,
                        if d.partial {
                            tr!(lang, " · partial", " · parcial")
                        } else {
                            ""
                        }
                    ))
                    .color(MUTED),
                );
                ui.label(tr!(lang, "Matches reflect content at scan time. Keep the copy required by each app; no copies are selected automatically.", "Las coincidencias reflejan el contenido al analizar. Conserva las copias que requiera cada app; ninguna se selecciona automáticamente."));
                for group in d.groups.iter().take(40) {
                    ui.separator();
                    ui.label(trf!(
                        lang,
                        "{} each · {} copies",
                        "{} cada uno · {} copias",
                        model::bytes(group.size),
                        group.paths.len()
                    ));
                    for p in &group.paths {
                        if ui.link(p.display().to_string()).clicked() {
                            reveal = Some(p.clone());
                        }
                    }
                }
            });
        }
        if compare && let Some(a) = self.disk.clone() {
            self.worker(
                ctx,
                tr!(
                    lang,
                    "Comparing file content",
                    "Comparando contenido de archivos"
                ),
                move |s| Message::Duplicates(storage::duplicates(&a, &s)),
            );
        }
        if let Some(p) = reveal
            && let Err(e) = inventory::reveal(&p)
        {
            self.notice = Some((e, true));
        }
    }
    fn startup(&mut self, ui: &mut egui::Ui) {
        let lang = self.language;
        panel(ui, Color32::WHITE, |ui| {
            ui.label(tr!(lang, "Pause your account’s registry startup entries with a backup. Restore them in Recovery. Review signals describe commands; they do not identify malware.", "Pausa entradas de inicio de tu cuenta con una copia de seguridad. Restáuralas en Recuperación. Las señales describen comandos; no identifican malware."));
            if ui
                .button(tr!(lang, "Windows Startup settings", "Inicio de Windows"))
                .clicked()
            {
                self.launch(
                    Tool::Startup,
                    tr!(lang, "Startup settings", "Configuración de inicio"),
                );
            }
        });
        ui.add_space(15.);
        for s in self.inventory.startup.clone() {
            panel(ui, Color32::WHITE, |ui| {
                ui.horizontal(|ui| {
                    ui.vertical(|ui| {
                        ui.set_max_width((ui.available_width() - 140.).max(300.));
                        ui.label(RichText::new(&s.name).strong());
                        ui.label(
                            RichText::new(format!(
                                "{} · {}",
                                lang.detail(&s.source),
                                match s.enabled {
                                    Some(true) => tr!(lang, "Enabled", "Activado"),
                                    Some(false) => tr!(lang, "Disabled", "Desactivado"),
                                    None => tr!(lang, "State unavailable", "Estado no disponible"),
                                }
                            ))
                            .small()
                            .color(MUTED),
                        );
                        ui.add(egui::Label::new(&s.command).wrap());
                        for signal in startup::review(&s) {
                            ui.colored_label(AMBER, RichText::new(lang.detail(&signal)).small());
                        }
                    });
                    if s.source == "Your account"
                        && ui
                            .add_enabled(
                                self.busy.is_none(),
                                egui::Button::new(tr!(lang, "Review pause", "Revisar pausa")),
                            )
                            .clicked()
                    {
                        self.review = Some(Review::Pause(s.clone()));
                        self.ack = false;
                    }
                });
            });
            ui.add_space(9.);
        }
        if let Some(s) = &self.security {
            ui.add_space(12.);
            egui::CollapsingHeader::new(trf!(
                lang,
                "Automatic services ({})",
                "Servicios automáticos ({})",
                s.services.len()
            ))
            .show(ui, |ui| {
                ui.label(tr!(
                    lang,
                    "Read-only inventory. Service configuration belongs in Windows Services.",
                    "Inventario de solo lectura. Windows administra la configuración de servicios."
                ));
                for v in &s.services {
                    ui.label(format!("{} · {}", v.name, v.state))
                        .on_hover_text(&v.command);
                }
            });
            egui::CollapsingHeader::new(trf!(
                lang,
                "Other scheduled tasks ({})",
                "Otras tareas programadas ({})",
                s.tasks.len()
            ))
            .show(ui, |ui| {
                ui.label(tr!(
                    lang,
                    "Read-only, up to 200 enabled non-Microsoft tasks.",
                    "Solo lectura: hasta 200 tareas activas ajenas a Microsoft."
                ));
                for v in &s.tasks {
                    ui.label(format!("{} · {}", v.name, v.state))
                        .on_hover_text(&v.command);
                }
            });
        } else {
            ui.label(RichText::new(tr!(lang, "Run Smart Scan or refresh Protection to inventory services and scheduled tasks.", "Usa el análisis inteligente o actualiza Protección para consultar servicios y tareas programadas.")).color(MUTED));
        }
    }
    fn apps(&mut self, ui: &mut egui::Ui) {
        let lang = self.language;
        ui.horizontal(|ui| {
            ui.add(
                egui::TextEdit::singleline(&mut self.filter)
                    .hint_text(tr!(
                        lang,
                        "Search installed applications",
                        "Buscar aplicaciones instaladas"
                    ))
                    .desired_width(360.),
            );
            if ui
                .button(tr!(
                    lang,
                    "Manage / uninstall in Windows",
                    "Administrar / desinstalar en Windows"
                ))
                .clicked()
            {
                self.launch(
                    Tool::Apps,
                    tr!(lang, "Installed apps", "Aplicaciones instaladas"),
                );
            }
        });
        ui.label(RichText::new(tr!(lang, "Registry inventory may omit portable and Store apps. Sizes are publisher estimates. Windows handles uninstall confirmation and dependencies.", "El registro puede omitir apps portables y de la Tienda. Los tamaños son estimaciones del proveedor. Windows confirma la desinstalación y administra las dependencias.")).small().color(MUTED));
        ui.add_space(15.);
        let q = self.filter.to_lowercase();
        panel(ui, Color32::WHITE, |ui| {
            for a in self
                .inventory
                .apps
                .iter()
                .filter(|a| a.name.to_lowercase().contains(&q))
            {
                ui.horizontal(|ui| {
                    ui.vertical(|ui| {
                        ui.set_width((ui.available_width() - 220.).max(300.));
                        ui.label(RichText::new(&a.name).strong());
                        ui.label(
                            RichText::new(format!("{} · {}", a.publisher, a.version))
                                .small()
                                .color(MUTED),
                        );
                    });
                    ui.label(
                        a.size.map(model::bytes).unwrap_or_else(|| {
                            tr!(lang, "Size unknown", "Tamaño desconocido").into()
                        }),
                    );
                    if ui.small_button(tr!(lang, "Details", "Detalles")).clicked() {
                        self.app_details = Some(a.clone());
                    }
                });
                ui.separator();
            }
        });
    }
    fn recovery(&mut self, ui: &mut egui::Ui) {
        let lang = self.language;
        panel(ui, Color32::WHITE, |ui| {
            ui.label(tr!(lang, "Held files stay on this disk. Restore returns a file to its original location without overwriting anything. Permanent removal frees space and cannot be undone here.", "Los archivos retenidos siguen en esta unidad. Restaurar los devuelve a su ubicación original sin sobrescribir. La eliminación permanente libera espacio y no se puede deshacer aquí."));
            ui.label(RichText::new(tr!(lang, "Threat review storage is an app holding area, not a hardened antivirus quarantine. Do not open suspected files.", "El almacén de revisión de amenazas no es una cuarentena reforzada de antivirus. No abras archivos sospechosos.")).small().color(AMBER));
        });
        ui.add_space(15.);
        for e in self.entries.clone().into_iter().rev() {
            panel(ui, Color32::WHITE, |ui| {
                ui.label(RichText::new(e.file.path.display().to_string()).strong());
                ui.label(
                    RichText::new(format!(
                        "{} · {} · {} · {}",
                        lang.detail(&format!("{:?}", e.kind)),
                        lang.detail(&e.state),
                        model::bytes(e.file.size),
                        e.time
                    ))
                    .small()
                    .color(MUTED),
                );
                if e.state == "Held" {
                    ui.horizontal(|ui| {
                        if ui
                            .add_enabled(
                                self.busy.is_none(),
                                egui::Button::new(tr!(
                                    lang,
                                    "Review restore",
                                    "Revisar restauración"
                                )),
                            )
                            .clicked()
                        {
                            self.review = Some(Review::RestoreFile(
                                e.id.clone(),
                                e.kind == Kind::ThreatReview,
                            ));
                            self.ack = false;
                        }
                        if ui
                            .add_enabled(
                                self.busy.is_none(),
                                egui::Button::new(
                                    RichText::new(tr!(
                                        lang,
                                        "Remove permanently…",
                                        "Eliminar permanentemente…"
                                    ))
                                    .color(RED),
                                ),
                            )
                            .clicked()
                        {
                            self.review = Some(Review::Purge(e.id.clone()));
                            self.ack = false;
                        }
                    });
                }
            });
            ui.add_space(9.);
        }
        for e in self
            .paused
            .clone()
            .into_iter()
            .filter(|e| e.state == "Paused")
        {
            panel(ui, Color32::WHITE, |ui| {
                ui.label(
                    RichText::new(trf!(
                        lang,
                        "Paused startup · {}",
                        "Inicio pausado · {}",
                        e.name
                    ))
                    .strong(),
                );
                ui.label(&e.command);
                if ui
                    .add_enabled(
                        self.busy.is_none(),
                        egui::Button::new(tr!(
                            lang,
                            "Review restoring entry",
                            "Revisar restauración de entrada"
                        )),
                    )
                    .clicked()
                {
                    self.review = Some(Review::RestoreStartup(e.name));
                    self.ack = false;
                }
            });
            ui.add_space(9.);
        }
        if self.entries.is_empty() && self.paused.is_empty() {
            ui.label(tr!(lang, "Recovery is empty. No “oops” to undo—and no files or startup entries changed here.", "Recuperación está vacía. Por ahora, cero «ups» que deshacer."));
        }
    }
    fn maintenance(&mut self, ui: &mut egui::Ui) {
        let lang = self.language;
        panel(ui, Color32::WHITE, |ui| {
            ui.label(
                RichText::new(tr!(
                    lang,
                    "A little care. No mysterious rituals.",
                    "Un poco de cuidado. Sin rituales extraños."
                ))
                .size(25.),
            );
            ui.label(tr!(lang, "Windows manages system updates, SSD optimization and protected system cleanup. Open its tools to inspect their findings before making changes.", "Windows administra actualizaciones, optimización de SSD y limpieza protegida. Abre sus herramientas y revisa los resultados antes de cambiar algo."));
        });
        ui.add_space(16.);
        for (title, detail, tool) in [
            (
                tr!(lang, "Windows Update", "Windows Update"),
                tr!(
                    lang,
                    "Check updates and restart requirements.",
                    "Revisa actualizaciones y requisitos de reinicio."
                ),
                Tool::Update,
            ),
            (
                tr!(lang, "Reliability history", "Historial de confiabilidad"),
                tr!(
                    lang,
                    "Inspect crashes and failures around a slowdown.",
                    "Revisa fallos y cierres cerca de una ralentización."
                ),
                Tool::Reliability,
            ),
            (
                tr!(lang, "Optimize drives", "Optimizar unidades"),
                tr!(
                    lang,
                    "Use Windows’ drive-aware optimization.",
                    "Usa la optimización adecuada para cada unidad en Windows."
                ),
                Tool::Drives,
            ),
            (
                tr!(lang, "Storage settings", "Configuración de almacenamiento"),
                tr!(
                    lang,
                    "Review system-managed cleanup and Storage Sense.",
                    "Revisa la limpieza de Windows y el Sensor de almacenamiento."
                ),
                Tool::Storage,
            ),
            (
                tr!(lang, "Services", "Servicios"),
                tr!(
                    lang,
                    "Review background services in Windows.",
                    "Revisa los servicios en segundo plano de Windows."
                ),
                Tool::Services,
            ),
            (
                tr!(lang, "Task Scheduler", "Programador de tareas"),
                tr!(
                    lang,
                    "Inspect scheduled background work.",
                    "Inspecciona las tareas programadas en segundo plano."
                ),
                Tool::Tasks,
            ),
        ] {
            tile(ui, lang, title, detail, PURPLE, || self.launch(tool, title));
            ui.add_space(9.);
        }
        for w in &self.inventory.warnings {
            ui.colored_label(AMBER, w);
        }
    }
    fn activity(&self, ui: &mut egui::Ui) {
        let lang = self.language;
        ui.label(RichText::new(tr!(lang, "The last 100 app actions are stored locally. This log is informational and is not tamper-proof. Older entries retain their original language.", "Las últimas 100 acciones se guardan localmente. Este registro es informativo y no está protegido contra manipulación. Los registros anteriores conservan su idioma original.")).color(MUTED));
        ui.add_space(15.);
        panel(ui, Color32::WHITE, |ui| {
            if self.activity.is_empty() {
                ui.label(tr!(
                    lang,
                    "No actions yet. The paperwork is refreshingly light.",
                    "Todavía no hay acciones. El papeleo está al día."
                ));
            }
            for a in &self.activity {
                ui.label(RichText::new(&a.time).small().color(PURPLE));
                ui.label(&a.message);
                ui.separator();
            }
        });
    }
    fn confirmation(&mut self, ctx: &egui::Context) {
        let lang = self.language;
        let Some(review) = self.review.clone() else {
            return;
        };
        let (title,detail)=match &review{Review::HoldCleanup=>(tr!(lang, "Hold selected cleanup files", "Retener archivos de limpieza seleccionados"),tr!(lang, "Selected files move into Recovery. This does not free space. Locked, changed or unsafe files are skipped.", "Los archivos seleccionados se mueven a Recuperación. Esto no libera espacio. Se omiten archivos bloqueados, modificados o no seguros.").into()),Review::HoldThreat(p)=>(tr!(lang, "Hold a reviewed file", "Retener un archivo revisado"),trf!(lang, "Move {} into Recovery? This is your explicit file choice, not a confirmed malware verdict. Holding is not a hardened quarantine.", "¿Mover {} a Recuperación? Es tu elección explícita de archivo, no una confirmación de malware. La retención no es una cuarentena reforzada.",p.display())),Review::Pause(s)=>(tr!(lang, "Pause a startup entry", "Pausar una entrada de inicio"),trf!(lang, "Back up and remove your account’s Run entry for {}? The running app is not stopped. Restore the entry in Recovery.", "¿Respaldar y quitar la entrada Run de tu cuenta para {}? No se detiene la app en ejecución. Puedes restaurar la entrada en Recuperación.",s.name)),Review::RestoreStartup(n)=>(tr!(lang, "Restore startup entry", "Restaurar entrada de inicio"),trf!(lang, "Restore the backed-up Run entry for {n}? Existing entries will never be overwritten. Windows may still mark the entry disabled.", "¿Restaurar la entrada Run respaldada de {n}? Nunca se sobrescriben entradas existentes. Windows puede seguir marcándola como desactivada.")),Review::RestoreFile(_,threat)=>(tr!(lang, "Restore held file", "Restaurar archivo retenido"),if *threat{tr!(lang, "This file was held for threat review. Restore only if you trust it. Restoring does not scan or execute it.", "Este archivo se retuvo para revisar una amenaza. Restáuralo solo si confías en él. Restaurar no analiza ni ejecuta el archivo.").into()}else{tr!(lang, "Return this file to its original location? Existing files will not be overwritten.", "¿Devolver este archivo a su ubicación original? No se sobrescriben archivos existentes.").into()}),Review::Purge(_)=>(tr!(lang, "Permanently remove held file", "Eliminar permanentemente el archivo retenido"),tr!(lang, "This deletes the held copy permanently. CleanMyWindows cannot undo it. Verify that you do not need it.", "Esto elimina la copia retenida de forma permanente. CleanMyWindows no puede deshacerlo. Comprueba que no la necesitas.").into())};
        let mut go = false;
        let mut close = false;
        egui::Window::new(title)
            .id(egui::Id::new("review_confirm"))
            .collapsible(false)
            .resizable(false)
            .anchor(egui::Align2::CENTER_CENTER, Vec2::ZERO)
            .default_width(520.)
            .show(ctx, |ui| {
                ui.label(detail);
                ui.add_space(12.);
                ui.checkbox(
                    &mut self.ack,
                    tr!(
                        lang,
                        "I reviewed this action and want to proceed",
                        "Revisé esta acción y quiero continuar"
                    ),
                );
                ui.horizontal(|ui| {
                    if ui.button(tr!(lang, "Cancel", "Cancelar")).clicked() {
                        close = true;
                    }
                    if primary(
                        ui,
                        tr!(lang, "Confirm", "Confirmar"),
                        self.ack && self.busy.is_none(),
                    )
                    .clicked()
                    {
                        go = true;
                    }
                });
            });
        if close {
            self.review = None;
        }
        if go {
            self.review = None;
            match review {
                Review::HoldCleanup => {
                    let files = self
                        .scan
                        .as_ref()
                        .map(|s| {
                            s.files
                                .iter()
                                .filter(|f| f.selected)
                                .cloned()
                                .collect::<Vec<_>>()
                        })
                        .unwrap_or_default();
                    self.worker(
                        ctx,
                        tr!(
                            lang,
                            "Holding selected files",
                            "Reteniendo los archivos seleccionados"
                        ),
                        move |s| {
                            Message::Action(vault::hold_cleanup(&files, &s).map(|r| {
                                trf!(
                                    lang,
                                    "Held {} files ({}). {} skipped/errors. {}",
                                    "Se retuvieron {} archivos ({}). {} omitidos/errores. {}",
                                    r.count,
                                    model::bytes(r.bytes),
                                    r.errors.len(),
                                    r.errors
                                        .iter()
                                        .take(3)
                                        .cloned()
                                        .collect::<Vec<_>>()
                                        .join("; ")
                                )
                            }))
                        },
                    );
                }
                Review::HoldThreat(p) => self.worker(
                    ctx,
                    tr!(
                        lang,
                        "Holding reviewed file",
                        "Reteniendo el archivo revisado"
                    ),
                    move |_| {
                        Message::Action(vault::hold_reviewed_file(&p, Kind::ThreatReview).map(
                            |_| {
                                tr!(
                                    lang,
                                    "Reviewed file moved to Recovery.",
                                    "El archivo revisado se movió a Recuperación."
                                )
                                .into()
                            },
                        ))
                    },
                ),
                Review::Pause(s) => self.worker(
                    ctx,
                    tr!(
                        lang,
                        "Pausing startup entry",
                        "Pausando la entrada de inicio"
                    ),
                    move |_| {
                        Message::Action(startup::pause(&s).map(|_| {
                            trf!(
                                lang,
                                "Backed up and paused startup entry: {}",
                                "Se respaldó y pausó la entrada de inicio: {}",
                                s.name
                            )
                        }))
                    },
                ),
                Review::RestoreStartup(n) => self.worker(
                    ctx,
                    tr!(
                        lang,
                        "Restoring startup entry",
                        "Restaurando la entrada de inicio"
                    ),
                    move |_| {
                        Message::Action(startup::restore(&n).map(|_| {
                            trf!(
                                lang,
                                "Restored startup entry: {n}",
                                "Se restauró la entrada de inicio: {n}"
                            )
                        }))
                    },
                ),
                Review::RestoreFile(id, _) => self.worker(
                    ctx,
                    tr!(lang, "Restoring file", "Restaurando archivo"),
                    move |_| {
                        Message::Action(vault::restore(&id).map(|_| {
                            tr!(
                                lang,
                                "Restored held file to its original path.",
                                "Se restauró el archivo retenido a su ruta original."
                            )
                            .into()
                        }))
                    },
                ),
                Review::Purge(id) => self.worker(
                    ctx,
                    tr!(lang, "Removing held file", "Eliminando el archivo retenido"),
                    move |_| {
                        Message::Action(vault::purge(&id).map(|_| {
                            tr!(
                                lang,
                                "Permanently removed the explicitly selected held file.",
                                "Se eliminó permanentemente el archivo retenido seleccionado."
                            )
                            .into()
                        }))
                    },
                ),
            }
        }
    }
}
impl eframe::App for CleanApp {
    fn update(&mut self, ctx: &egui::Context, _: &mut eframe::Frame) {
        let lang = self.language;
        self.poll();
        ctx.data_mut(|d| {
            d.insert_temp(egui::Id::new("interface-motion"), self.motion);
            d.insert_temp(
                egui::Id::new("resource-observation"),
                self.investigation_progress.is_some()
                    || (self.smart_active && self.include_investigation),
            );
        });
        let duration = if crate::design::motion_enabled(ctx) {
            0.18
        } else {
            0.
        };
        if ctx.style().animation_time != duration {
            ctx.style_mut(|s| s.animation_time = duration);
        }
        self.sidebar(ctx);
        egui::CentralPanel::default()
            .frame(egui::Frame::new().fill(BG).inner_margin(28))
            .show(ctx, |ui| {
                crate::design::atmosphere(ui, PURPLE);
                if self.motion {
                    crate::design::reveal(ui, self.page as u8);
                }
                egui::ScrollArea::vertical()
                    .id_salt(("main_content", self.page as u8))
                    .show(ui, |ui| {
                        ui.set_min_width(ui.available_width());
                        if self.review.is_some() {
                            ui.disable();
                        }
                        self.header(ui);
                        match self.page {
                            Page::Smart => self.smart(ui, ctx),
                            Page::Lab => self.lab(ui),
                            Page::Investigate => self.investigate(ui, ctx),
                            Page::Protection => self.protection(ui, ctx),
                            Page::Performance => self.performance(ui),
                            Page::Cleanup => self.cleanup(ui, ctx),
                            Page::Storage => self.storage(ui, ctx),
                            Page::Startup => self.startup(ui),
                            Page::Apps => self.apps(ui),
                            Page::Recovery => self.recovery(ui),
                            Page::Maintenance => self.maintenance(ui),
                            Page::Activity => self.activity(ui),
                        }
                        ui.add_space(24.);
                    });
            });
        self.confirmation(ctx);
        if let Some(a) = self.app_details.clone() {
            let mut open = true;
            egui::Window::new(tr!(
                lang,
                "Application details",
                "Detalles de la aplicación"
            ))
            .open(&mut open)
            .show(ctx, |ui| {
                ui.label(RichText::new(a.name).size(22.));
                ui.label(trf!(lang, "Publisher: {}", "Proveedor: {}", a.publisher));
                ui.label(trf!(lang, "Version: {}", "Versión: {}", a.version));
                ui.label(trf!(
                    lang,
                    "Estimated size: {}",
                    "Tamaño estimado: {}",
                    a.size
                        .map(model::bytes)
                        .unwrap_or_else(|| tr!(lang, "Unknown", "Desconocido").into())
                ));
                if ui
                    .button(tr!(
                        lang,
                        "Open Windows installed apps",
                        "Abrir aplicaciones instaladas de Windows"
                    ))
                    .clicked()
                {
                    self.launch(
                        Tool::Apps,
                        tr!(lang, "Installed apps", "Aplicaciones instaladas"),
                    );
                }
            });
            if !open {
                self.app_details = None;
            }
        }
        if self.busy.is_some() && self.investigation_progress.is_none() {
            ctx.request_repaint_after(Duration::from_millis(200));
        }
    }
}
impl Drop for CleanApp {
    fn drop(&mut self) {
        self.cancel.store(true, Ordering::Relaxed);
    }
}
fn panel(ui: &mut egui::Ui, tint: Color32, add: impl FnOnce(&mut egui::Ui)) {
    let fill = if tint == Color32::WHITE {
        Color32::from_rgba_unmultiplied(30, 35, 48, 242)
    } else {
        Color32::from_rgb(39, 37, 42)
    };
    egui::Frame::new()
        .fill(fill)
        .stroke(Stroke::new(1.0_f32, BORDER))
        .corner_radius(17)
        .inner_margin(18)
        .show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            add(ui);
        });
}
fn primary(ui: &mut egui::Ui, text: &str, enabled: bool) -> egui::Response {
    let response = ui.add_enabled(
        enabled,
        egui::Button::new(RichText::new(text).strong().color(NAV))
            .fill(PURPLE)
            .corner_radius(10),
    );
    let motion = crate::design::motion_enabled(ui.ctx());
    let hover = ui.ctx().animate_bool_with_time(
        response.id.with("action-hover"),
        response.hovered() && response.enabled(),
        if motion { 0.18 } else { 0. },
    );
    let press = ui.ctx().animate_bool_with_time(
        response.id.with("action-press"),
        response.is_pointer_button_down_on(),
        if motion { 0.10 } else { 0. },
    );
    if hover > 0. || press > 0. {
        ui.painter().rect_stroke(
            response.rect.shrink(1. + press),
            9,
            Stroke::new(
                1_f32,
                Color32::from_white_alpha((hover * 105. + press * 40.) as u8),
            ),
            egui::StrokeKind::Inside,
        );
        let y = response.rect.top() + 2. + press;
        ui.painter().line_segment(
            [
                egui::pos2(response.rect.left() + 12., y),
                egui::pos2(response.rect.right() - 12., y),
            ],
            Stroke::new(1_f32, Color32::from_white_alpha((hover * 90.) as u8)),
        );
    }
    response.on_hover_cursor(egui::CursorIcon::PointingHand)
}
fn tile(
    ui: &mut egui::Ui,
    lang: Language,
    title: &str,
    detail: &str,
    color: Color32,
    action: impl FnOnce(),
) {
    panel(ui, Color32::WHITE, |ui| {
        ui.horizontal(|ui| {
            ui.colored_label(color, "●");
            ui.vertical(|ui| {
                ui.set_width((ui.available_width() - 120.).max(270.));
                ui.label(RichText::new(title).strong().size(16.));
                ui.label(RichText::new(detail).small().color(MUTED));
            });
            if ui.button(tr!(lang, "Open  →", "Abrir  →")).clicked() {
                action();
            }
        });
    });
}
fn metric(ui: &mut egui::Ui, title: &str, value: &str, detail: &str, ratio: f32, color: Color32) {
    panel(ui, Color32::WHITE, |ui| {
        ui.label(RichText::new(title).size(10.).strong().color(MUTED));
        ui.label(RichText::new(value).size(25.).color(INK));
        ui.add(egui::Label::new(RichText::new(detail).size(11.).color(MUTED)).truncate());
        ui.add_space(8.);
        ui.add(
            egui::ProgressBar::new(ui.ctx().animate_value_with_time(
                egui::Id::new(("metric", title)),
                ratio.clamp(0., 1.),
                if !crate::design::motion_enabled(ui.ctx()) {
                    0.
                } else {
                    0.35
                },
            ))
            .desired_height(4.)
            .fill(color),
        );
    });
}
fn sparkline(p: &egui::Painter, r: egui::Rect, values: &[f32]) {
    if values.len() < 2 {
        return;
    }
    let points = values
        .iter()
        .enumerate()
        .map(|(i, v)| {
            egui::pos2(
                r.left() + r.width() * i as f32 / (values.len() - 1) as f32,
                r.bottom() - r.height() * v.clamp(0., 100.) / 100.,
            )
        })
        .collect::<Vec<_>>();
    p.add(egui::Shape::line(points, Stroke::new(2.0_f32, PURPLE)));
}
fn system_drive(s: &Snapshot) -> Option<&model::Drive> {
    s.drives
        .iter()
        .find(|d| d.mount.to_ascii_lowercase().starts_with("c:"))
        .or_else(|| s.drives.first())
}
fn option_bool(b: Option<bool>, lang: Language) -> &'static str {
    match b {
        Some(true) => tr!(lang, "On", "Activado"),
        Some(false) => tr!(lang, "Off", "Desactivado"),
        None => tr!(lang, "Unavailable", "No disponible"),
    }
}
fn verdict_label(v: Verdict, lang: Language) -> &'static str {
    match v {
        Verdict::NoDetectionsReported => tr!(
            lang,
            "No detections reported for this target",
            "No se informaron detecciones en este destino"
        ),
        Verdict::ReviewRequired => tr!(
            lang,
            "Review required: detection or scan error",
            "Revisión necesaria: detección o error del análisis"
        ),
        Verdict::Incomplete => tr!(
            lang,
            "Incomplete scan: no clean verdict",
            "Análisis incompleto: no se puede considerar limpio"
        ),
    }
}
fn activity_path() -> Option<PathBuf> {
    vault::root()
        .ok()?
        .parent()
        .map(|p| p.join("activity.json"))
}
fn load_activity() -> Vec<Activity> {
    activity_path()
        .and_then(|p| std::fs::read(p).ok())
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default()
}
fn dark_caption(cc: &eframe::CreationContext<'_>) {
    #[cfg(windows)]
    {
        use raw_window_handle::{HasWindowHandle, RawWindowHandle};
        #[link(name = "dwmapi")]
        unsafe extern "system" {
            fn DwmSetWindowAttribute(
                hwnd: *mut std::ffi::c_void,
                attribute: u32,
                value: *const std::ffi::c_void,
                size: u32,
            ) -> i32;
        }
        if let Ok(handle) = cc.window_handle()
            && let RawWindowHandle::Win32(h) = handle.as_raw()
        {
            let dark = 1_u32;
            let round = 2_u32;
            let color = 0x001d1310_u32;
            for (attribute, value) in [(20, &dark), (33, &round), (35, &color)] {
                unsafe {
                    DwmSetWindowAttribute(
                        h.hwnd.get() as *mut _,
                        attribute,
                        (value as *const u32).cast(),
                        4,
                    );
                }
            }
        }
    }
}

fn draw_mark(p: &egui::Painter, c: egui::Pos2, size: f32, color: Color32) {
    p.add(egui::Shape::line(
        vec![
            c + Vec2::new(-size, 0.),
            c + Vec2::new(-size * 0.2, size * 0.7),
            c + Vec2::new(size, -size * 0.6),
        ],
        Stroke::new((size * 0.16).max(2.), color),
    ));
}
