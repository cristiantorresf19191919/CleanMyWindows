use super::*;
use cleanmywindows::investigation::{self, Category, Context, Options, Progress, Report};

fn phase(p: &Progress, lang: Language) -> String {
    match p.phase {
        "observing" => trf!(
            lang,
            "Observing CPU/GPU · {} / {} seconds",
            "Observando CPU/GPU · {} / {} segundos",
            p.elapsed,
            p.target
        ),
        "metadata" => tr!(
            lang,
            "Reading process, startup and network snapshots…",
            "Consultando procesos, inicio y conexiones…"
        )
        .into(),
        "correlating" => tr!(
            lang,
            "Correlating process identities and launch paths…",
            "Relacionando identidades de procesos y rutas de inicio…"
        )
        .into(),
        "provenance" => tr!(
            lang,
            "Checking bounded file signatures and SHA-256…",
            "Revisando firmas y SHA-256 con límites de lectura…"
        )
        .into(),
        "defender" => tr!(
            lang,
            "Defender is checking selected candidates without requested remediation…",
            "Defender revisa candidatos sin solicitar corrección…"
        )
        .into(),
        _ => tr!(
            lang,
            "Preparing investigation…",
            "Preparando investigación…"
        )
        .into(),
    }
}
fn headline(report: &Report, lang: Language) -> (&'static str, Color32) {
    if report.active_mining_detection() {
        return (
            tr!(
                lang,
                "Defender reports an active mining threat",
                "Defender informa de una amenaza de minería activa"
            ),
            RED,
        );
    }
    if report.detections.iter().any(|d| d.active == Some(true)) {
        return (
            tr!(
                lang,
                "Defender reports an active threat; review required",
                "Defender informa de una amenaza activa; requiere revisión"
            ),
            RED,
        );
    }
    if report
        .file_scans
        .iter()
        .any(|s| s.result == "review_required")
    {
        return (
            tr!(
                lang,
                "A Defender file check requires review",
                "Una revisión de Defender requiere atención"
            ),
            AMBER,
        );
    }
    if !report.completed
        || report.cancelled
        || report.file_scans.iter().any(|s| s.result == "incomplete")
    {
        return (
            tr!(lang, "Investigation incomplete", "Investigación incompleta"),
            AMBER,
        );
    }
    if report.mining_count() > 0 {
        return (
            tr!(
                lang,
                "Mining-related indicators need review",
                "Hay indicios relacionados con minería para revisar"
            ),
            AMBER,
        );
    }
    if !report.visibility.is_empty() {
        return (
            tr!(
                lang,
                "Process-list discrepancies need review",
                "Hay diferencias entre listas de procesos para revisar"
            ),
            AMBER,
        );
    }
    if report.coverage.process_metadata == 0 {
        return (
            tr!(
                lang,
                "Visibility is insufficient for a conclusion",
                "La visibilidad es insuficiente para concluir"
            ),
            AMBER,
        );
    }
    if report.hotspot_count() > 0 {
        return (
            tr!(
                lang,
                "Resource hotspots found; no mining-specific indicators observed",
                "Hay cargas elevadas; no se observaron indicios específicos de minería"
            ),
            PURPLE,
        );
    }
    (
        tr!(
            lang,
            "No mining-specific indicators in this observation",
            "No se observaron indicios específicos de minería"
        ),
        INK,
    )
}
fn cue_text(cue: &str, lang: Language) -> &'static str {
    match cue {
        "stratum" => tr!(
            lang,
            "Mining-protocol URI in observed launch arguments. This suggests mining activity, not whether it was authorized.",
            "URI de protocolo de minería en los argumentos observados. Sugiere actividad de minería, no si estaba autorizada."
        ),
        "mining_arguments" => tr!(
            lang,
            "A combination of mining-related command options was observed.",
            "Se observó una combinación de opciones relacionadas con minería."
        ),
        "miner_name" => tr!(
            lang,
            "The executable name matches known mining software. A name can be changed or used legitimately; it is a weak indicator alone.",
            "El nombre coincide con software de minería conocido. Puede cambiarse o usarse legítimamente; por sí solo es un indicio débil."
        ),
        _ => tr!(
            lang,
            "An investigation indicator requires review.",
            "Un indicio de la investigación requiere revisión."
        ),
    }
}
impl CleanApp {
    pub(super) fn start_investigation(&mut self, ctx: &egui::Context) {
        if self.busy.is_some() {
            return;
        }
        let lang = self.language;
        self.investigation = None;
        self.investigation_progress = Some(Progress {
            phase: "metadata",
            elapsed: 0,
            target: self.investigation_seconds,
        });
        let options = Options {
            seconds: self.investigation_seconds,
            context: self.investigation_context,
            scan_candidates: self.investigation_scan_files,
        };
        let tx = self.tx.clone();
        let wake = ctx.clone();
        self.worker(
            ctx,
            tr!(lang, "Resource investigation", "Investigación de recursos"),
            move |stop| {
                Message::Investigation(
                    investigation::run(options, &stop, |p| {
                        let _ = tx.try_send(Message::InvestigationProgress(p));
                        wake.request_repaint();
                    })
                    .map(Box::new),
                )
            },
        );
    }
    pub(super) fn investigation_summary(&mut self, ui: &mut egui::Ui) {
        let lang = self.language;
        crate::design::card(ui, PURPLE, |ui| {
            ui.horizontal_wrapped(|ui| {
                ui.label(
                    RichText::new(tr!(
                        lang,
                        "Investigate hidden resource use",
                        "Investiga el consumo de recursos"
                    ))
                    .strong(),
                );
                if ui
                    .button(tr!(lang, "Review investigation  →", "Ver investigación  →"))
                    .clicked()
                {
                    self.page = Page::Investigate;
                }
            });
            if let Some(p) = &self.investigation_progress {
                ui.label(phase(p, lang));
            } else if let Some(r) = &self.investigation {
                let (text, color) = headline(r, lang);
                ui.colored_label(color, text);
                ui.label(
                    RichText::new(trf!(
                        lang,
                        "Saved observation: {} · {:.0}s",
                        "Observación guardada: {} · {:.0}s",
                        r.created_at,
                        r.elapsed_seconds
                    ))
                    .small()
                    .color(MUTED),
                );
            } else {
                ui.label(RichText::new(tr!(lang,"CPU/GPU behavior, process identity, startup paths, file provenance and targeted Defender checks. Included in Smart Scan by default.","Actividad CPU/GPU, identidad de procesos, rutas de inicio, firmas de archivos y revisiones selectivas de Defender. Incluido en el análisis por defecto.")).color(MUTED));
            }
        });
    }
    pub(super) fn investigate(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        let lang = self.language;
        crate::design::card(ui, PURPLE, |ui| {
            ui.label(
                RichText::new(tr!(
                    lang,
                    "RESOURCE & MINING INVESTIGATION",
                    "INVESTIGACIÓN DE RECURSOS Y MINERÍA"
                ))
                .small()
                .color(PURPLE),
            );
            ui.label(
                RichText::new(tr!(
                    lang,
                    "Measure first. Then connect the clues.",
                    "Primero mide. Después une las pistas."
                ))
                .size(27.)
                .strong(),
            );
            ui.label(RichText::new(tr!(lang,"High usage can come from games, browsers, creative work or a miner. This investigation keeps those possibilities separate.","Un juego, navegador, tarea creativa o minero pueden consumir recursos. Esta investigación distingue las posibilidades.")).color(MUTED));
            ui.add_space(12.);
            ui.add_enabled_ui(self.busy.is_none(), |ui| {
                ui.horizontal_wrapped(|ui| {
                    ui.label(tr!(lang, "Observe for", "Observar durante"));
                    ui.add(
                        egui::DragValue::new(&mut self.investigation_seconds)
                            .range(30..=300)
                            .suffix(" s"),
                    );
                    egui::ComboBox::from_id_salt("investigation_context")
                        .selected_text(context_text(self.investigation_context, lang))
                        .show_ui(ui, |ui| {
                            for c in [Context::General, Context::Idle, Context::Gaming] {
                                ui.selectable_value(
                                    &mut self.investigation_context,
                                    c,
                                    context_text(c, lang),
                                );
                            }
                        });
                });
                ui.checkbox(
                    &mut self.investigation_scan_files,
                    tr!(
                        lang,
                        "Check up to two flagged files with Defender (detection only)",
                        "Revisar hasta dos archivos señalados con Defender (solo detección)"
                    ),
                );
                if primary(
                    ui,
                    tr!(lang, "Start investigation", "Iniciar investigación"),
                    true,
                )
                .clicked()
                {
                    self.start_investigation(ctx);
                }
            });
            ui.label(RichText::new(tr!(lang,"Observation runs in the background. Metadata checks and optional Defender checks add time. Cancel stops this investigation's workers; no scanned process is terminated.","La observación se realiza en segundo plano. Los metadatos y Defender pueden añadir tiempo. Cancelar detiene los trabajadores de la investigación, sin finalizar los procesos analizados.")).small().color(MUTED));
            ui.label(RichText::new(tr!(lang,"CleanMyWindows requests no threat removal or security-setting changes. Windows real-time protection and its configured cloud services remain independent.","CleanMyWindows no solicita eliminar amenazas ni cambiar la seguridad. La protección en tiempo real y los servicios en la nube configurados de Windows son independientes.")).small().color(MUTED));
            if let Some(p) = &self.investigation_progress {
                ui.add_space(10.);
                ui.colored_label(PURPLE, phase(p, lang));
                ui.add(
                    egui::ProgressBar::new(
                        (p.elapsed as f32 / p.target.max(1) as f32).clamp(0., 1.),
                    )
                    .text(tr!(
                        lang,
                        "Observation time · not a threat percentage",
                        "Tiempo observado · no es un porcentaje de amenazas"
                    )),
                );
            }
        });
        let Some(report) = self.investigation.clone() else {
            return;
        };
        ui.add_space(16.);
        let (title, color) = headline(&report, lang);
        crate::design::card(ui, color, |ui| {
            ui.label(RichText::new(title).size(23.).strong().color(color));
            ui.label(trf!(
                lang,
                "{} · {:.0}s observed · {} · {} logical CPUs",
                "{} · {:.0}s observados · {} · {} CPU lógicas",
                report.created_at,
                report.elapsed_seconds,
                context_text(report.context, lang),
                report.logical_cores
            ));
            ui.label(RichText::new(tr!(lang,"This is evidence-based triage, not a clean certificate. Unsigned files, high usage and a network connection alone are not malware verdicts. A valid signature does not rule out compromise or injected code.","Es una revisión basada en indicios, no un certificado de limpieza. Un archivo sin firma, un consumo alto o una conexión no prueban malware. Una firma válida no descarta manipulación ni código inyectado.")).color(MUTED));
            investigation_chart(ui, &report, lang);
            ui.horizontal_wrapped(|ui|{
                ui.label(trf!(lang,"{} mining-related indicators","{} indicios relacionados con minería",report.mining_count()));
                ui.label(trf!(lang,"{} resource hotspots","{} cargas elevadas",report.hotspot_count()));
                if ui.button(tr!(lang,"Save local report","Guardar informe local")).clicked(){
                    match investigation::report_path().and_then(|p|p.parent().map(|base|base.join(format!("investigation-report-{}.json",chrono::Local::now().format("%Y%m%d-%H%M%S")))).ok_or_else(||"Report directory unavailable".to_string())).and_then(|p|{vault::save_json(&p,&report)?;Ok(p)}){
                        Ok(path)=>{ui.ctx().copy_text(path.display().to_string());self.notice=Some((tr!(lang,"Local report saved; its path was copied. It contains process paths and network endpoints—review it before sharing.","Informe local guardado; ruta copiada. Contiene rutas de procesos y conexiones: revísalo antes de compartirlo.").into(),false));},
                        Err(e)=>self.notice=Some((e,true)),
                    }
                }
            });
            ui.label(RichText::new(tr!(lang,"Reports stay on this PC. No file, hash, report or raw command line is uploaded by this app. Raw command lines, wallet values and credentials are omitted from reports.","Los informes permanecen en este PC. Esta app no sube archivos, hashes, informes ni líneas de comandos. Se omiten comandos completos, valores de billeteras y credenciales.")).small().color(MUTED));
        });
        ui.add_space(14.);
        crate::design::card(ui, GREEN, |ui| {
            ui.heading(tr!(
                lang,
                "Visibility & coverage",
                "Visibilidad y cobertura"
            ));
            ui.label(trf!(lang,"{} sampled process identities · {} with metadata · {} with visible paths · {} with readable launch arguments","{} identidades muestreadas · {} con metadatos · {} con rutas visibles · {} con argumentos legibles",report.coverage.observed_processes,report.coverage.process_metadata,report.coverage.paths_visible,report.coverage.commands_visible));
            ui.label(trf!(
                lang,
                "{} CPU samples · {} GPU samples · {} TCP snapshots · {} files inspected",
                "{} muestras CPU · {} muestras GPU · {} instantáneas TCP · {} archivos revisados",
                report.coverage.samples,
                report.coverage.gpu_samples,
                report.coverage.network_snapshots,
                report.coverage.provenance_files
            ));
            ui.label(trf!(lang,"{:.0}s of valid sample intervals · {} long sampling gaps · {} lower-ranked process rows omitted from the saved report","{:.0}s de intervalos válidos · {} pausas largas · {} filas de menor prioridad omitidas del informe",report.coverage.valid_seconds,report.coverage.gaps,report.coverage.report_omitted));
            ui.label(trf!(lang,"Startup/services/tasks snapshot complete: {} · Defender status readable: {}","Instantánea de inicio/servicios/tareas completa: {} · Estado de Defender legible: {}",yes_no(report.coverage.persistence_checked,lang),yes_no(report.coverage.defender_checked,lang)));
            ui.collapsing(tr!(lang,"What this cannot establish","Lo que no puede determinar"),|ui|{
                ui.label(tr!(lang,"Hidden/kernel processes, memory-only injection, dormant or evasive miners, and individual browser tabs may be missed. Two TCP snapshots do not inspect TLS, packets, DNS, proxies or encrypted mining. File signatures/hashes describe the current file on disk, not the process's memory. Repeat during a slowdown and while idle.","Puede omitir procesos ocultos o del núcleo, inyección en memoria, mineros inactivos o evasivos y pestañas individuales. Dos instantáneas TCP no inspeccionan TLS, paquetes, DNS, proxies ni minería cifrada. Las firmas y hashes describen el archivo actual en disco, no la memoria del proceso. Repite durante la lentitud y en reposo."));
            });
            if !report.errors.is_empty() {
                ui.collapsing(
                    tr!(
                        lang,
                        "Collection gaps (technical details)",
                        "Datos incompletos (detalles técnicos)"
                    ),
                    |ui| {
                        for e in &report.errors {
                            ui.label(e);
                        }
                    },
                );
            }
        });
        ui.add_space(14.);
        crate::design::card(ui, PURPLE, |ui| {
            ui.heading(tr!(lang, "Defender evidence", "Indicios de Defender"));
            // The independent enumeration cross-check is displayed separately
            // from Defender's own malware findings.
            ui.label(trf!(
                lang,
                "Real-time protection: {} · Signature age: {}",
                "Protección en tiempo real: {} · Antigüedad de firmas: {}",
                match report.realtime {
                    Some(v) => yes_no(v, lang),
                    None => tr!(lang, "Unavailable", "No disponible"),
                },
                report
                    .signature_age
                    .map(|a| trf!(lang, "{a} days", "{a} días"))
                    .unwrap_or_else(|| tr!(lang, "Unavailable", "No disponible").into())
            ));
            for d in &report.detections {
                ui.label(format!(
                    "{} · {}",
                    d.name,
                    match d.active {
                        Some(true) => tr!(lang, "reported active", "se informa activa"),
                        Some(false) =>
                            tr!(lang, "inactive history entry", "entrada histórica inactiva"),
                        None => tr!(lang, "activity unknown", "actividad desconocida"),
                    }
                ));
            }
            if report.detections.is_empty() {
                ui.label(tr!(lang,"No threat-history entries were returned in this collection. Check coverage and file-scan results separately.","No se recibieron entradas del historial en esta consulta. Revisa por separado la cobertura y los análisis de archivos."));
            }
            for scan in &report.file_scans {
                ui.collapsing(
                    format!("{} · {}", scan_label(&scan.result, lang), scan.path),
                    |ui| {
                        ui.label(trf!(
                            lang,
                            "Exit code: {:?} · {:.0}s · cancelled/timed out: {}",
                            "Código de salida: {:?} · {:.0}s · cancelado/agotado: {}",
                            scan.exit_code,
                            scan.seconds,
                            yes_no(scan.cancelled, lang)
                        ));
                        ui.label(scan.output.chars().take(8000).collect::<String>());
                    },
                );
            }
            if report.file_scans.is_empty() {
                ui.label(tr!(lang,"No targeted file scan was performed in this report. A lack of behavioral indicators is not an antivirus scan result.","Este informe no incluye análisis selectivos de archivos. La ausencia de indicios de comportamiento no es un resultado de antivirus."));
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
        ui.add_space(14.);
        self.visibility_panel(ui, &report);
        for item in &report.persistence_indicators {
            ui.add_space(10.);
            panel(ui, Color32::WHITE, |ui| {
                ui.label(
                    RichText::new(trf!(
                        lang,
                        "Registered launch indicator: {}",
                        "Indicio en registro de inicio: {}",
                        item.name
                    ))
                    .strong()
                    .color(AMBER),
                );
                ui.label(format!("{} · {}", item.kind, item.path));
                for cue in &item.cues {
                    ui.label(cue_text(cue, lang));
                }
                ui.label(RichText::new(tr!(lang,"Registration does not establish that it ran in this observation. Run-key enabled state is not verified here.","El registro no demuestra que se ejecutara durante la observación. Aquí no se verifica si la entrada Run está habilitada.")).small().color(MUTED));
            });
        }
        ui.add_space(18.);
        ui.heading(tr!(lang, "Process evidence", "Indicios por proceso"));
        ui.collapsing(tr!(lang,"App-group CPU load · catches distributed worker usage","Carga CPU por app · incluye procesos distribuidos"),|ui|{
            ui.label(tr!(lang,"Averages cover the whole observed window, including time when a worker was absent. Shared executable paths are grouped; unknown paths use process names. Browser groups can include many unrelated tabs.","Los promedios cubren toda la ventana, incluido el tiempo sin un trabajador. Se agrupan rutas iguales; si no hay ruta, se usan nombres. Un navegador puede incluir pestañas no relacionadas."));
            for group in &report.app_groups {ui.colored_label(if group.resource_hotspot{PURPLE}else{MUTED},trf!(lang,"{} · {:.1}% CPU · {} observed identities","{} · {:.1}% CPU · {} identidades observadas",group.name,group.cpu_window_average,group.identities));}
        });
        ui.add(egui::TextEdit::singleline(&mut self.filter).hint_text(tr!(
            lang,
            "Filter by process name or PID",
            "Filtrar por nombre o PID"
        )));
        let filter = self.filter.to_lowercase();
        for p in report.findings.iter().filter(|p| {
            filter.is_empty()
                || p.name.to_lowercase().contains(&filter)
                || p.identity.pid.to_string() == filter
        }) {
            let color = match p.category {
                Category::MiningIndicators => AMBER,
                Category::ResourceHotspot => PURPLE,
                Category::Observed => MUTED,
            };
            let title = format!(
                "{} · PID {} · CPU {:.1}% · GPU {}",
                p.name,
                p.identity.pid,
                p.cpu_average,
                p.gpu_average
                    .map(|v| format!("{v:.1}%"))
                    .unwrap_or_else(|| "—".into())
            );
            ui.collapsing(RichText::new(title).color(color),|ui|{
                ui.label(match p.category{Category::MiningIndicators=>tr!(lang,"Mining-related indicator; authorization and maliciousness require review.","Indicio relacionado con minería; requiere revisar autorización y posible malware."),Category::ResourceHotspot=>tr!(lang,"Sustained resource workload. This alone does not identify mining.","Carga sostenida de recursos. Por sí sola no identifica minería."),Category::Observed=>tr!(lang,"Observed process; no specific mining indicator was collected.","Proceso observado; no se recogieron indicios específicos de minería.")});
                ui.label(trf!(lang,"{:.0}s valid CPU observation · peak {:.1}% · {:.0}s at or above 10% of total machine CPU · peak RAM {}","{:.0}s válidos de CPU · pico {:.1}% · {:.0}s con al menos 10% de CPU total · pico de RAM {}",p.observed_seconds,p.cpu_peak,p.cpu_busy_seconds,model::bytes(p.memory_peak)));
                ui.label(trf!(lang,"Busiest GPU-engine peak: {} · compute-tagged engine peak: {} · outside foreground process tree: {}","Pico del motor GPU más ocupado: {} · pico del motor etiquetado de cómputo: {} · fuera del árbol del proceso en primer plano: {}",p.gpu_peak.map(|v|format!("{v:.1}%")).unwrap_or_else(||"—".into()),p.compute_peak.map(|v|format!("{v:.1}%")).unwrap_or_else(||"—".into()),p.background_fraction.map(|v|format!("{:.0}%",v*100.)).unwrap_or_else(||"—".into())));
                for cue in &p.cues{ui.colored_label(AMBER,cue_text(cue,lang));}
                ui.label(trf!(lang,"Parent observed: {}","Proceso padre observado: {}",if p.parent.is_empty(){tr!(lang,"Unavailable","No disponible")}else{&p.parent}));
                ui.label(if p.path.is_empty(){tr!(lang,"Executable path unavailable; visibility is limited.","Ruta del ejecutable no disponible; visibilidad limitada.")}else{&p.path});
                if let Some(file)=&p.provenance{
                    ui.label(trf!(lang,"Signature result: {} · provenance only","Resultado de firma: {} · solo procedencia",file.signature));
                    if !file.publisher.is_empty(){ui.label(&file.publisher);}
                    if !file.sha256.is_empty(){ui.monospace(format!("SHA-256 {}",file.sha256));}
                    if !file.error.is_empty(){ui.label(&file.error);}
                }else{ui.label(tr!(lang,"File provenance was not established within this report's budget.","No se pudo establecer la procedencia del archivo con los límites de este informe."));}
                if !p.persistence.is_empty(){ui.label(tr!(lang,"Launch entries using the same executable path (not proof this instance came from them):","Entradas con la misma ruta del ejecutable (no demuestra que iniciaran esta instancia):"));for a in &p.persistence{ui.label(format!("{} · {}",a.kind,a.name));}}
                if !p.connections.is_empty(){ui.label(tr!(lang,"Established TCP endpoints in the final snapshot:","Conexiones TCP establecidas en la instantánea final:"));for c in &p.connections{ui.monospace(format!("{}:{}",c.address,c.port));}}
                if !p.path.is_empty()&&ui.button(tr!(lang,"Choose this file for a detection-only check","Elegir este archivo para una revisión de detección")).clicked(){self.threat_target=p.path.clone();self.page=Page::Protection;}
            });
        }
        ui.add_space(18.);
        crate::design::card(ui, GREEN, |ui| {
            ui.heading(tr!(
                lang,
                "Other slowdown explanations to compare",
                "Otras causas de lentitud para comparar"
            ));
            ui.label(trf!(
                lang,
                "AC power reported: {} · graphics adapters: {}",
                "Alimentación conectada informada: {} · adaptadores gráficos: {}",
                match report.ac_power {
                    Some(v) => yes_no(v, lang),
                    None => tr!(lang, "Unavailable", "No disponible"),
                },
                report.gpus.join(", ")
            ));
            ui.label(tr!(lang,"A game may be using the integrated GPU, compiling shaders, waiting on storage, or hitting power/thermal limits. This report does not measure frame times or establish thermal throttling. Reproduce the slowdown, then compare the process workload and GPU adapter in the game's settings.","Un juego puede usar la GPU integrada, compilar shaders, esperar al disco o alcanzar límites térmicos o de energía. Este informe no mide tiempos de fotograma ni demuestra limitación térmica. Reproduce la lentitud y compara las cargas y el adaptador elegido por el juego."));
            for (name, temp) in &report.temperatures {
                ui.label(format!("{name}: {temp:.0} °C"));
            }
            if report.temperatures.is_empty() {
                ui.label(tr!(lang,"Hardware temperature sensors were not exposed; no temperature conclusion is made.","Los sensores de temperatura no estuvieron disponibles; no se concluye sobre la temperatura."));
            }
        });
    }
    fn visibility_panel(&mut self, ui: &mut egui::Ui, report: &Report) {
        let lang = self.language;
        crate::design::card(ui, PURPLE, |ui| {
            ui.heading(tr!(
                lang,
                "Process visibility cross-check",
                "Comprobación de visibilidad de procesos"
            ));
            ui.label(trf!(lang,"{} independent native snapshots · {} identity-verification misses across those snapshots","{} instantáneas nativas independientes · {} intentos de identidad no verificables",report.coverage.native_snapshots,report.coverage.native_identity_misses));
            ui.label(tr!(lang,"Compares native Windows enumeration with the telemetry list. A discrepancy is retained only after three consecutive snapshots spanning at least 15 seconds, with a live, stable process creation time. Access-denied identities and ordinary process churn are not labelled hidden viruses.","Compara la enumeración nativa de Windows con la telemetría. Solo conserva diferencias tras tres instantáneas consecutivas durante al menos 15 segundos, con un proceso vivo e identidad estable. Los accesos denegados y los procesos transitorios no se etiquetan como virus ocultos."));
            if report.visibility.is_empty() {
                ui.label(if report.coverage.native_snapshots>=3{tr!(lang,"No persistent process-list discrepancy was observed. This does not rule out a rootkit or an attacker hiding from both interfaces.","No se observaron diferencias persistentes. Esto no descarta un rootkit ni un atacante oculto a ambas interfaces.")}else{tr!(lang,"Too few native snapshots were available for this cross-check.","No hubo suficientes instantáneas nativas para esta comprobación.")});
            }
            for gap in &report.visibility {
                ui.add_space(8.);
                ui.colored_label(AMBER, format!("{} · PID {}", gap.name, gap.identity.pid));
                ui.label(trf!(
                    lang,
                    "{} · {} consecutive snapshots · {:.0}s span",
                    "{} · {} instantáneas consecutivas · intervalo de {:.0}s",
                    if gap.source == "native_only" {
                        tr!(lang, "Native list only", "Solo en lista nativa")
                    } else {
                        tr!(lang, "Telemetry list only", "Solo en telemetría")
                    },
                    gap.consecutive_snapshots,
                    gap.span_seconds
                ));
                ui.label(tr!(lang,"This needs review; it is not proof of a hidden or malicious process. Provider behavior, permissions and timing can differ. Both interfaces still depend on Windows and can be deceived by a sufficiently privileged attacker.","Requiere revisión; no demuestra un proceso oculto o malicioso. Los proveedores, permisos y tiempos pueden diferir. Ambas interfaces dependen de Windows y un atacante con privilegios suficientes puede engañarlas."));
                if !gap.path.is_empty() {
                    ui.label(&gap.path);
                    if ui
                        .button(tr!(
                            lang,
                            "Choose this file for Defender review",
                            "Elegir este archivo para revisar con Defender"
                        ))
                        .clicked()
                    {
                        self.threat_target = gap.path.clone();
                        self.page = Page::Protection;
                    }
                }
            }
        });
    }
}
fn context_text(c: Context, lang: Language) -> &'static str {
    match c {
        Context::General => tr!(lang, "General use", "Uso general"),
        Context::Idle => tr!(
            lang,
            "I intended the PC to be idle",
            "Se esperaba que el PC estuviera en reposo"
        ),
        Context::Gaming => tr!(
            lang,
            "Gaming / slowdown reproduction",
            "Juego / reproducción de lentitud"
        ),
    }
}
fn yes_no(v: bool, lang: Language) -> &'static str {
    if v {
        tr!(lang, "Yes", "Sí")
    } else {
        tr!(lang, "No", "No")
    }
}
fn scan_label(s: &str, lang: Language) -> &'static str {
    match s {
        "no_detections_reported" => tr!(
            lang,
            "No detections reported for this file",
            "Sin detecciones informadas para este archivo"
        ),
        "review_required" => tr!(lang, "Review required", "Revisión necesaria"),
        _ => tr!(
            lang,
            "Incomplete / unavailable",
            "Incompleto / no disponible"
        ),
    }
}
fn investigation_chart(ui: &mut egui::Ui, report: &Report, lang: Language) {
    ui.horizontal(|ui| {
        ui.colored_label(PURPLE, "— CPU");
        ui.colored_label(
            GREEN,
            tr!(lang, "— busiest GPU engine", "— motor GPU más ocupado"),
        );
    });
    let (rect, _) =
        ui.allocate_exact_size(Vec2::new(ui.available_width(), 105.), egui::Sense::hover());
    let rect = rect.shrink2(Vec2::new(4., 9.));
    for fraction in [0., 0.5, 1.] {
        let y = rect.bottom() - rect.height() * fraction;
        ui.painter().line_segment(
            [egui::pos2(rect.left(), y), egui::pos2(rect.right(), y)],
            Stroke::new(1_f32, BORDER),
        );
    }
    let span = report.timeline.last().map_or(1., |p| p.seconds).max(1.);
    let reveal = crate::design::settle(
        ui.ctx(),
        ui.id().with("investigation-chart-reveal"),
        &report.created_at,
        0.50,
    );
    let painter = ui.painter().with_clip_rect(
        egui::Rect::from_min_max(
            rect.min,
            egui::pos2(rect.left() + rect.width() * reveal, rect.bottom()),
        )
        .intersect(ui.clip_rect()),
    );
    for (a, b) in report
        .timeline
        .iter()
        .zip(report.timeline.iter().skip(1))
        .filter(|(a, b)| b.seconds - a.seconds <= 5.)
    {
        for channel in 0..2 {
            let value = |p: &investigation::Point| if channel == 0 { Some(p.cpu) } else { p.gpu };
            if let (Some(av), Some(bv)) = (value(a), value(b)) {
                let point = |t: f64, v: f32| {
                    egui::pos2(
                        rect.left() + rect.width() * (t / span) as f32,
                        rect.bottom() - rect.height() * v.clamp(0., 100.) / 100.,
                    )
                };
                painter.line_segment(
                    [point(a.seconds, av), point(b.seconds, bv)],
                    Stroke::new(1.5_f32, if channel == 0 { PURPLE } else { GREEN }),
                );
            }
        }
    }
}
