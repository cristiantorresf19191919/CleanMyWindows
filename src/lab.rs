use super::*;
use cleanmywindows::pulse::{Baseline, Report};

fn data_path(name: &str) -> Result<PathBuf, String> {
    vault::root()?
        .parent()
        .map(|p| p.join(name))
        .ok_or_else(|| "Local data folder unavailable".into())
}
pub(super) fn load_motion() -> bool {
    data_path("interface-motion.json")
        .ok()
        .and_then(|p| std::fs::read(p).ok())
        .and_then(|b| serde_json::from_slice::<bool>(&b).ok())
        .unwrap_or(true)
        && !crate::design::reduced_motion()
}
pub(super) fn save_motion(enabled: bool) -> Result<(), String> {
    vault::save_json(&data_path("interface-motion.json")?, &enabled)
}
pub(super) fn load_baseline() -> Option<Baseline> {
    let p = data_path("performance-baseline.json").ok()?;
    if std::fs::metadata(&p).ok()?.len() > 16_384 {
        return None;
    }
    let baseline: Baseline = serde_json::from_slice(&std::fs::read(p).ok()?).ok()?;
    baseline.valid().then_some(baseline)
}

pub(super) fn navigation(
    ui: &mut egui::Ui,
    index: usize,
    label: &str,
    selected: bool,
    motion: bool,
) -> egui::Response {
    let (r, response) =
        ui.allocate_exact_size(Vec2::new(ui.available_width(), 39.), egui::Sense::click());
    let t = ui.ctx().animate_bool_with_time(
        response.id.with("nav"),
        selected || response.hovered(),
        if motion { 0.18 } else { 0. },
    );
    ui.painter().rect_filled(
        r,
        12,
        Color32::from_rgb(
            (20. + 32. * t) as u8,
            (25. + 21. * t) as u8,
            (36. + 9. * t) as u8,
        ),
    );
    let color = if selected { PURPLE } else { MUTED };
    let selection = ui.ctx().animate_bool_with_time(
        response.id.with("selection"),
        selected,
        if motion { 0.24 } else { 0. },
    );
    if selection > 0. {
        ui.painter().rect_filled(
            egui::Rect::from_center_size(
                r.left_center() + Vec2::new(1.5, 0.),
                Vec2::new(3., 17. * selection),
            ),
            2,
            PURPLE,
        );
    }
    let center = r.left_center() + Vec2::new(23., 0.);
    glyph(
        ui.painter(),
        center,
        if index == 2 {
            11
        } else if index > 2 {
            index - 1
        } else {
            index
        },
        color,
    );
    ui.painter().text(
        r.left_center() + Vec2::new(44., 0.),
        egui::Align2::LEFT_CENTER,
        label,
        FontId::proportional(13.5),
        color,
    );
    if response.has_focus() {
        ui.painter().rect_stroke(
            r,
            12,
            Stroke::new(1.0_f32, PURPLE),
            egui::StrokeKind::Inside,
        );
    }
    response.widget_info(|| {
        egui::WidgetInfo::selected(egui::WidgetType::SelectableLabel, true, selected, label)
    });
    response.on_hover_cursor(egui::CursorIcon::PointingHand)
}
fn glyph(p: &egui::Painter, c: egui::Pos2, index: usize, color: Color32) {
    let stroke = Stroke::new(1.5_f32, color);
    let line = |points: &[(f32, f32)]| {
        p.add(egui::Shape::line(
            points.iter().map(|(x, y)| c + Vec2::new(*x, *y)).collect(),
            stroke,
        ));
    };
    match index {
        11 => {
            p.circle_stroke(c - Vec2::new(2., 2.), 6., stroke);
            line(&[(3., 3.), (9., 9.)]);
        }
        0 => {
            p.circle_stroke(c, 8., stroke);
            line(&[(-3., 0.), (-0.5, 3.), (4., -3.)]);
        }
        1 => {
            line(&[
                (-9., 4.),
                (-5., 4.),
                (-2., -6.),
                (2., 7.),
                (5., -2.),
                (9., -2.),
            ]);
        }
        2 => {
            line(&[
                (0., -9.),
                (8., -6.),
                (7., 2.),
                (0., 9.),
                (-7., 2.),
                (-8., -6.),
                (0., -9.),
            ]);
        }
        3 => {
            p.rect_stroke(
                egui::Rect::from_center_size(c, Vec2::splat(12.)),
                3,
                stroke,
                egui::StrokeKind::Inside,
            );
            for v in [-4., 0., 4.] {
                line(&[(v, -9.), (v, -6.)]);
                line(&[(v, 6.), (v, 9.)]);
            }
        }
        4 => {
            line(&[(-7., 6.), (5., -6.), (8., -3.), (-4., 9.), (-7., 6.)]);
            line(&[(-8., -5.), (-8., -9.)]);
            line(&[(-10., -7.), (-6., -7.)]);
        }
        5 => {
            p.circle_stroke(c, 8., stroke);
            p.circle_filled(c, 2., color);
            line(&[(3., -3.), (7., -7.)]);
        }
        6 => {
            line(&[
                (-8., 7.),
                (-8., 2.),
                (-4., -3.),
                (0., 2.),
                (4., -6.),
                (8., -1.),
            ]);
            line(&[(-9., 9.), (9., 9.)]);
        }
        7 => {
            for (x, y) in [(-5., -5.), (5., -5.), (-5., 5.), (5., 5.)] {
                p.rect_stroke(
                    egui::Rect::from_center_size(c + Vec2::new(x, y), Vec2::splat(6.)),
                    2,
                    stroke,
                    egui::StrokeKind::Inside,
                );
            }
        }
        8 => {
            p.circle_stroke(c, 8., stroke);
            line(&[(-9., -7.), (-9., -1.), (-3., -1.)]);
            line(&[(-3., 3.), (0., 6.), (5., 0.)]);
        }
        9 => {
            line(&[
                (-7., 8.),
                (4., -3.),
                (8., -3.),
                (8., -8.),
                (3., -8.),
                (3., -4.),
                (-8., 7.),
                (-7., 8.),
            ]);
        }
        _ => {
            p.circle_stroke(c, 8., stroke);
            line(&[(0., -5.), (0., 0.), (4., 2.)]);
        }
    }
}

impl CleanApp {
    pub(super) fn spotlight(&mut self, ui: &mut egui::Ui) {
        let lang = self.language;
        ui.horizontal(|ui| {
            ui.label(
                RichText::new(tr!(lang, "In the spotlight", "En primer plano"))
                    .size(21.)
                    .strong(),
            );
            if ui
                .small_button(tr!(lang, "App monitor  →", "Monitor de apps  →"))
                .clicked()
            {
                self.page = Page::Performance;
            }
        });
        let cpu = self
            .snapshot
            .apps
            .iter()
            .max_by(|a, b| a.cpu.total_cmp(&b.cpu));
        let memory = self.snapshot.apps.iter().max_by_key(|a| a.memory);
        ui.columns(2, |cols| {
            for (i, app) in [cpu, memory].into_iter().enumerate() {
                crate::design::card(&mut cols[i], if i == 0 { PURPLE } else { GREEN }, |ui| {
                    ui.label(
                        RichText::new(if i == 0 {
                            tr!(lang, "BUSIEST CPU APP", "APP CON MÁS CPU")
                        } else {
                            tr!(lang, "LARGEST RAM APP", "APP CON MÁS RAM")
                        })
                        .small()
                        .color(MUTED),
                    );
                    if let Some(app) = app {
                        ui.add(
                            egui::Label::new(RichText::new(&app.name).size(19.).strong())
                                .truncate(),
                        );
                        ui.label(if i == 0 {
                            format!("{:.1}% CPU", app.cpu)
                        } else {
                            model::bytes(app.memory)
                        });
                        ui.label(
                            RichText::new(trf!(
                                lang,
                                "{} processes · latest observed sample",
                                "{} procesos · última muestra observada",
                                app.count
                            ))
                            .small()
                            .color(MUTED),
                        );
                    } else {
                        ui.label(tr!(lang, "Waiting for samples…", "Esperando muestras…"));
                    }
                });
            }
        });
    }
    pub(super) fn dashboard_hero(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        let lang = self.language;
        crate::design::card(ui, PURPLE, |ui| {
            ui.horizontal(|ui|{
                let width=(ui.available_width()-184.).max(310.);
                ui.vertical(|ui|{
                    ui.set_width(width);
                    ui.label(RichText::new(tr!(lang,"A LITTLE CARE. A LOT MORE CLARITY.","UN POCO DE CUIDADO. MUCHA MÁS CLARIDAD.")).size(10.).strong().color(PURPLE));
                    ui.add_space(12.);
                    ui.label(RichText::new(tr!(lang,"Make room for\nwhat matters.","Haz espacio para\nlo que importa.")).size(37.).strong().color(INK));
                    ui.add_space(8.);
                    ui.label(RichText::new(tr!(lang,"Find the clutter. Understand the slowdown.\nYour PC can skip the dramatic monologue.","Encuentra el desorden. Entiende la lentitud.\nTu PC puede saltarse el drama.")).color(MUTED));
                    ui.add_space(18.);
                    ui.horizontal(|ui|{
                        if primary(ui,tr!(lang,"Start Smart Scan  →","Iniciar análisis  →"),self.busy.is_none()).clicked(){self.start_smart(ctx);}
                        if ui.button(tr!(lang,"Performance Lab","Laboratorio")).clicked(){self.page=Page::Lab;}
                    });
                    ui.label(RichText::new(self.last_scan.as_ref().map(|s|trf!(lang,"Last scan: {s}","Último análisis: {s}")).unwrap_or_else(||tr!(lang,"Review first. You decide what changes.","Primero revisas. Tú decides qué cambia.").into())).small().color(MUTED));
                });
                let (r,hover)=ui.allocate_exact_size(Vec2::new(162.,205.),egui::Sense::hover());
                let now=ui.input(|i|i.time);
                let active=self.busy.is_some();
                let motion=crate::design::motion_enabled(ctx);
                let arrival=crate::design::settle(ctx,hover.id.with("orbit-arrival"),self.last_scan.as_deref(),0.75);
                let phase=if motion&&active{now as f32*0.8}else{0.6+arrival*0.55};
                let lift=ctx.animate_bool_with_time(hover.id.with("orb"),hover.hovered(),if motion{0.25}else{0.});
                crate::design::orbit(ui.painter(),r.center(),62.+lift*3.,phase,PURPLE);
                draw_mark(ui.painter(),r.center(),28.,PURPLE);
                if motion&&active{ctx.request_repaint_after(Duration::from_millis(33));}
                ui.painter().text(r.center_bottom()+Vec2::new(0.,-8.),egui::Align2::CENTER_CENTER,if active{tr!(lang,"READING THE ROOM","LEYENDO EL AMBIENTE")}else{tr!(lang,"YOUR PC, IN FOCUS","TU PC, EN FOCO")},FontId::proportional(9.),MUTED);
            });
        });
    }
    pub(super) fn lab(&mut self, ui: &mut egui::Ui) {
        let lang = self.language;
        let fresh = self
            .last_sample
            .is_some_and(|t| t.elapsed() < Duration::from_secs(8));
        let ready = fresh && self.snapshot.sample_count >= 5 && self.snapshot.memory_total > 0;
        let now = Baseline::capture(&self.snapshot, chrono::Local::now().to_rfc3339()).ok();
        crate::design::card(ui, GREEN, |ui| {
            ui.horizontal(|ui|{
                ui.vertical(|ui|{
                    ui.label(RichText::new(tr!(lang,"THE PERFORMANCE FLIGHT RECORDER","LA CAJA NEGRA DEL RENDIMIENTO")).small().color(GREEN));
                    ui.label(RichText::new(tr!(lang,"Catch the slowdown in the act.","Atrapa la lentitud en el acto.")).size(27.).strong());
                    ui.label(RichText::new(tr!(lang,"CPU + RAM, observed together. Up to six minutes of recent samples.","CPU + RAM, observadas juntas. Hasta seis minutos de muestras recientes.")).color(MUTED));
                });
            });
            ui.add_space(12.);
            ui.horizontal(|ui| {
                ui.colored_label(PURPLE, "— CPU");
                ui.colored_label(GREEN, tr!(lang, "— MEMORY", "— MEMORIA"));
                ui.label(
                    RichText::new(trf!(
                        lang,
                        "{} samples · {:.0}s observed",
                        "{} muestras · {:.0}s observados",
                        self.timeline.samples().len(),
                        self.timeline.span()
                    ))
                    .small()
                    .color(MUTED),
                );
            });
            chart(ui, &self.timeline, lang);
            if !fresh {
                ui.colored_label(AMBER,tr!(lang,"Waiting for fresh telemetry. Old samples are not live readings.","Esperando datos recientes. Las muestras anteriores no son lecturas en vivo."));
            }
        });
        ui.add_space(15.);
        ui.columns(3, |cols| {
            metric(
                &mut cols[0],
                tr!(lang, "PEAK CPU", "PICO DE CPU"),
                &self
                    .timeline
                    .peak_cpu()
                    .map_or_else(|| "—".into(), |v| format!("{v:.0}%")),
                tr!(lang, "In the visible history", "En el historial visible"),
                self.timeline.peak_cpu().unwrap_or(0.) / 100.,
                PURPLE,
            );
            metric(
                &mut cols[1],
                tr!(lang, "PEAK RAM", "PICO DE RAM"),
                &self
                    .timeline
                    .peak_memory()
                    .map_or_else(|| "—".into(), model::bytes),
                tr!(
                    lang,
                    "Observed physical memory use",
                    "Memoria física utilizada"
                ),
                0.,
                GREEN,
            );
            metric(
                &mut cols[2],
                tr!(lang, "HIGH CPU INTERVALS", "INTERVALOS DE CPU ALTA"),
                &format!("{:.0}s", self.timeline.high_cpu_seconds()),
                tr!(
                    lang,
                    "Both samples ≥80%; gaps excluded",
                    "Ambas muestras ≥80%; sin pausas"
                ),
                0.,
                AMBER,
            );
        });
        ui.add_space(20.);
        crate::design::card(ui, PURPLE, |ui| {
            ui.label(
                RichText::new(tr!(
                    lang,
                    "Before / after. With receipts.",
                    "Antes / después. Con pruebas."
                ))
                .size(23.)
                .strong(),
            );
            ui.label(RichText::new(tr!(lang,"Save a baseline, make your own changes, then compare. No magic broom required.","Guarda una referencia, haz tus cambios y compara. No hace falta una escoba mágica.")).color(MUTED));
            ui.add_space(12.);
            ui.horizontal_wrapped(|ui|{
                if primary(ui,if self.baseline.is_some(){tr!(lang,"Replace baseline","Actualizar referencia")}else{tr!(lang,"Capture baseline","Guardar referencia")},ready&&self.busy.is_none()).clicked()
                    && let Some(current)=now.clone() {
                    match data_path("performance-baseline.json").and_then(|p|vault::save_json(&p,&current)) {
                        Ok(())=>{self.baseline=Some(current);self.notice=Some((tr!(lang,"Baseline saved on this PC.","Referencia guardada en este PC.").into(),false));},
                        Err(e)=>self.notice=Some((e,true)),
                    }
                }
                if ui.add_enabled(ready&&self.baseline.is_some()&&self.busy.is_none(),egui::Button::new(tr!(lang,"Save comparison report","Guardar informe comparativo"))).clicked()
                    && let (Some(base),Some(current))=(&self.baseline,&now) {
                    let report=Report{schema:1,baseline:base,current,comparison:base.compare(current),recent_samples:self.timeline.samples(),note:tr!(lang,"Observed measurements only. Different workloads, sample windows, cache state, and hardware can affect comparisons. No causal speedup or security verdict is implied.","Solo mediciones observadas. Las tareas, los intervalos de muestreo, la caché y el hardware pueden afectar la comparación. No demuestra una mejora causal ni un resultado de seguridad.")};
                    let name=format!("performance-comparison-{}.json",chrono::Local::now().format("%Y%m%d-%H%M%S-%3f"));
                    match data_path(&name).and_then(|p|{vault::save_json(&p,&report)?;Ok(p)}) {
                        Ok(p)=>self.notice=Some((trf!(lang,"Report saved: {}","Informe guardado: {}",p.display()),false)),
                        Err(e)=>self.notice=Some((e,true)),
                    }
                }
            });
            if !ready {
                ui.label(
                    RichText::new(tr!(
                        lang,
                        "Collecting at least five fresh samples before comparison…",
                        "Recopilando al menos cinco muestras recientes antes de comparar…"
                    ))
                    .small()
                    .color(MUTED),
                );
            }
            if let (Some(base), Some(current)) = (&self.baseline, &now) {
                ui.add_space(12.);
                ui.label(trf!(
                    lang,
                    "Baseline: {} · {} samples",
                    "Referencia: {} · {} muestras",
                    base.captured_at,
                    base.samples
                ));
                let diff = base.compare(current);
                ui.columns(3, |c| {
                    c[0].label(
                        RichText::new(format!("{:+.1} pp", diff.cpu_points))
                            .size(25.)
                            .color(PURPLE),
                    );
                    c[0].label(tr!(lang, "CPU rolling average", "Promedio reciente de CPU"));
                    c[1].label(
                        RichText::new(format!(
                            "{}{}",
                            if diff.memory_bytes < 0 { "−" } else { "+" },
                            model::bytes(diff.memory_bytes.unsigned_abs())
                        ))
                        .size(25.)
                        .color(GREEN),
                    );
                    c[1].label(tr!(
                        lang,
                        "Physical memory used",
                        "Memoria física utilizada"
                    ));
                    c[2].label(RichText::new(format!("{:+}", diff.process_delta)).size(25.));
                    c[2].label(tr!(lang, "Running processes", "Procesos en ejecución"));
                });
                if !diff.same_memory_capacity {
                    ui.colored_label(
                        AMBER,
                        tr!(
                            lang,
                            "Memory capacity changed since the baseline.",
                            "La capacidad de memoria cambió desde la referencia."
                        ),
                    );
                }
            }
            ui.add_space(10.);
            ui.label(RichText::new(tr!(lang,"Compare similar workloads. A lower reading alone does not prove an improvement. Reports stay local and include no file paths or process names.","Compara tareas similares. Una lectura menor no demuestra por sí sola una mejora. Los informes son locales y no incluyen rutas ni nombres de procesos.")).small().color(MUTED));
        });
        ui.add_space(20.);
        ui.label(
            RichText::new(tr!(
                lang,
                "What deserves your attention?",
                "¿Qué merece tu atención?"
            ))
            .size(21.),
        );
        for finding in model::findings_in(&self.snapshot, &self.inventory, lang)
            .into_iter()
            .take(4)
        {
            panel(ui, Color32::WHITE, |ui| {
                ui.label(RichText::new(finding.title).strong().color(
                    if finding.level == Level::Attention {
                        AMBER
                    } else {
                        GREEN
                    },
                ));
                ui.label(RichText::new(finding.detail).color(MUTED));
                if ui
                    .button(tr!(lang, "Review evidence  →", "Revisar datos  →"))
                    .clicked()
                {
                    self.page = match finding.action {
                        "Cleanup" => Page::Cleanup,
                        "Startup" => Page::Startup,
                        "Maintenance" => Page::Maintenance,
                        _ => Page::Performance,
                    };
                }
            });
            ui.add_space(8.);
        }
    }
}
fn chart(ui: &mut egui::Ui, timeline: &cleanmywindows::pulse::Timeline, lang: Language) {
    let (r, _) =
        ui.allocate_exact_size(Vec2::new(ui.available_width(), 174.), egui::Sense::hover());
    let outer = r.shrink2(Vec2::new(2., 10.));
    let r = egui::Rect::from_min_max(
        outer.min + Vec2::new(34., 0.),
        outer.max - Vec2::new(0., 14.),
    );
    let p = ui.painter();
    for (v, label) in [(1., "100%"), (0.5, "50%"), (0., "0%")] {
        p.text(
            egui::pos2(outer.left(), r.bottom() - r.height() * v),
            egui::Align2::LEFT_CENTER,
            label,
            FontId::proportional(9.),
            MUTED,
        );
    }
    for v in [0., 0.25, 0.5, 0.75, 1.] {
        let y = r.bottom() - r.height() * v;
        p.line_segment(
            [egui::pos2(r.left(), y), egui::pos2(r.right(), y)],
            Stroke::new(1.0_f32, BORDER.gamma_multiply(0.5)),
        );
    }
    let samples = timeline.samples();
    if samples.len() < 2 {
        return;
    }
    let first = samples.front().unwrap().seconds;
    let span = timeline.span().max(1.);
    p.text(
        r.left_bottom() + Vec2::new(0., 12.),
        egui::Align2::LEFT_CENTER,
        format!("−{span:.0}s"),
        FontId::proportional(9.),
        MUTED,
    );
    p.text(
        r.right_bottom() + Vec2::new(0., 12.),
        egui::Align2::RIGHT_CENTER,
        tr!(lang, "now", "ahora"),
        FontId::proportional(9.),
        MUTED,
    );
    for channel in 0..2 {
        let color = if channel == 0 { PURPLE } else { GREEN };
        for (a, b) in samples
            .iter()
            .zip(samples.iter().skip(1))
            .filter(|(a, b)| b.seconds - a.seconds <= 5.)
        {
            let point = |s: &cleanmywindows::pulse::Sample| {
                egui::pos2(
                    r.left() + r.width() * ((s.seconds - first) / span) as f32,
                    r.bottom()
                        - r.height()
                            * if channel == 0 {
                                s.cpu
                            } else {
                                s.memory_percent
                            }
                            / 100.,
                )
            };
            p.line_segment([point(a), point(b)], Stroke::new(2.0_f32, color));
        }
    }
}
