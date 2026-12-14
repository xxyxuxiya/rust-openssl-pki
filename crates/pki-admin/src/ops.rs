//! 管理端后台操作：CA / 密钥 / 签发 / P12 / 模板。

use std::sync::Arc;

use gpui_kit::*;

use crate::app::{PkiAdminApp, TplForm};
use crate::db::TemplateDb;
use crate::state::{
    parse_alg, ApplyResult, CaRole, LeafOptionsDto, TemplateDto, TemplateInputsDto,
};
use crate::ui::{
    input_value, make_input, parse_oid_lines, parse_opt_u8, parse_u64, split_csv, textarea_value,
};
use pki_core::template;

impl PkiAdminApp {
    pub(crate) fn spawn_db_task<T, F, A>(
        &mut self,
        cx: &mut Context<Self>,
        window: &Window,
        label: &str,
        work: F,
        apply: A,
    ) where
        T: Send + 'static,
        F: FnOnce(Arc<TemplateDb>) -> T + Send + 'static,
        A: FnOnce(&mut Self, &mut Window, &mut Context<Self>, T) + 'static,
    {
        if !self.begin_busy(cx, label) {
            return;
        }
        let db = self.db.clone();
        let task = cx.background_executor().spawn(async move { work(db) });
        cx.spawn_in(window, async move |this, cx| {
            let result = task.await;
            let _ = this.update_in(cx, |this, window, cx| {
                this.busy = false;
                apply(this, window, cx, result);
                cx.notify();
            });
        })
        .detach();
    }

    pub(crate) fn template_from_form(&self, cx: &App) -> TemplateDto {
        TemplateDto {
            name: input_value(&self.tpl_form.name, cx).trim().to_owned(),
            fixed_dn: input_value(&self.tpl_form.fixed_dn, cx),
            variable_dn: split_csv(&input_value(&self.tpl_form.variable_dn, cx)),
            validity_days: input_value(&self.tpl_form.validity_days, cx)
                .trim()
                .parse()
                .unwrap_or(0),
            variable_validity: self.tpl_form.variable_validity,
            key_usage: split_csv(&input_value(&self.tpl_form.key_usage, cx)),
            eku: split_csv(&input_value(&self.tpl_form.eku, cx)),
            san_dns: split_csv(&input_value(&self.tpl_form.san_dns, cx)),
            variable_san: self.tpl_form.variable_san,
            custom_oids: parse_oid_lines(&textarea_value(&self.tpl_form.custom_oids, cx)),
        }
    }

    pub(crate) fn do_create_ca(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let dn = input_value(&self.ca_dn, cx);
        let days = parse_u64(&input_value(&self.ca_days, cx), 3650);
        let path_len = parse_opt_u8(&input_value(&self.ca_path_len, cx));
        let alg = match parse_alg(&self.ca_alg) {
            Ok(alg) => alg,
            Err(error) => {
                self.status = error;
                cx.notify();
                return;
            }
        };
        let role = self.ca_role;
        let parent = self.ca_parent.clone();
        if role != CaRole::Root && parent.is_none() {
            self.status = "请先选择父 CA".to_owned();
            cx.notify();
            return;
        }
        self.spawn_admin_task(
            cx,
            window,
            "创建 CA",
            move |admin| {
                if role == CaRole::Root {
                    admin.create_ca(alg, &dn, days, path_len)
                } else {
                    admin.create_sub_ca(
                        parent.as_deref().unwrap_or(""),
                        role,
                        alg,
                        &dn,
                        days,
                        path_len,
                    )
                }
            },
            |this, _, _, result| match result {
                Ok(ca) => {
                    this.selected = Some(ca.serial.clone());
                    if ca.role == CaRole::Root {
                        this.selected_root = Some(ca.serial.clone());
                        this.creating_root = false;
                    }
                    this.status = format!("已创建 {}：{}", ca.role.label(), ca.dn);
                }
                Err(error) => this.status = format!("创建 CA 失败：{error}"),
            },
        );
    }

    pub(crate) fn do_generate_key(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let alg = match parse_alg(&self.leaf_alg_choice) {
            Ok(alg) => alg,
            Err(error) => {
                self.status = error;
                cx.notify();
                return;
            }
        };
        self.spawn_admin_task(
            cx,
            window,
            "生成密钥",
            move |admin| admin.generate_key(alg),
            |this, _, _, result| match result {
                Ok(label) => this.status = format!("已生成 {label} 私钥"),
                Err(error) => this.status = format!("生成密钥失败：{error}"),
            },
        );
    }

    pub(crate) fn do_generate_csr(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if !self.ensure_idle(cx) {
            return;
        }
        let dn = input_value(&self.leaf_dn, cx);
        match self.admin.generate_csr(&dn) {
            Ok(csr) => {
                self.csr
                    .update(cx, |state, cx| state.set_value(csr, window, cx));
                self.status = "已生成 CSR".to_owned();
            }
            Err(error) => self.status = format!("生成 CSR 失败：{error}"),
        }
        cx.notify();
    }

    pub(crate) fn do_issue(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let csr = textarea_value(&self.csr, cx);
        let days = parse_u64(&input_value(&self.leaf_days, cx), 365);
        let options = LeafOptionsDto {
            key_usage: self
                .ku
                .iter()
                .filter(|(_, on)| *on)
                .map(|(kind, _)| kind.clone())
                .collect(),
            eku: self
                .eku
                .iter()
                .filter(|(_, on)| *on)
                .map(|(kind, _)| kind.clone())
                .collect(),
            san_dns: split_csv(&input_value(&self.san_dns, cx)),
            san_ips: split_csv(&input_value(&self.san_ips, cx)),
        };
        let options = match options.into_leaf_options() {
            Ok(options) => options,
            Err(error) => {
                self.status = error;
                cx.notify();
                return;
            }
        };
        let Some(parent) = self.issue_parent.clone() else {
            self.status = "请先在「CA 管理」创建 Issuing CA 或 Intermediate CA".to_owned();
            cx.notify();
            return;
        };
        self.spawn_admin_task(
            cx,
            window,
            "签发证书",
            move |admin| admin.issue(&parent, &csr, days, &options),
            |this, _, _, result| match result {
                Ok(issued) => {
                    this.selected = Some(issued.serial.clone());
                    this.status = format!("已签发：{}", issued.subject);
                }
                Err(error) => this.status = format!("签发失败：{error}"),
            },
        );
    }

    pub(crate) fn do_export_p12(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let serial = self
            .selected
            .as_deref()
            .filter(|value| self.issued.iter().any(|cert| cert.serial == *value))
            .map(str::to_owned)
            .or_else(|| self.issued.last().map(|cert| cert.serial.clone()));
        let Some(serial) = serial else {
            self.status = "没有可导出的证书".to_owned();
            cx.notify();
            return;
        };
        let password = input_value(&self.p12_password, cx);
        let alias = input_value(&self.p12_alias, cx);
        let dir = input_value(&self.p12_dir, cx);
        self.spawn_admin_task(
            cx,
            window,
            "导出 P12",
            move |admin| admin.export_p12(&serial, &password, &alias, &dir),
            |this, _, _, result| match result {
                Ok(result) => {
                    this.status = format!("已导出：{}（{} 字节）", result.path, result.size)
                }
                Err(error) => this.status = format!("导出 P12 失败：{error}"),
            },
        );
    }

    pub(crate) fn do_template_init(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.spawn_db_task(
            cx,
            window,
            "初始化模板表",
            |db| {
                let init_result = db.ensure_table();
                let rows = db.list();
                (init_result, rows)
            },
            |this, _, _, (init_result, rows)| {
                this.apply_template_list(rows);
                this.status = match init_result {
                    Ok(()) => "模板表已就绪".to_owned(),
                    Err(error) => format!("初始化失败：{error}"),
                };
            },
        );
    }

    pub(crate) fn do_template_refresh(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.spawn_db_task(
            cx,
            window,
            "刷新模板",
            |db| db.list(),
            |this, _, _, rows| {
                this.apply_template_list(rows);
                this.status = format!("共 {} 个模板", this.tpl_names.len());
            },
        );
    }

    pub(crate) fn do_template_new(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let name = format!("template-{}", self.tpl_names.len() + 1);
        self.tpl_form = TplForm::new(window, cx, &name);
        self.tpl_preview.clear();
        self.status = "已新建空白模板（填写后保存）".to_owned();
        cx.notify();
    }

    pub(crate) fn do_template_load(
        &mut self,
        window: &mut Window,
        cx: &mut Context<Self>,
        name: &str,
    ) {
        let name = name.to_owned();
        let label = name.clone();
        self.spawn_db_task(
            cx,
            window,
            "加载模板",
            move |db| db.get(&name),
            move |this, window, cx, result| match result {
                Ok(Some(asn1)) => match template::from_asn1(&asn1) {
                    Ok(template) => {
                        let dto = TemplateDto::from_template(template);
                        this.tpl_form = TplForm::from_dto(window, cx, &dto);
                        this.tpl_preview = template::to_asn1(&dto.into_template());
                        this.status = format!("已加载 {label}");
                    }
                    Err(error) => this.status = format!("解析失败：{error}"),
                },
                Ok(None) => this.status = "模板不存在".to_owned(),
                Err(error) => this.status = format!("读取失败：{error}"),
            },
        );
    }

    pub(crate) fn do_template_save(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let dto = self.template_from_form(cx);
        if dto.name.trim().is_empty() {
            self.status = "模板名不能为空".to_owned();
            cx.notify();
            return;
        }
        let name = dto.name.clone();
        let work_name = name.clone();
        let asn1 = template::to_asn1(&dto.into_template());
        let preview = asn1.clone();
        self.spawn_db_task(
            cx,
            window,
            "保存模板",
            move |db| {
                let saved = db.save(&work_name, &asn1);
                let rows = db.list();
                (saved, rows)
            },
            move |this, _, _, (saved, rows)| {
                this.apply_template_list(rows);
                match saved {
                    Ok(()) => {
                        this.status = format!("已保存模板 {name}");
                        this.tpl_preview = preview;
                    }
                    Err(error) => this.status = format!("保存失败：{error}"),
                }
            },
        );
    }

    pub(crate) fn do_template_delete(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let name = input_value(&self.tpl_form.name, cx);
        if name.trim().is_empty() {
            self.status = "请先选择模板".to_owned();
            cx.notify();
            return;
        }
        let name_for_work = name.clone();
        self.spawn_db_task(
            cx,
            window,
            "删除模板",
            move |db| {
                let deleted = db.delete(&name_for_work);
                let rows = db.list();
                (deleted, rows)
            },
            move |this, window, cx, (deleted, rows)| {
                this.apply_template_list(rows);
                match deleted {
                    Ok(()) => {
                        this.tpl_form = TplForm::new(
                            window,
                            cx,
                            &format!("template-{}", this.tpl_names.len() + 1),
                        );
                        this.tpl_preview.clear();
                        this.status = format!("已删除 {name}");
                    }
                    Err(error) => this.status = format!("删除失败：{error}"),
                }
            },
        );
    }

    pub(crate) fn do_template_preview(&mut self, cx: &mut Context<Self>) {
        let dto = self.template_from_form(cx);
        self.tpl_preview = template::to_asn1(&dto.into_template());
        cx.notify();
    }

    pub(crate) fn do_select_issue_template(
        &mut self,
        window: &mut Window,
        cx: &mut Context<Self>,
        name: &str,
    ) {
        let name = name.to_owned();
        let label = name.clone();
        self.spawn_db_task(
            cx,
            window,
            "加载签发模板",
            move |db| db.get(&name),
            move |this, window, cx, result| match result {
                Ok(Some(asn1)) => match template::from_asn1(&asn1) {
                    Ok(template) => {
                        let dto = TemplateDto::from_template(template);
                        this.tpl_dn_inputs = dto
                            .variable_dn
                            .iter()
                            .map(|_| make_input(window, cx, "", false))
                            .collect();
                        this.tpl_oid_inputs = dto
                            .custom_oids
                            .iter()
                            .filter(|oid| oid.variable)
                            .map(|_| make_input(window, cx, "", false))
                            .collect();
                        this.tpl_validity_input =
                            make_input(window, cx, &dto.validity_days.to_string(), false);
                        this.tpl_san_input = make_input(window, cx, "", false);
                        this.tpl_issue = Some(dto);
                        this.status = format!("已加载模板 {label}");
                    }
                    Err(error) => this.status = format!("解析失败：{error}"),
                },
                Ok(None) => this.status = "模板不存在".to_owned(),
                Err(error) => this.status = format!("读取失败：{error}"),
            },
        );
    }

    pub(crate) fn do_apply_template(
        &mut self,
        window: &mut Window,
        cx: &mut Context<Self>,
        csr_only: bool,
    ) {
        let Some(tpl) = self.tpl_issue.clone() else {
            self.status = "请先选择模板".to_owned();
            cx.notify();
            return;
        };
        let dn_values = self
            .tpl_dn_inputs
            .iter()
            .map(|input| input_value(input, cx))
            .collect();
        let oid_values = self
            .tpl_oid_inputs
            .iter()
            .map(|input| input_value(input, cx))
            .collect();
        let validity_days = if tpl.variable_validity {
            input_value(&self.tpl_validity_input, cx)
                .trim()
                .parse()
                .ok()
        } else {
            None
        };
        let san_dns = if tpl.variable_san {
            split_csv(&input_value(&self.tpl_san_input, cx))
        } else {
            Vec::new()
        };
        let inputs = TemplateInputsDto {
            dn_values,
            validity_days,
            san_dns,
            custom_oid_values: oid_values,
        };
        let template = tpl.into_template();
        let inputs = inputs.into_inputs();
        let parent = self.issue_parent.clone().unwrap_or_default();
        if !csr_only && parent.is_empty() {
            self.status = "请先在「CA 管理」创建 Issuing CA 或 Intermediate CA".to_owned();
            cx.notify();
            return;
        }
        self.spawn_admin_task(
            cx,
            window,
            "按模板签发",
            move |admin| admin.apply_template(&parent, &template, &inputs, csr_only),
            |this, window, cx, result| match result {
                Ok(ApplyResult {
                    csr_pem, issued, ..
                }) => {
                    this.csr
                        .update(cx, |state, cx| state.set_value(csr_pem, window, cx));
                    if let Some(issued) = issued {
                        this.selected = Some(issued.serial.clone());
                        this.status = format!("已按模板签发：{}", issued.subject);
                    } else {
                        this.status = "已按模板生成 CSR".to_owned();
                    }
                }
                Err(error) => this.status = format!("模板签发失败：{error}"),
            },
        );
    }
}
