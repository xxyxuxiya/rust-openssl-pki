//! 数据库设置页动作：测试连接、保存并重连、恢复 SQLite。

use std::sync::Arc;

use gpui_kit::*;

use crate::app::PkiAdminApp;
use crate::config::{self, DbConfig, DbKind};
use crate::db::TemplateDb;
use crate::ui::input_value;

impl PkiAdminApp {
    fn db_form_config(&self, cx: &App) -> DbConfig {
        DbConfig {
            kind: self.db_kind,
            url: if self.db_kind == DbKind::Sqlite {
                String::new()
            } else {
                input_value(&self.db_url, cx).trim().to_owned()
            },
        }
    }

    pub(crate) fn set_db_kind(
        &mut self,
        kind: DbKind,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if !self.ensure_idle(cx) {
            return;
        }
        self.db_kind = kind;
        if kind.is_remote() && input_value(&self.db_url, cx).trim().is_empty() {
            let url = kind.default_url().to_owned();
            self.db_url
                .update(cx, |state, cx| state.set_value(url, window, cx));
        }
        cx.notify();
    }

    pub(crate) fn do_db_test(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if !self.ensure_idle(cx) {
            return;
        }
        let config = self.db_form_config(cx);
        if config.kind.is_remote() {
            if let Err(error) = config::validate_url(config.kind, &config.url) {
                self.status = error;
                cx.notify();
                return;
            }
        }
        let typed = if config.kind.is_remote() {
            input_value(&self.db_password, cx)
        } else {
            String::new()
        };
        if !self.begin_busy(cx, "测试数据库连接") {
            return;
        }
        let kind = config.kind;
        let task = cx.background_executor().spawn(async move {
            let password = if config.kind.is_remote() {
                if !typed.is_empty() {
                    Some(typed)
                } else {
                    match config::load_password() {
                        Ok(password) => password,
                        Err(error) => return Err(error),
                    }
                }
            } else {
                None
            };
            TemplateDb::test_connection(&config, password.as_deref())
        });
        cx.spawn_in(window, async move |this, cx| {
            let result = task.await;
            let _ = this.update_in(cx, |this, _, cx| {
                this.busy = false;
                this.status = match result {
                    Ok(()) => format!("{} 连接成功", kind.label()),
                    Err(error) => format!("{} 连接失败：{error}", kind.label()),
                };
                cx.notify();
            });
        })
        .detach();
    }

    pub(crate) fn do_db_save(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if !self.ensure_idle(cx) {
            return;
        }
        let config = self.db_form_config(cx);
        if config.kind.is_remote() {
            if let Err(error) = config::validate_url(config.kind, &config.url) {
                self.status = error;
                cx.notify();
                return;
            }
        }
        let typed = input_value(&self.db_password, cx);
        if !self.begin_busy(cx, "保存并重连数据库") {
            return;
        }
        let kind = config.kind;
        let label = kind.label();
        let task = cx.background_executor().spawn(async move {
            let password = if kind.is_remote() {
                if !typed.is_empty() {
                    if let Err(error) = config::save_password(&typed) {
                        return (None, Some(error));
                    }
                    Some(typed)
                } else {
                    match config::load_password() {
                        Ok(Some(password)) => Some(password),
                        Ok(None) => return (None, Some("请输入数据库密码".to_owned())),
                        Err(error) => return (None, Some(error)),
                    }
                }
            } else {
                None
            };
            if let Err(error) = config::save(&config) {
                return (None, Some(error));
            }
            let has_password = password.is_some();
            let db = TemplateDb::connect_with_fallback(config, password.as_deref());
            let list = db.list();
            (Some((db, list, has_password)), None)
        });
        cx.spawn_in(window, async move |this, cx| {
            let (outcome, error) = task.await;
            let _ = this.update_in(cx, |this, _window, cx| {
                this.busy = false;
                if let Some(error) = error {
                    this.status = error;
                } else if let Some((db, list, has_password)) = outcome {
                    this.db = Arc::new(db);
                    this.db_kind = kind;
                    this.db_has_password = has_password;
                    this.apply_template_list(list);
                    this.refresh_state();
                    this.status = this
                        .db_warning
                        .clone()
                        .unwrap_or_else(|| format!("已连接 {label}"));
                }
                cx.notify();
            });
        })
        .detach();
    }

    pub(crate) fn do_db_reset(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if !self.ensure_idle(cx) {
            return;
        }
        if !self.begin_busy(cx, "恢复 SQLite") {
            return;
        }
        let task = cx.background_executor().spawn(async move {
            config::save(&DbConfig::default())?;
            let keyring_warning = config::delete_password().err();
            let db = TemplateDb::connect_with_fallback(DbConfig::default(), None);
            let list = db.list();
            Ok((keyring_warning, db, list))
        });
        cx.spawn_in(window, async move |this, cx| {
            let result = task.await;
            let _ = this.update_in(cx, |this, window, cx| {
                this.busy = false;
                match result {
                    Err(error) => this.status = error,
                    Ok((keyring_warning, db, list)) => {
                        this.db = Arc::new(db);
                        this.db_kind = DbKind::Sqlite;
                        this.db_has_password = false;
                        this.db_url
                            .update(cx, |state, cx| state.set_value(String::new(), window, cx));
                        this.db_password
                            .update(cx, |state, cx| state.set_value(String::new(), window, cx));
                        this.apply_template_list(list);
                        this.refresh_state();
                        this.status = keyring_warning
                            .clone()
                            .map(|error| format!("已恢复 SQLite（删除旧密码失败：{error}）"))
                            .unwrap_or_else(|| "已恢复 SQLite".to_owned());
                    }
                }
                cx.notify();
            });
        })
        .detach();
    }
}
