//! HTTP client helper with JSON request/response logging for E2E tests.

use std::fs::OpenOptions;
use std::io::Write as _;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde_json::{Value, json};

pub(crate) type Result<T> = std::result::Result<T, String>;

#[derive(Clone)]
pub(crate) struct Http {
    pub(crate) base: String,
    http: ureq::Agent,
    log: Arc<Mutex<std::fs::File>>,
}

impl Http {
    pub(crate) fn new(base: String, log_path: &Path) -> Self {
        let file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(log_path)
            .expect("create http log");
        Self {
            base,
            http: ureq::Agent::config_builder()
                .timeout_global(Some(Duration::from_secs(20)))
                .build()
                .into(),
            log: Arc::new(Mutex::new(file)),
        }
    }

    fn write_log(&self, line: &Value) {
        if let Ok(mut file) = self.log.lock() {
            let _ = writeln!(file, "{line}");
        }
    }

    pub(crate) fn get(&self, path: &str, token: Option<&str>) -> Result<(u16, Value)> {
        let mut req = self.http.get(&format!("{}{path}", self.base));
        if let Some(tok) = token {
            req = req.header("Authorization", format!("Bearer {tok}"));
        }
        match req.call() {
            Ok(mut resp) => {
                let status = resp.status().as_u16();
                let text = resp.body_mut().read_to_string().unwrap_or_default();
                let value = serde_json::from_str(&text).unwrap_or(Value::Null);
                self.write_log(
                    &json!({"method":"GET","path":path,"status":status,"response":value}),
                );
                Ok((status, value))
            }
            Err(ureq::Error::StatusCode(code)) => {
                self.write_log(&json!({"method":"GET","path":path,"status":code}));
                Ok((code, Value::Null))
            }
            Err(_) => Err(format!("GET {path} network error")),
        }
    }

    pub(crate) fn post(
        &self,
        path: &str,
        token: Option<&str>,
        headers: &[(&str, &str)],
        body: &Value,
    ) -> Result<(u16, Value)> {
        let mut req = self.http.post(&format!("{}{path}", self.base));
        if let Some(tok) = token {
            req = req.header("Authorization", format!("Bearer {tok}"));
        }
        for (k, v) in headers {
            req = req.header(*k, *v);
        }
        match req.send_json(body) {
            Ok(mut resp) => {
                let status = resp.status().as_u16();
                let text = resp.body_mut().read_to_string().unwrap_or_default();
                let value = serde_json::from_str(&text).unwrap_or(Value::Null);
                self.write_log(&json!({"method":"POST","path":path,"status":status,"request":body,"response":value}));
                Ok((status, value))
            }
            Err(ureq::Error::StatusCode(code)) => {
                self.write_log(&json!({"method":"POST","path":path,"status":code,"request":body}));
                Ok((code, Value::Null))
            }
            Err(_) => Err(format!("POST {path} network error")),
        }
    }

    pub(crate) fn delete(&self, path: &str, token: Option<&str>) -> Result<u16> {
        let mut req = self.http.delete(&format!("{}{path}", self.base));
        if let Some(tok) = token {
            req = req.header("Authorization", format!("Bearer {tok}"));
        }
        match req.call() {
            Ok(resp) => Ok(resp.status().as_u16()),
            Err(ureq::Error::StatusCode(code)) => Ok(code),
            Err(_) => Err(format!("DELETE {path} network error")),
        }
    }
}
