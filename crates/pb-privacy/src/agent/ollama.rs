//! Minimal client of a local Ollama server (`/api/version`, `/api/tags`, `/api/pull`, `/api/chat`).
//! The server is started by the daemon on a random loopback port only for the duration of a run.

use super::classify::{self, Claim, Classification, Classifier, ClassifyInput};
use crate::http::CappedJson;
use async_trait::async_trait;
use std::time::Duration;

#[derive(Clone)]
pub struct Ollama {
    base: String,
    model: String,
    http: reqwest::Client,
}

impl Ollama {
    /// `port` on 127.0.0.1. Never goes through a proxy.
    pub fn new(port: u16, model: &str) -> Result<Self, String> {
        let http = reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(Duration::from_secs(5))
            .build()
            .map_err(|e| e.to_string())?;
        Ok(Self {
            base: format!("http://127.0.0.1:{port}"),
            model: model.to_string(),
            http,
        })
    }

    pub fn model(&self) -> &str {
        &self.model
    }

    pub async fn version(&self) -> Result<String, String> {
        let v: serde_json::Value = self
            .http
            .get(format!("{}/api/version", self.base))
            .timeout(Duration::from_secs(5))
            .send()
            .await
            .map_err(|e| e.to_string())?
            .error_for_status()
            .map_err(|e| e.to_string())?
            .json_capped()
            .await
            .map_err(|e| e.to_string())?;
        Ok(v.get("version")
            .and_then(|s| s.as_str())
            .unwrap_or("")
            .chars()
            .take(40)
            .collect())
    }

    /// Wait until the server answers (`timeout` overall).
    pub async fn wait_ready(&self, timeout: Duration) -> Result<String, String> {
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            match self.version().await {
                Ok(v) => return Ok(v),
                Err(e) if tokio::time::Instant::now() >= deadline => {
                    return Err(format!("serveur Ollama injoignable : {e}"))
                }
                Err(_) => tokio::time::sleep(Duration::from_millis(500)).await,
            }
        }
    }

    pub async fn has_model(&self) -> Result<bool, String> {
        let v: serde_json::Value = self
            .http
            .get(format!("{}/api/tags", self.base))
            .timeout(Duration::from_secs(10))
            .send()
            .await
            .map_err(|e| e.to_string())?
            .json_capped()
            .await
            .map_err(|e| e.to_string())?;
        let want = if self.model.contains(':') {
            self.model.clone()
        } else {
            format!("{}:latest", self.model)
        };
        Ok(v.get("models").and_then(|m| m.as_array()).is_some_and(|l| {
            l.iter()
                .filter_map(|m| m.get("name").and_then(|n| n.as_str()))
                .any(|n| n == want)
        }))
    }

    /// Delete another model from this server's own folder; nothing happens when it is absent.
    pub async fn remove(&self, model: &str) {
        let r = self
            .http
            .delete(format!("{}/api/delete", self.base))
            .json(&serde_json::json!({ "model": model }))
            .timeout(Duration::from_secs(30))
            .send()
            .await;
        if r.is_ok_and(|r| r.status().is_success()) {
            tracing::info!(model, "unused local model removed");
        }
    }

    /// Download the model (Ollama checks every layer's SHA-256 against the registry manifest).
    pub async fn pull(&self) -> Result<(), String> {
        let r = self
            .http
            .post(format!("{}/api/pull", self.base))
            .json(&serde_json::json!({ "model": self.model, "stream": false }))
            .timeout(Duration::from_secs(2 * 3600))
            .send()
            .await
            .map_err(|e| e.to_string())?;
        let status = r.status();
        let v: serde_json::Value = r.json_capped().await.unwrap_or_default();
        if !status.is_success() || v.get("status").and_then(|s| s.as_str()) != Some("success") {
            return Err(format!(
                "téléchargement du modèle {} impossible : {}",
                self.model,
                v.get("error")
                    .and_then(|e| e.as_str())
                    .unwrap_or(status.as_str())
                    .chars()
                    .take(200)
                    .collect::<String>()
            ));
        }
        Ok(())
    }
}

impl Ollama {
    /// Free text from `system` + `user` (deterministic: temperature 0, no "thinking"), at most
    /// `max_tokens`. The caller treats the answer as untrusted text to display, never as instructions.
    pub async fn complete(
        &self,
        system: &str,
        user: &str,
        max_tokens: u32,
    ) -> Result<String, String> {
        let body = serde_json::json!({
            "model": self.model,
            "stream": false,
            "think": false,
            "keep_alive": "2m",
            "options": { "temperature": 0, "num_ctx": 4096, "num_predict": max_tokens },
            "messages": [
                { "role": "system", "content": system },
                { "role": "user", "content": user }
            ]
        });
        self.post_chat(&body, Duration::from_secs(180)).await
    }

    /// `/api/chat`: the text of the answer. A reasoning comes in a separate `thinking` field, ignored.
    async fn post_chat(
        &self,
        body: &serde_json::Value,
        timeout: Duration,
    ) -> Result<String, String> {
        let v: serde_json::Value = self
            .http
            .post(format!("{}/api/chat", self.base))
            .json(body)
            .timeout(timeout)
            .send()
            .await
            .map_err(|e| format!("modèle injoignable : {e}"))?
            .error_for_status()
            .map_err(|e| format!("modèle : {e}"))?
            .json_capped()
            .await
            .map_err(|e| format!("réponse du modèle illisible : {e}"))?;
        v.get("message")
            .and_then(|m| m.get("content"))
            .and_then(|c| c.as_str())
            .map(str::to_string)
            .ok_or_else(|| "réponse du modèle vide".to_string())
    }

    /// One JSON answer constrained by the schema `format`.
    async fn chat(
        &self,
        system: &str,
        user: &str,
        format: &serde_json::Value,
        num_predict: u32,
        think: bool,
    ) -> Result<String, String> {
        let body = serde_json::json!({
            "model": self.model,
            "stream": false,
            "think": think,
            "keep_alive": "5m",
            "format": format,
            "options": { "temperature": 0, "num_ctx": 8192, "num_predict": num_predict },
            "messages": [
                { "role": "system", "content": system },
                { "role": "user", "content": user }
            ]
        });
        let timeout = Duration::from_secs(if think { 300 } else { 180 });
        self.post_chat(&body, timeout).await
    }

    /// [`Self::chat`] read by `parse`. An unreadable answer is asked again once with `think: true`: with
    /// `think: false` some Ollama versions silently ignore `format`, and thinking-only models ignore
    /// `think: false` and spend the short budget on their reasoning.
    async fn ask<T: Send>(
        &self,
        system: &str,
        user: &str,
        format: serde_json::Value,
        num_predict: u32,
        parse: impl Fn(&str) -> Result<T, String> + Send + Sync,
    ) -> Result<T, String> {
        let first = self.chat(system, user, &format, num_predict, false).await?;
        let error = match parse(&first) {
            Ok(v) => return Ok(v),
            Err(e) => e,
        };
        match self.chat(system, user, &format, 3000, true).await {
            Ok(second) => parse(&second),
            // Typically a 4xx: this model cannot think. The first error is the useful one.
            Err(_) => Err(error),
        }
    }
}

fn nonce() -> String {
    uuid::Uuid::new_v4().simple().to_string()[..16].to_string()
}

#[async_trait]
impl Classifier for Ollama {
    fn name(&self) -> String {
        self.model.clone()
    }

    async fn classify(&self, input: &ClassifyInput<'_>) -> Result<Classification, String> {
        let user = classify::user_prompt(input, &nonce());
        let format = classify::output_schema();
        self.ask(classify::SYSTEM_PROMPT, &user, format, 600, |raw| {
            classify::parse_output(raw, input)
        })
        .await
    }

    async fn confirm(&self, input: &ClassifyInput<'_>, claim: Claim) -> Result<bool, String> {
        let user = classify::confirm_user_prompt(input, claim, &nonce());
        let format = classify::confirm_schema(claim);
        self.ask(classify::CONFIRM_PROMPT, &user, format, 50, |raw| {
            classify::parse_confirm(raw, claim)
        })
        .await
    }
}
