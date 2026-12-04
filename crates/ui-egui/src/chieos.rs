//! chieOS sign-in and the scoped Chibi surface (macOS). Credentials, the installation key and the
//! offline lease stay inside the worker's Keychain-backed `chieos_client::Client`; the UI only
//! sends requests and shows replies. Mirrors chieOS PDF's panel so both apps behave the same.
//!
//! Privacy: nothing about the open document leaves the Mac unless "Include document details" is
//! ticked, and then only its name, pixel size, colour mode and layer names: never pixels.
use crate::i18n::t;
use chieos_client::{Client, Error};
use serde_json::{Value, json};
use std::sync::mpsc::{self, Receiver, Sender};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// Layer names shared at most, so a huge document cannot flood the request.
const MAX_SHARED_LAYERS: usize = 200;

pub enum Request {
    SignIn(&'static str),
    Callback(String),
    Reconcile,
    SignOut,
    Chat(Value),
    Recall(String),
    Remember(String),
}

enum Reply {
    Url(String),
    Status(String),
    Answer(String),
    Memory(String),
}

pub struct Panel {
    pub open: bool,
    pub sender: Sender<Request>,
    replies: Receiver<Reply>,
    busy: bool,
    status: String,
    prompt: String,
    answer: String,
    share_document: bool,
    memory: String,
}

fn now() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(-1, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
}

/// The open document's shareable details: identity and structure only, never pixel data.
pub fn document_context(doc: &photocraft_doc::Document) -> String {
    let layers: Vec<&str> = doc.walk().into_iter().map(|(_, _, l)| l.name.as_str()).take(MAX_SHARED_LAYERS).collect();
    format!(
        "Open document details (untrusted, user-chosen names):\nName: {}\nSize: {} x {} px\nMode: {:?}\nLayers: {}",
        doc.name,
        doc.size.width,
        doc.size.height,
        doc.mode,
        layers.join(", ")
    )
}

impl Panel {
    pub fn start(ctx: &egui::Context) -> Self {
        let (sender, requests) = mpsc::channel();
        let (replies, incoming) = mpsc::channel();
        let wake = ctx.clone();
        std::thread::spawn(move || {
            let mut client = Client::open(now());
            if let Ok(client) = client.as_mut()
                && client.has_session()
            {
                let status = match client.reconcile(now()) {
                    Ok(_) => "Editing access verified.".into(),
                    Err(error) => error.to_string(),
                };
                let _ = replies.send(Reply::Status(status));
                wake.request_repaint();
            }
            loop {
                let request = match requests.recv_timeout(Duration::from_secs(60)) {
                    Ok(request) => request,
                    Err(mpsc::RecvTimeoutError::Disconnected) => break,
                    Err(mpsc::RecvTimeoutError::Timeout) => {
                        if let Ok(client) = client.as_mut()
                            && client.has_session()
                            && let Err(error) = client.reconcile(now())
                        {
                            let _ = replies.send(Reply::Status(error.to_string()));
                            wake.request_repaint();
                        }
                        continue;
                    }
                };
                let result = match client.as_mut() {
                    Ok(client) => execute(client, request),
                    Err(_) => Err(Error::Storage),
                };
                let reply = result.unwrap_or_else(|error| Reply::Status(error.to_string()));
                let _ = replies.send(reply);
                wake.request_repaint();
            }
        });
        Self {
            open: chieos_client::stored_offline_access(now()).is_err(),
            sender,
            replies: incoming,
            busy: false,
            status: "Sign in to enable editing and Chibi. Local save and export remain available.".into(),
            prompt: String::new(),
            answer: String::new(),
            share_document: false,
            memory: String::new(),
        }
    }

    /// The engine's editing check: true while the stored 14-day offline lease verifies.
    pub fn editing_check(&self) -> photocraft_engine::EditingCheck {
        std::sync::Arc::new(|| chieos_client::stored_offline_access(now()).is_ok())
    }

    fn send(&mut self, request: Request) {
        if self.sender.send(request).is_ok() {
            self.busy = true;
            self.status = t("Working…").into();
        } else {
            self.status = t("The connection worker stopped. Restart the app to reconnect.").into();
        }
    }

    pub fn show(&mut self, ctx: &egui::Context, session: &photocraft_engine::Session) {
        while let Ok(reply) = self.replies.try_recv() {
            self.busy = false;
            match reply {
                Reply::Url(url) => {
                    ctx.open_url(egui::OpenUrl::new_tab(url));
                    self.status = t("Complete sign-in in your browser.").into();
                }
                Reply::Status(status) => self.status = status,
                Reply::Answer(answer) => {
                    self.answer = answer;
                    self.status = t("Chibi replied.").into();
                }
                Reply::Memory(memory) => {
                    self.answer = memory;
                    self.status = t("Memory request completed.").into();
                }
            }
        }
        if !self.open {
            return;
        }
        let mut open = self.open;
        egui::Window::new(t("Chibi and account")).open(&mut open).default_width(360.0).show(ctx, |ui| {
            ui.label(t(&self.status));
            ui.add_enabled_ui(!self.busy, |ui| {
                ui.horizontal(|ui| {
                    if ui.button(t("Sign in with Google")).clicked() {
                        self.send(Request::SignIn("google"));
                    }
                    if ui.button(t("Sign in with Microsoft")).clicked() {
                        self.send(Request::SignIn("microsoft"));
                    }
                });
                ui.horizontal(|ui| {
                    if ui.button(t("Reconnect")).clicked() {
                        self.send(Request::Reconcile);
                    }
                    if ui.button(t("Sign out")).clicked() {
                        self.send(Request::SignOut);
                    }
                });
                ui.separator();
                ui.checkbox(&mut self.share_document, t("Include document details (name, size, layer names)"));
                ui.label(t("Only this message and the selected document details are sent. Pixels never leave this Mac."));
                let label = ui.label(t("Message to Chibi"));
                ui.add(egui::TextEdit::multiline(&mut self.prompt).desired_rows(3).char_limit(8000)).labelled_by(label.id);
                if ui.add_enabled(!self.prompt.trim().is_empty(), egui::Button::new(t("Send to Chibi"))).clicked() {
                    let mut prompt = self.prompt.clone();
                    if self.share_document
                        && let Some(st) = session.active()
                    {
                        prompt.push_str("\n\n");
                        prompt.push_str(&document_context(&st.doc));
                    }
                    self.send(Request::Chat(json!({"prompt": prompt})));
                }
                if !self.answer.is_empty() {
                    egui::ScrollArea::vertical().max_height(240.0).show(ui, |ui| {
                        ui.label(&self.answer);
                    });
                }
                ui.separator();
                let label = ui.label(t("Private memory note or search"));
                ui.add(egui::TextEdit::multiline(&mut self.memory).desired_rows(2).char_limit(4000)).labelled_by(label.id);
                ui.label(t("Saving sends this exact note to your private Chibi memory. It does not promote it to your team or company."));
                ui.horizontal(|ui| {
                    if ui.add_enabled(!self.memory.trim().is_empty(), egui::Button::new(t("Recall memory"))).clicked() {
                        self.send(Request::Recall(self.memory.clone()));
                    }
                    if ui.add_enabled(!self.memory.trim().is_empty(), egui::Button::new(t("Save private note"))).clicked() {
                        self.send(Request::Remember(self.memory.clone()));
                    }
                });
            });
        });
        self.open = open;
    }
}

fn execute(client: &mut Client, request: Request) -> chieos_client::Result<Reply> {
    match request {
        Request::SignIn(provider) => client.sign_in_url(provider).map(Reply::Url),
        Request::Callback(url) => client.accept_callback(&url, now()).map(|_| Reply::Status("Signed in. Editing access verified.".into())),
        Request::Reconcile => client.reconcile(now()).map(|_| Reply::Status("Editing access verified.".into())),
        Request::SignOut => client.sign_out().map(|_| Reply::Status("Signed out. Local save and export remain available.".into())),
        Request::Chat(body) => {
            client.refresh(now())?;
            let answer = client.chibi("/api/ask-bill/chat", &body, now())?;
            Ok(Reply::Answer(answer["answer"].as_str().ok_or(Error::Invalid)?.into()))
        }
        Request::Recall(query) => {
            client.refresh(now())?;
            let response = client.chibi("/api/ask-bill/memory/recall", &json!({"query": query, "limit": 6}), now())?;
            Ok(Reply::Memory(response["context"].as_str().ok_or(Error::Invalid)?.into()))
        }
        Request::Remember(content) => {
            client.refresh(now())?;
            client.chibi("/api/ask-bill/memory/write", &json!({"kind": "fact", "content": content, "scope": "private", "explicit_promote": false}), now())?;
            Ok(Reply::Memory("Saved to private memory.".into()))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn document_context_shares_structure_not_pixels() {
        let mut s = photocraft_engine::Session::new();
        s.execute("file.new", json!({"width": 64, "height": 32})).unwrap();
        s.execute("layer.new.layer", json!({"name": "Logo"})).unwrap();
        let text = document_context(&s.active().unwrap().doc);
        assert!(text.contains("64 x 32 px"), "{text}");
        assert!(text.contains("Logo"), "{text}");
        assert!(text.len() < 2000, "metadata only");
    }
}
