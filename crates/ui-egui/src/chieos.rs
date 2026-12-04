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
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// How long a verified editing check is reused. Each full check reads and writes the Keychain,
/// verifies the lease (RS256) and signs a proof (P-256); a brush stroke or drag runs many edits a
/// second, so one check covers a short burst. Never reused past the lease's own expiry, and
/// dropped at once on sign-in or sign-out.
const EDITING_CHECK_REUSE: Duration = Duration::from_secs(2);

/// The last verified editing check: when it ran, and the lease expiry (Unix seconds) it reported.
type VerifiedCheck = Arc<Mutex<Option<(Instant, i64)>>>;

/// Whether editing is allowed, reusing a recent verified result from `cache`.
fn cached_access(cache: &VerifiedCheck, at: Instant, now: i64, full: impl FnOnce() -> Option<i64>) -> bool {
    let Ok(mut last) = cache.lock() else { return false };
    if let Some((checked, expires)) = *last
        && at.saturating_duration_since(checked) < EDITING_CHECK_REUSE
        && at >= checked
        && now < expires
    {
        return true;
    }
    *last = full().filter(|expires| now < *expires).map(|expires| (at, expires));
    last.is_some()
}

/// Layer names shared at most, so a huge document cannot flood the request.
const MAX_SHARED_LAYERS: usize = 200;

pub enum Request {
    SignIn(&'static str),
    Callback(String),
    Reconcile,
    SignOut,
    /// Account-scoped requests carry the panel's account generation, echoed in the reply, so a
    /// reply that lands after a sign-in or sign-out is dropped instead of shown to the new account.
    Chat(Value, u64),
    Recall(String, u64),
    Remember(String, u64),
}

enum Reply {
    Url(String),
    Status(String),
    Answer(String, u64),
    Memory(String, u64),
    /// Signed in (possibly as someone else) or signed out: everything account-scoped is cleared.
    AccountChanged(String),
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
    /// Bumped on every sign-in and sign-out; replies from an older generation are discarded.
    account: u64,
    /// Shared with the engine's editing check (see [`EDITING_CHECK_REUSE`]).
    verified: VerifiedCheck,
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
            account: 0,
            verified: VerifiedCheck::default(),
        }
    }

    /// Forget everything that belongs to the account that was signed in: Chibi's answer or
    /// recalled memory, unsent drafts and document-sharing consent. Replies still in flight for
    /// it are dropped by generation.
    fn clear_account_state(&mut self) {
        self.account = self.account.wrapping_add(1);
        self.prompt.clear();
        self.answer.clear();
        self.memory.clear();
        self.share_document = false;
        if let Ok(mut verified) = self.verified.lock() {
            *verified = None;
        }
    }

    /// Apply one worker reply; returns a URL to open in the browser.
    fn apply(&mut self, reply: Reply) -> Option<String> {
        self.busy = false;
        match reply {
            Reply::Url(url) => {
                self.status = t("Complete sign-in in your browser.").into();
                return Some(url);
            }
            Reply::Status(status) => self.status = status,
            Reply::AccountChanged(status) => {
                self.clear_account_state();
                self.status = status;
            }
            Reply::Answer(answer, account) if account == self.account => {
                self.answer = answer;
                self.status = t("Chibi replied.").into();
            }
            Reply::Memory(memory, account) if account == self.account => {
                self.answer = memory;
                self.status = t("Memory request completed.").into();
            }
            // From before a sign-in or sign-out: not this account's to show.
            Reply::Answer(..) | Reply::Memory(..) => {}
        }
        None
    }

    /// The engine's editing check: true while the stored 14-day offline lease verifies. A
    /// verified result is reused for [`EDITING_CHECK_REUSE`] so painting stays responsive.
    pub fn editing_check(&self) -> photocraft_engine::EditingCheck {
        let cache = self.verified.clone();
        Arc::new(move || {
            let now = now();
            cached_access(&cache, Instant::now(), now, || chieos_client::stored_offline_access(now).ok())
        })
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
            if let Some(url) = self.apply(reply) {
                ctx.open_url(egui::OpenUrl::new_tab(url));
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
                        self.clear_account_state();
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
                    self.send(Request::Chat(json!({"prompt": prompt}), self.account));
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
                        self.send(Request::Recall(self.memory.clone(), self.account));
                    }
                    if ui.add_enabled(!self.memory.trim().is_empty(), egui::Button::new(t("Save private note"))).clicked() {
                        self.send(Request::Remember(self.memory.clone(), self.account));
                    }
                });
            });
        });
        self.open = open;
    }
}

/// The reply to a sign-in or sign-out: always an account change, carrying the error when it failed.
fn account_transition<T>(result: chieos_client::Result<T>, done: &str) -> Reply {
    Reply::AccountChanged(match result {
        Ok(_) => done.into(),
        Err(error) => error.to_string(),
    })
}

fn execute(client: &mut Client, request: Request) -> chieos_client::Result<Reply> {
    match request {
        Request::SignIn(provider) => client.sign_in_url(provider).map(Reply::Url),
        // A sign-in callback or sign-out changes (or may have partly changed) whose account is
        // stored: the exchange saves the new session before it is verified, and sign-out clears
        // the local session even when the server call fails. So every outcome, success or
        // failure, clears what was shown for the previous account.
        Request::Callback(url) => Ok(account_transition(client.accept_callback(&url, now()), "Signed in. Editing access verified.")),
        Request::Reconcile => client.reconcile(now()).map(|_| Reply::Status("Editing access verified.".into())),
        Request::SignOut => Ok(account_transition(client.sign_out(), "Signed out. Local save and export remain available.")),
        Request::Chat(body, account) => {
            client.refresh(now())?;
            let answer = client.chibi("/api/ask-bill/chat", &body, now())?;
            Ok(Reply::Answer(answer["answer"].as_str().ok_or(Error::Invalid)?.into(), account))
        }
        Request::Recall(query, account) => {
            client.refresh(now())?;
            let response = client.chibi("/api/ask-bill/memory/recall", &json!({"query": query, "limit": 6}), now())?;
            Ok(Reply::Memory(response["context"].as_str().ok_or(Error::Invalid)?.into(), account))
        }
        Request::Remember(content, account) => {
            client.refresh(now())?;
            client.chibi("/api/ask-bill/memory/write", &json!({"kind": "fact", "content": content, "scope": "private", "explicit_promote": false}), now())?;
            Ok(Reply::Memory("Saved to private memory.".into(), account))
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

    fn panel() -> Panel {
        let (sender, _requests) = mpsc::channel();
        let (_replies, incoming) = mpsc::channel();
        Panel {
            open: true,
            sender,
            replies: incoming,
            busy: false,
            status: String::new(),
            prompt: String::new(),
            answer: String::new(),
            share_document: false,
            memory: String::new(),
            account: 0,
            verified: VerifiedCheck::default(),
        }
    }

    #[test]
    fn a_verified_check_is_reused_briefly_and_never_past_expiry() {
        let cache = VerifiedCheck::default();
        let t0 = Instant::now();
        let calls = std::cell::Cell::new(0);
        let ok = |expires| {
            calls.set(calls.get() + 1);
            Some(expires)
        };
        assert!(cached_access(&cache, t0, 1000, || ok(2000)));
        // Within the reuse window: no new Keychain / crypto check.
        assert!(cached_access(&cache, t0 + Duration::from_millis(500), 1000, || ok(2000)));
        assert_eq!(calls.get(), 1);
        // After the window: checked again.
        assert!(cached_access(&cache, t0 + EDITING_CHECK_REUSE, 1002, || ok(2000)));
        assert_eq!(calls.get(), 2);
        // Lease expiry inside the window still refuses at once.
        assert!(!cached_access(&cache, t0 + EDITING_CHECK_REUSE, 2000, || None));
        // A failed check is never cached.
        assert!(!cached_access(&cache, t0, 1000, || None));
        assert!(cache.lock().unwrap().is_none());
    }

    #[test]
    fn signing_out_drops_the_cached_check() {
        let mut p = panel();
        *p.verified.lock().unwrap() = Some((Instant::now(), i64::MAX));
        p.apply(Reply::AccountChanged("Signed out.".into()));
        assert!(p.verified.lock().unwrap().is_none());
    }

    #[test]
    fn an_account_change_clears_private_chibi_content() {
        let mut p = panel();
        p.apply(Reply::Memory("A's recalled note".into(), 0));
        p.prompt = "A's draft".into();
        p.memory = "A's memory draft".into();
        p.share_document = true;
        assert_eq!(p.answer, "A's recalled note");
        // Signing out, or a sign-in callback (maybe as someone else), clears it all.
        p.apply(Reply::AccountChanged("Signed out.".into()));
        assert!(p.answer.is_empty() && p.prompt.is_empty() && p.memory.is_empty());
        assert!(!p.share_document, "document-sharing consent does not carry over");
    }

    #[test]
    fn a_failed_or_partial_sign_in_still_clears_the_previous_account() {
        for error in [Error::Network, Error::Denied, Error::Invalid, Error::Storage] {
            let mut p = panel();
            let before = p.account;
            p.apply(Reply::Answer("A's answer".into(), before));
            p.prompt = "A's draft".into();
            p.memory = "A's memory draft".into();
            p.share_document = true;
            *p.verified.lock().unwrap() = Some((Instant::now(), i64::MAX));
            let status = error.to_string();
            p.apply(account_transition::<()>(Err(error), "Signed in."));
            assert!(p.answer.is_empty() && p.prompt.is_empty() && p.memory.is_empty(), "{status}");
            assert!(!p.share_document && p.verified.lock().unwrap().is_none(), "{status}");
            assert_eq!(p.status, status, "the failure is still reported");
            // A reply for the previous account that lands afterwards is dropped too.
            p.apply(Reply::Answer("A's late answer".into(), before));
            assert!(p.answer.is_empty(), "{status}");
        }
        // A failed sign-out clears as well.
        let mut p = panel();
        p.apply(Reply::Memory("A's note".into(), 0));
        p.apply(account_transition::<()>(Err(Error::Network), "Signed out."));
        assert!(p.answer.is_empty());
    }

    #[test]
    fn a_reply_from_before_the_account_change_is_dropped() {
        let mut p = panel();
        let before = p.account;
        p.apply(Reply::AccountChanged("Signed in.".into()));
        p.apply(Reply::Answer("for the previous account".into(), before));
        p.apply(Reply::Memory("previous account's memory".into(), before));
        assert!(p.answer.is_empty(), "a stale reply must not restore the old account's content");
        p.apply(Reply::Answer("for this account".into(), p.account));
        assert_eq!(p.answer, "for this account");
    }
}
