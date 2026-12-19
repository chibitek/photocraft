//! chieOS sign-in and the scoped Chibi surface (macOS). Credentials, the installation key and the
//! offline lease stay inside the worker's Keychain-backed `chieos_client::Client`; the UI only
//! sends requests and shows replies. Mirrors chieOS PDF's panel so both apps behave the same.
//!
//! Privacy: nothing about the open document leaves the Mac unless "Include document details" is
//! ticked, and then only its name, pixel size, colour mode and layer names: never pixels.
use crate::i18n::t;
use chieos_client::{Client, Error};
use serde_json::{Value, json};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// How long a verified editing check is reused. Each full check reads and writes the Keychain,
/// verifies the lease (RS256) and signs a proof (P-256); a brush stroke or drag runs many edits a
/// second, so one check covers a short burst. Only that expensive work is reused: every edit still
/// checks the process denial latch, a pending sign-out, the account generation, the wall clock
/// against the highest time this process has seen and the lease's expiry, so a known refusal, a
/// sign-out, an account change or a clock moved back takes effect at once.
const EDITING_CHECK_REUSE: Duration = Duration::from_secs(2);

/// One verified editing check.
#[derive(Clone, Copy)]
struct Verified {
    /// When the full check ran (monotonic).
    checked: Instant,
    /// The lease's expiry (Unix seconds).
    expires: i64,
    /// The account generation the check ran under.
    account: u64,
}

/// The editing check's state in this process.
#[derive(Default)]
struct EditingCache {
    /// The verified result being reused, if any.
    hit: Option<Verified>,
    /// Highest wall-clock time any editing check in this process has seen. Never lowered, not
    /// even when the cached result is dropped or the account changes: an earlier time is a clock
    /// rollback and refuses editing without consulting anything else. (The Keychain's high-water
    /// mark only moves on a full check, so a time reached through cache hits is not in it.)
    seen: i64,
}

type VerifiedCheck = Arc<Mutex<EditingCache>>;

/// Whether editing is allowed, reusing a recent verified result from `cache` for the expensive
/// part only. `denied` is the cheap process-wide refusal latch; `full` is the complete check.
fn cached_access(cache: &VerifiedCheck, account: u64, at: Instant, now: i64, denied: impl Fn() -> bool, full: impl FnOnce() -> Option<i64>) -> bool {
    let Ok(mut cache) = cache.lock() else { return false };
    if denied() || now < cache.seen || now < 0 {
        cache.hit = None;
        return false;
    }
    cache.seen = now;
    if let Some(hit) = cache.hit
        && hit.account == account
        && at >= hit.checked
        && at.saturating_duration_since(hit.checked) < EDITING_CHECK_REUSE
        && now < hit.expires
    {
        return true;
    }
    // Anything else runs the full check, which also enforces the stored high-water mark.
    cache.hit = full().filter(|expires| now < *expires).map(|expires| Verified { checked: at, expires, account });
    // A refusal that landed while the full check ran wins.
    if denied() {
        cache.hit = None;
    }
    cache.hit.is_some()
}

/// What the worker does with a request, decided before it touches credentials or the network.
#[derive(Debug, PartialEq, Eq)]
enum Admission {
    /// A sign-in callback or sign-out: the account generation was advanced before it runs, so
    /// anything queued for the previous account is refused and the panel clears straight away.
    Transition,
    /// Account-scoped, but stamped for an earlier account: refused, never sent.
    Stale,
    Run,
}

fn admit(request: &Request, generation: &AtomicU64) -> Admission {
    match request {
        Request::Callback(_) | Request::SignOut => {
            generation.fetch_add(1, Ordering::SeqCst);
            Admission::Transition
        }
        Request::Chat(_, account) | Request::Recall(_, account) | Request::Remember(_, account) if *account != generation.load(Ordering::SeqCst) => Admission::Stale,
        _ => Admission::Run,
    }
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
    /// Account generation, shared with the worker, which advances it when a sign-in callback or
    /// sign-out starts. Requests carry it; the worker refuses stale ones before sending.
    generation: Arc<AtomicU64>,
    /// The generation whose content is shown; replies from any other generation are discarded.
    account: u64,
    /// Shared with the engine's editing check (see [`EDITING_CHECK_REUSE`]).
    verified: VerifiedCheck,
    /// Sign-outs requested but not yet carried out by the worker. Raised when Sign out is
    /// clicked and lowered only after the worker has cleared the stored session, so editing is
    /// refused from the click on, even while the logout request is queued or in flight and the
    /// stored lease would still verify.
    signing_out: Arc<AtomicUsize>,
}

/// Release pending denial only after the initialized client has actually handled logout.
fn execute_available(client: &mut chieos_client::Result<Client>, request: Request, signing_out: &AtomicUsize) -> chieos_client::Result<Reply> {
    let client = client.as_mut().map_err(|_| Error::Storage)?;
    let is_sign_out = matches!(request, Request::SignOut);
    let result = execute(client, request);
    if is_sign_out {
        // Client::sign_out sets process denial even when persistence or the network fails.
        signing_out.fetch_sub(1, Ordering::SeqCst);
    }
    result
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
        let generation = Arc::new(AtomicU64::new(0));
        let worker_generation = generation.clone();
        let signing_out = Arc::new(AtomicUsize::new(0));
        let worker_signing_out = signing_out.clone();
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
                let result = match admit(&request, &worker_generation) {
                    Admission::Stale => Ok(Reply::Status(STALE.into())),
                    admission => {
                        if admission == Admission::Transition {
                            // Let the panel clear the previous account before the exchange runs.
                            wake.request_repaint();
                        }
                        execute_available(&mut client, request, &worker_signing_out)
                    }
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
            generation,
            account: 0,
            verified: VerifiedCheck::default(),
            signing_out,
        }
    }

    /// Forget everything that belongs to the account that was signed in: Chibi's answer or
    /// recalled memory, unsent drafts and document-sharing consent. Replies still in flight for
    /// it are dropped by generation.
    fn clear_account_state(&mut self) {
        self.account = self.generation.load(Ordering::SeqCst);
        self.prompt.clear();
        self.answer.clear();
        self.memory.clear();
        self.share_document = false;
        if let Ok(mut verified) = self.verified.lock() {
            verified.hit = None;
        }
    }

    /// Follow the worker's account generation: when a sign-in callback or sign-out has started,
    /// clear the previous account's content now and wait for the result.
    fn sync_account(&mut self) {
        if self.generation.load(Ordering::SeqCst) != self.account {
            self.clear_account_state();
            self.busy = true;
            self.status = t("Switching accounts…").into();
        }
    }

    /// Apply one worker reply; returns a URL to open in the browser.
    fn apply(&mut self, reply: Reply) -> Option<String> {
        self.sync_account();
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
        Arc::new(self.editing_check_with(chieos_client::access_denied_in_process, |now| chieos_client::stored_offline_access(now).ok()))
    }

    /// [`Self::editing_check`] with the client's denial latch and full lease check supplied.
    fn editing_check_with<L: Fn() -> bool, F: Fn(i64) -> Option<i64>>(&self, latch: L, full: F) -> impl Fn() -> bool + use<L, F> {
        let cache = self.verified.clone();
        let generation = self.generation.clone();
        let signing_out = self.signing_out.clone();
        move || {
            let now = now();
            let account = generation.load(Ordering::SeqCst);
            let denied = || latch() || signing_out.load(Ordering::SeqCst) > 0;
            cached_access(&cache, account, Instant::now(), now, denied, || full(now))
        }
    }

    /// Sign out: editing is refused and nothing more is sent or shown for this account from now
    /// on, not from when the logout request returns. If the worker has stopped, editing stays
    /// refused (the stored session was never cleared, so refusing is what sign-out asked for).
    fn request_sign_out(&mut self) {
        self.signing_out.fetch_add(1, Ordering::SeqCst);
        self.generation.fetch_add(1, Ordering::SeqCst);
        self.clear_account_state();
        self.send(Request::SignOut);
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
        self.sync_account();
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
                        self.request_sign_out();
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

/// Status for a Chibi request refused because the account changed after it was queued.
const STALE: &str = "Not sent: the account changed before this request went out.";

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
            generation: Arc::new(AtomicU64::new(0)),
            account: 0,
            verified: VerifiedCheck::default(),
            signing_out: Arc::new(AtomicUsize::new(0)),
        }
    }

    /// What the worker does when a sign-in callback or sign-out starts, then its result.
    fn transition(p: &mut Panel, outcome: Reply) {
        assert_eq!(admit(&Request::SignOut, &p.generation), Admission::Transition);
        p.apply(outcome);
    }

    const NEVER: fn() -> bool = || false;

    #[test]
    fn a_verified_check_is_reused_briefly_and_never_past_expiry() {
        let cache = VerifiedCheck::default();
        let t0 = Instant::now();
        let calls = std::cell::Cell::new(0);
        let ok = |expires| {
            calls.set(calls.get() + 1);
            Some(expires)
        };
        assert!(cached_access(&cache, 0, t0, 1000, NEVER, || ok(2000)));
        // Within the reuse window: no new Keychain / crypto check.
        assert!(cached_access(&cache, 0, t0 + Duration::from_millis(500), 1000, NEVER, || ok(2000)));
        assert_eq!(calls.get(), 1);
        // After the window: checked again.
        assert!(cached_access(&cache, 0, t0 + EDITING_CHECK_REUSE, 1002, NEVER, || ok(2000)));
        assert_eq!(calls.get(), 2);
        // Lease expiry inside the window still refuses at once.
        assert!(!cached_access(&cache, 0, t0 + EDITING_CHECK_REUSE, 2000, NEVER, || None));
        // A failed check is never cached.
        assert!(!cached_access(&cache, 0, t0 + EDITING_CHECK_REUSE, 2000, NEVER, || None));
        assert!(cache.lock().unwrap().hit.is_none());
    }

    #[test]
    fn a_cached_check_never_hides_a_clock_rollback() {
        // Review of 4bf6eb26e: a hit at wall time 900, after a check at 1000, was accepted.
        // A rollback is now refused outright, whatever the full check would say.
        let cache = VerifiedCheck::default();
        let t0 = Instant::now();
        let accepts = || Some(2000);
        assert!(cached_access(&cache, 0, t0, 1000, NEVER, accepts));
        assert!(!cached_access(&cache, 0, t0 + Duration::from_millis(500), 900, NEVER, accepts));
        // A forward step inside the window is a cache hit; a later step back is still caught.
        let full_ran = std::cell::Cell::new(false);
        let counted = || {
            full_ran.set(true);
            Some(2000)
        };
        assert!(cached_access(&cache, 0, t0, 1000, NEVER, accepts));
        assert!(cached_access(&cache, 0, t0 + Duration::from_millis(100), 1001, NEVER, counted));
        assert!(!full_ran.get(), "a forward step inside the window is a cache hit");
        assert!(!cached_access(&cache, 0, t0 + Duration::from_millis(200), 1000, NEVER, accepts));
    }

    #[test]
    fn a_rollback_after_a_cache_hit_is_refused_even_by_a_lenient_full_check() {
        // Review of 30a42df8d: full check at 1000 (stored high-water 1000), cache hit at 1001,
        // then the clock back to 1000. The stored mark never saw 1001, so the full check alone
        // accepts 1000. The process-wide mark refuses it, and keeps refusing until time passes it.
        let cache = VerifiedCheck::default();
        let t0 = Instant::now();
        let stored_high_water = std::cell::Cell::new(i64::MIN);
        // Models the storage rule: refuse an earlier time than the stored mark, else record it.
        let storage_check = |now: i64| {
            if now < stored_high_water.get() {
                return None;
            }
            stored_high_water.set(now);
            Some(2000)
        };
        assert!(cached_access(&cache, 0, t0, 1000, NEVER, || storage_check(1000)));
        assert!(cached_access(&cache, 0, t0 + Duration::from_millis(100), 1001, NEVER, || storage_check(1001)));
        assert_eq!(stored_high_water.get(), 1000, "a cache hit does not reach the stored mark");
        assert!(storage_check(1000).is_some(), "the stored rule alone would accept the rollback");
        assert!(!cached_access(&cache, 0, t0 + Duration::from_millis(200), 1000, NEVER, || storage_check(1000)));
        // Dropping the cached result (as an account change does) does not forget the mark.
        cache.lock().unwrap().hit = None;
        assert!(!cached_access(&cache, 0, t0 + EDITING_CHECK_REUSE, 1000, NEVER, || storage_check(1000)));
        assert!(!cached_access(&cache, 1, t0 + EDITING_CHECK_REUSE, 1000, NEVER, || Some(2000)));
        // Once the clock passes the mark again, editing resumes.
        assert!(cached_access(&cache, 0, t0 + EDITING_CHECK_REUSE, 1001, NEVER, || storage_check(1001)));
        // A clock that cannot be read never grants editing.
        assert!(!cached_access(&VerifiedCheck::default(), 0, t0, -1, NEVER, || Some(2000)));
    }

    #[test]
    fn a_cached_check_never_hides_a_new_denial() {
        let cache = VerifiedCheck::default();
        let t0 = Instant::now();
        let denied = std::cell::Cell::new(false);
        assert!(cached_access(&cache, 0, t0, 1000, || denied.get(), || Some(2000)));
        // A refusal (sign-out, server denial, failed account change) lands inside the window.
        denied.set(true);
        assert!(!cached_access(&cache, 0, t0 + Duration::from_millis(100), 1000, || denied.get(), || Some(2000)));
        assert!(cache.lock().unwrap().hit.is_none(), "the cached approval is dropped");
        // A refusal that lands while the full check runs wins over its result.
        let cache = VerifiedCheck::default();
        let late = std::cell::Cell::new(false);
        let full = || {
            late.set(true);
            Some(2000)
        };
        assert!(!cached_access(&cache, 0, t0, 1000, || late.get(), full));
        assert!(cache.lock().unwrap().hit.is_none());
    }

    #[test]
    fn a_cached_check_does_not_carry_over_an_account_change() {
        let cache = VerifiedCheck::default();
        let t0 = Instant::now();
        let full_ran = std::cell::Cell::new(false);
        assert!(cached_access(&cache, 0, t0, 1000, NEVER, || Some(2000)));
        let full = || {
            full_ran.set(true);
            None
        };
        assert!(!cached_access(&cache, 1, t0 + Duration::from_millis(100), 1000, NEVER, full));
        assert!(full_ran.get(), "a new account generation needs its own full check");
    }

    #[test]
    fn queued_chibi_requests_are_never_sent_for_the_next_account() {
        // Review of 4bf6eb26e: a draft queued behind a sign-in callback went out with the next
        // account's credentials. The worker now refuses it before any refresh or network call,
        // whatever the callback's outcome.
        for request in [Request::Callback("chieos-photo://auth/callback?code=x".into()), Request::SignOut] {
            let generation = AtomicU64::new(0);
            let queued = [Request::Chat(json!({"prompt": "A's draft"}), 0), Request::Recall("A's query".into(), 0), Request::Remember("A's note".into(), 0)];
            assert_eq!(admit(&request, &generation), Admission::Transition);
            for q in &queued {
                assert_eq!(admit(q, &generation), Admission::Stale);
            }
            // Requests made after the transition, for the account now shown, still run.
            assert_eq!(admit(&Request::Chat(json!({}), 1), &generation), Admission::Run);
            assert_eq!(admit(&Request::Reconcile, &generation), Admission::Run);
            assert_eq!(admit(&Request::SignIn("google"), &generation), Admission::Run);
        }
        // A request queued before the transition, for the account that is still signed in, runs.
        let generation = AtomicU64::new(0);
        assert_eq!(admit(&Request::Chat(json!({}), 0), &generation), Admission::Run);
    }

    #[test]
    fn the_panel_clears_when_a_transition_starts_not_when_it_ends() {
        let mut p = panel();
        p.apply(Reply::Answer("A's answer".into(), 0));
        p.prompt = "A's draft".into();
        p.memory = "A's memory draft".into();
        p.share_document = true;
        // A callback arrives from the OS straight to the worker, which starts the exchange.
        assert_eq!(admit(&Request::Callback(String::new()), &p.generation), Admission::Transition);
        p.sync_account();
        assert!(p.answer.is_empty() && p.prompt.is_empty() && p.memory.is_empty() && !p.share_document);
        assert!(p.busy, "nothing can be sent until the transition reports back");
        // Anything the panel now stamps belongs to the new generation.
        assert_eq!(p.account, p.generation.load(Ordering::SeqCst));
        // Whether the exchange then fails or succeeds, the panel stays clear and usable.
        p.apply(account_transition::<()>(Err(Error::Network), "Signed in."));
        assert!(!p.busy && p.answer.is_empty());
    }

    #[test]
    fn signing_out_drops_the_cached_check() {
        let mut p = panel();
        p.verified.lock().unwrap().hit = Some(Verified { checked: Instant::now(), expires: i64::MAX, account: 0 });
        transition(&mut p, Reply::AccountChanged("Signed out.".into()));
        assert!(p.verified.lock().unwrap().hit.is_none());
    }

    #[test]
    fn editing_is_refused_from_the_sign_out_click_not_when_logout_returns() {
        // Review of 30a42df8d: after Sign out, the next edit ran a fresh full check that the
        // still-stored lease passed, because the client only clears it once the logout request
        // returns. The pending sign-out now refuses first, without running the full check.
        let mut p = panel();
        let check = p.editing_check_with(|| false, |_| Some(i64::MAX));
        assert!(check(), "signed in: editing allowed");
        p.request_sign_out();
        let full_ran = std::cell::Cell::new(false);
        let check = p.editing_check_with(
            || false,
            |_| {
                full_ran.set(true);
                Some(i64::MAX)
            },
        );
        assert!(!check(), "the stored lease still verifies, but sign-out is pending");
        assert!(!full_ran.get());
        assert!(p.verified.lock().unwrap().hit.is_none());
        // The worker lowers the counter only after Client::sign_out has cleared the session,
        // which also sets the process denial latch; the full check then refuses on its own.
        p.signing_out.fetch_sub(1, Ordering::SeqCst);
        assert!(!p.editing_check_with(|| true, |_| Some(i64::MAX))());
    }

    #[test]
    fn unavailable_worker_keeps_sign_out_denial_after_storage_recovers() {
        let mut p = panel();
        p.request_sign_out();
        assert!(execute_available(&mut Err(Error::Storage), Request::SignOut, &p.signing_out).is_err());
        // Initialization failed: execute and Client::sign_out never run.
        // A separate storage read may recover and see the old valid lease.
        assert!(!p.editing_check_with(|| false, |_| Some(i64::MAX))());
        assert_eq!(p.signing_out.load(Ordering::SeqCst), 1);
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
        transition(&mut p, Reply::AccountChanged("Signed out.".into()));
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
            p.verified.lock().unwrap().hit = Some(Verified { checked: Instant::now(), expires: i64::MAX, account: 0 });
            let status = error.to_string();
            transition(&mut p, account_transition::<()>(Err(error), "Signed in."));
            assert!(p.answer.is_empty() && p.prompt.is_empty() && p.memory.is_empty(), "{status}");
            assert!(!p.share_document && p.verified.lock().unwrap().hit.is_none(), "{status}");
            assert_eq!(p.status, status, "the failure is still reported");
            // A reply for the previous account that lands afterwards is dropped too.
            p.apply(Reply::Answer("A's late answer".into(), before));
            assert!(p.answer.is_empty(), "{status}");
        }
        // A failed sign-out clears as well.
        let mut p = panel();
        p.apply(Reply::Memory("A's note".into(), 0));
        transition(&mut p, account_transition::<()>(Err(Error::Network), "Signed out."));
        assert!(p.answer.is_empty());
    }

    #[test]
    fn a_reply_from_before_the_account_change_is_dropped() {
        let mut p = panel();
        let before = p.account;
        transition(&mut p, Reply::AccountChanged("Signed in.".into()));
        p.apply(Reply::Answer("for the previous account".into(), before));
        p.apply(Reply::Memory("previous account's memory".into(), before));
        assert!(p.answer.is_empty(), "a stale reply must not restore the old account's content");
        p.apply(Reply::Answer("for this account".into(), p.account));
        assert_eq!(p.answer, "for this account");
    }
}
