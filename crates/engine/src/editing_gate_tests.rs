//! chieOS editing gate: without verified access every document change (and new blank documents)
//! is refused, while opening, saving and exporting keep working so unsaved work is never trapped.

use super::*;
use serde_json::{Value, json};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

fn gated() -> (Session, Arc<AtomicBool>) {
    let mut s = Session::new();
    let allowed = Arc::new(AtomicBool::new(true));
    let flag = allowed.clone();
    s.set_editing_check(Some(Arc::new(move || flag.load(Ordering::SeqCst))));
    s.execute("file.new", json!({"width": 20, "height": 10})).unwrap();
    s.execute("layer.new.layer", json!({})).unwrap();
    s.execute("edit.fill", json!({"color": "#ff0000"})).unwrap();
    (s, allowed)
}

fn locked(r: Result<Value>) -> bool {
    matches!(r, Err(EngineError::Other(m)) if m == EDITING_LOCKED)
}

#[test]
fn edits_undo_and_history_are_refused_without_access() {
    let (mut s, allowed) = gated();
    allowed.store(false, Ordering::SeqCst);
    let doc = s.active().unwrap().doc.clone();
    let revision = s.active().unwrap().revision;
    assert!(locked(s.execute("edit.fill", json!({"color": "#00ff00"}))));
    assert!(locked(s.execute("layer.new.layer", json!({}))));
    assert!(locked(s.execute("edit.undo", json!({}))));
    assert!(locked(s.execute("history.stepBackward", json!({}))));
    assert!(locked(s.execute("history.selectState", json!({"state": 0}))));
    assert!(Arc::ptr_eq(&s.active().unwrap().doc, &doc), "the document is unchanged");
    assert_eq!(s.active().unwrap().revision, revision);
    // Access verified again: editing resumes where it stopped.
    allowed.store(true, Ordering::SeqCst);
    s.execute("edit.undo", json!({})).unwrap();
    s.execute("edit.redo", json!({})).unwrap();
    s.execute("edit.fill", json!({"color": "#0000ff"})).unwrap();
}

#[test]
fn open_save_and_export_stay_available_without_access() {
    let (mut s, allowed) = gated();
    allowed.store(false, Ordering::SeqCst);
    // Creating a blank document is gated, as in chieOS PDF; opening an existing file is not.
    assert!(locked(s.execute("file.new", json!({"width": 8, "height": 8}))));
    let png = photocraft_io::export(&s.active().unwrap().doc, "png", &Default::default()).unwrap();
    crate::file_cmds::open_bytes_as(&mut s, "kept.png", &png.bytes, None, None).unwrap();
    // The unsaved document still encodes for Save and Export.
    for ext in ["psd", "png", "jpg"] {
        photocraft_io::export(&s.active().unwrap().doc, ext, &Default::default()).unwrap();
    }
}

#[test]
fn no_check_means_editing_is_open() {
    let mut s = Session::new();
    s.execute("file.new", json!({"width": 4, "height": 4})).unwrap();
    s.execute("edit.fill", json!({"color": "#ff0000"})).unwrap();
    s.execute("edit.undo", json!({})).unwrap();
}

#[test]
fn history_panel_commands_are_refused_without_access() {
    let (mut s, allowed) = gated();
    s.execute("edit.fill", json!({"color": "#00ff00"})).unwrap();
    s.execute("edit.undo", json!({})).unwrap();
    allowed.store(false, Ordering::SeqCst);
    let doc = s.active().unwrap().doc.clone();
    let states = s.active().unwrap().history.entries().len();
    assert!(locked(s.execute("history.undo", json!({}))));
    assert!(locked(s.execute("history.redo", json!({}))));
    assert!(locked(s.execute("history.deleteState", json!({"state": 1}))));
    assert!(locked(s.execute("history.newDocument", json!({}))));
    // The shared stepping methods refuse too, whatever calls them.
    assert!(!s.undo());
    assert!(!s.redo());
    assert!(Arc::ptr_eq(&s.active().unwrap().doc, &doc), "the document is unchanged");
    assert_eq!(s.active().unwrap().history.entries().len(), states);
    assert_eq!(s.documents().len(), 1);
}

fn flat(doc: &photocraft_doc::Document) -> Vec<[f32; 4]> {
    let png = photocraft_io::export(doc, "png", &Default::default()).unwrap();
    let mut s = Session::new();
    crate::file_cmds::open_bytes_as(&mut s, "flat.png", &png.bytes, None, None).unwrap();
    let d = &s.active().unwrap().doc;
    let px = crate::file_cmds::flattened_checked(d, d.pixel_format(), "test").unwrap();
    (0..d.size.height as i32).flat_map(|y| (0..d.size.width as i32).map(move |x| (x, y))).map(|(x, y)| px.rgba(x, y)).collect()
}

#[test]
fn saving_without_access_writes_a_pending_move_to_disk() {
    let (mut s, allowed) = gated();
    s.execute("select.rect", json!({"x": 0, "y": 0, "width": 5, "height": 5})).unwrap();
    s.execute("select.float", json!({"dx": 6, "dy": 3})).unwrap();
    let shown = crate::float_cmds::displayed(s.active().unwrap(), (0, 0)).expect("a pending move");
    let before = s.active().unwrap().doc.clone();
    allowed.store(false, Ordering::SeqCst);
    // A new move is an edit and is refused; the pending one stays as it was.
    assert!(locked(s.execute("select.float", json!({"dx": 1, "dy": 0}))));
    assert_eq!(crate::float_cmds::floating(s.active().unwrap()).unwrap().offset, (6, 3));
    let dir = std::env::temp_dir().join(format!("chieos-gate-{}-{:?}", std::process::id(), std::thread::current().id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("copy.png");
    s.execute("file.saveACopy", json!({"path": path.to_str().unwrap(), "layers": false})).unwrap();
    // The move made while access was verified is placed exactly as shown, and the file on disk
    // has it: reopening after a restart gives the same pixels the user saw.
    assert!(crate::float_cmds::floating(s.active().unwrap()).is_none());
    assert!(!Arc::ptr_eq(&s.active().unwrap().doc, &before), "the move reached the document");
    let mut reopened = Session::new();
    crate::file_cmds::open_bytes_as(&mut reopened, "copy.png", &std::fs::read(&path).unwrap(), None, None).unwrap();
    assert_eq!(flat(&reopened.active().unwrap().doc), flat(&shown), "the saved file holds the moved pixels");
    assert_eq!(flat(&s.active().unwrap().doc), flat(&shown));
    // Placing the authorized move does not reopen editing: undoing it or editing is refused.
    assert!(locked(s.execute("edit.undo", json!({}))));
    assert!(locked(s.execute("edit.fill", json!({"color": "#00ff00"}))));
    assert!(locked(s.execute("select.float", json!({"dx": 1, "dy": 0}))));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn the_gate_is_back_after_placing_a_move() {
    let (mut s, allowed) = gated();
    s.execute("select.all", json!({})).unwrap();
    s.execute("select.float", json!({"dx": 2, "dy": 0})).unwrap();
    allowed.store(false, Ordering::SeqCst);
    // An explicit drop places the authorized move; nothing else gets through.
    assert_eq!(s.execute("select.drop", json!({})).unwrap()["dropped"], json!(true));
    assert!(s.require_editing_access().is_err(), "the check is restored after placing");
    assert!(locked(s.execute("edit.fill", json!({"color": "#00ff00"}))));
    // A panic while the gate is lifted still restores it.
    let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| s.with_editing_gate_lifted(|_| panic!("boom"))));
    assert!(r.is_err());
    assert!(locked(s.execute("edit.fill", json!({"color": "#00ff00"}))));
}
