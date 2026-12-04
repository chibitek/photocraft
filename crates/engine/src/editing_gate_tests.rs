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
