//! chieOS editing gate at the app's own Save: a selection move made while access was verified
//! is written to disk exactly as shown even after access lapses, never silently left out.

use crate::PhotocraftApp;
use serde_json::json;
use std::cell::RefCell;
use std::rc::Rc;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

fn flat(doc: &photocraft_doc::Document) -> Vec<u8> {
    photocraft_io::export(doc, "png", &Default::default()).unwrap().bytes
}

fn app(written: Rc<RefCell<Vec<(String, photocraft_doc::Document)>>>) -> (PhotocraftApp, Arc<AtomicBool>) {
    let services = crate::Services {
        export: Some(Box::new(move |doc, path, _| {
            written.borrow_mut().push((path.to_string(), doc.clone()));
            photocraft_io::export(doc, path, &Default::default()).map(|r| (r.bytes, r.warnings)).map_err(|e| e.to_string())
        })),
        write: Some(Box::new(|_, _| Ok(()))),
        ..Default::default()
    };
    let mut app = PhotocraftApp::new(photocraft_engine::Session::new(), services);
    let allowed = Arc::new(AtomicBool::new(true));
    let flag = allowed.clone();
    app.session.set_editing_check(Some(Arc::new(move || flag.load(Ordering::SeqCst))));
    app.run("file.new", json!({"width": 20, "height": 10})).unwrap();
    app.run("layer.new.layer", json!({})).unwrap();
    app.run("edit.fill", json!({"color": "#ff0000"})).unwrap();
    (app, allowed)
}

#[test]
fn save_without_access_writes_the_pending_move() {
    for id in ["file.save", "file.saveAs"] {
        let written = Rc::new(RefCell::new(Vec::new()));
        let (mut app, allowed) = app(written.clone());
        let ctx = egui::Context::default();
        app.run("select.rect", json!({"x": 0, "y": 0, "width": 5, "height": 5})).unwrap();
        app.run("select.float", json!({"dx": 6, "dy": 3})).unwrap();
        let shown = photocraft_engine::float_cmds::displayed(app.session.active().unwrap(), (0, 0)).unwrap();
        allowed.store(false, Ordering::SeqCst);
        crate::menus::invoke(&mut app, &ctx, id, json!({"path": "out/kept.psd"})).unwrap();
        let written = written.borrow();
        let (path, doc) = written.last().expect("the save wrote a file");
        assert_eq!(path, "out/kept.psd");
        assert_eq!(flat(doc), flat(&shown), "{id}: the file holds the moved pixels as shown");
        assert!(photocraft_engine::float_cmds::floating(app.session.active().unwrap()).is_none());
        // Editing stays locked.
        assert!(app.run("edit.fill", json!({"color": "#00ff00"})).is_err());
    }
}

/// Save a Copy takes the document when asked, before its save dialog; the copy written once the
/// dialog is answered holds the move too. (Quick Export runs the engine's own export command,
/// which places the move first.)
#[test]
fn a_copy_without_access_writes_the_pending_move() {
    let id = "file.saveACopy";
    let written = Rc::new(RefCell::new(Vec::new()));
    let (mut app, allowed) = app(written.clone());
    let answer = crate::file_dialog::FileDialogAnswer::SaveTo("out/copy.png".into());
    app.services.file_dialog = Some(crate::file_dialog::fake(vec![Some(answer)]).0);
    let ctx = egui::Context::default();
    app.run("select.rect", json!({"x": 0, "y": 0, "width": 5, "height": 5})).unwrap();
    app.run("select.float", json!({"dx": 6, "dy": 3})).unwrap();
    let shown = photocraft_engine::float_cmds::displayed(app.session.active().unwrap(), (0, 0)).unwrap();
    allowed.store(false, Ordering::SeqCst);
    crate::menus::invoke(&mut app, &ctx, id, json!({})).unwrap();
    app.poll_file_dialog(&ctx, None);
    let written = written.borrow();
    let (path, doc) = written.last().unwrap_or_else(|| panic!("{id} wrote a file"));
    assert!(path.ends_with("copy.png"), "{id}: {path}");
    assert_eq!(flat(doc), flat(&shown), "{id}: the file holds the moved pixels as shown");
    assert!(photocraft_engine::float_cmds::floating(app.session.active().unwrap()).is_none());
    assert!(app.run("edit.fill", json!({"color": "#00ff00"})).is_err());
}

#[test]
fn denied_save_reopens_layered_psd_from_disk_with_pending_pixels() {
    let written = Rc::new(RefCell::new(Vec::new()));
    let (mut app, allowed) = app(written);
    app.services.write = Some(Box::new(|path, bytes| std::fs::write(path, bytes).map_err(|e| e.to_string())));
    app.run("select.rect", json!({"x": 0, "y": 0, "width": 5, "height": 5})).unwrap();
    app.run("select.float", json!({"dx": 6, "dy": 3})).unwrap();
    let shown = photocraft_engine::float_cmds::displayed(app.session.active().unwrap(), (0, 0)).unwrap();
    let path = std::env::temp_dir().join(format!("chieos-denied-save-{}.psd", std::process::id()));
    allowed.store(false, Ordering::SeqCst);
    crate::menus::invoke(&mut app, &egui::Context::default(), "file.saveAs", json!({"path": path})).unwrap();
    drop(app);
    let bytes = std::fs::read(&path).unwrap();
    let reopened = photocraft_io::import("kept.psd", &bytes).unwrap().document;
    assert_eq!(flat(&reopened), flat(&shown));
    let names = |doc: &photocraft_doc::Document| doc.walk().into_iter().map(|(_, _, l)| l.name.clone()).collect::<Vec<_>>();
    assert_eq!(names(&reopened), names(&shown));
    assert_eq!(reopened.size, shown.size);
    std::fs::remove_file(path).unwrap();
}
