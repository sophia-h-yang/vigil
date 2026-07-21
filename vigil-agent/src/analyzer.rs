//! Scene analysis — the one faked input in the whole system.
//!
//! # Where VIGIL ends and the OEM's stack begins
//!
//! VIGIL is **not a perception system.** In a real deployment the OEM already
//! owns the camera pipeline and the fall-detection model that produces a
//! confidence score. VIGIL consumes that signal; it does not build it.
//!
//! So this module has two layers:
//!
//! * [`analyze_scene_mock`] — the **guaranteed default**. Hardcoded
//!   `("person on floor", 0.94)`, no ML, no camera. This is the always-working
//!   path so the end-to-end demo runs on any machine.
//! * The real detector (camera capture via `fswebcam` + an ONNX model through
//!   the `tract` crate) lives behind the `camera` cargo feature, which is
//!   **off by default**. The real model would drop in behind the exact same
//!   `(description, confidence)` interface — a swap, not a rewrite.

/// The mock analyzer. Returns a `(description, confidence)` pair exactly as the
/// real OEM perception model would. `person_on_floor` is the scenario the demo
/// exercises.
///
/// Net: exactly one input to VIGIL is faked (the confidence score). Everything
/// downstream — the threshold, the response window, the escalation decision,
/// the audit chain — runs for real.
pub fn analyze_scene_mock(scene: &str) -> (String, f32) {
    match scene {
        "person_on_floor" => ("person on floor".to_string(), 0.94),
        "clear" => ("scene clear".to_string(), 0.10),
        other => (format!("unrecognized scene: {other}"), 0.0),
    }
}

/// Analyze a scene. With the `camera` feature this would capture a frame and run
/// the on-device model; by default it delegates to [`analyze_scene_mock`].
pub fn analyze_scene(scene: &str) -> (String, f32) {
    #[cfg(feature = "camera")]
    {
        // Real path (feature-gated, not built by default). Intentionally a
        // stub: capture with `fswebcam`, run ONNX via `tract`, return the real
        // confidence. Falls back to the mock if capture/inference is
        // unavailable so the demo never breaks.
        match camera_capture_and_detect(scene) {
            Some(result) => result,
            None => analyze_scene_mock(scene),
        }
    }
    #[cfg(not(feature = "camera"))]
    {
        analyze_scene_mock(scene)
    }
}

#[cfg(feature = "camera")]
fn camera_capture_and_detect(_scene: &str) -> Option<(String, f32)> {
    // Integration point for `fswebcam` + `tract` ONNX inference on the Pi.
    // Left unimplemented in the MVP; the mock is the shipped path.
    None
}
