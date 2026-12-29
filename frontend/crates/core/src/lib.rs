pub mod actions;
pub mod engine;
pub mod history;
pub mod http;
pub mod npm;
pub mod options;
pub mod packages;
pub mod paths;
pub mod proc;
pub mod references;
pub mod report;
pub mod rule_jobs;
pub mod rules;
pub mod scanner;
pub mod settings;
pub mod stage2;
pub mod tools;

/// An empty scratch folder for one unit test, below the system's temporary folder.
#[cfg(test)]
fn scratch(name: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join("packguard-core-tests").join(name);
    let _ = std::fs::remove_dir_all(&dir);
    dir
}
