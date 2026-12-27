use std::{
    collections::HashSet,
    env,
    ffi::{OsStr, OsString},
    fs::{self, File},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::atomic::{AtomicBool, Ordering},
    thread,
    time::{Duration, Instant},
};

const POLL: Duration = Duration::from_millis(50);
const REPOSITORY_VARIABLES: [&str; 5] = [
    "GIT_DIR",
    "GIT_WORK_TREE",
    "GIT_INDEX_FILE",
    "GIT_COMMON_DIR",
    "GIT_PREFIX",
];

pub enum Problem {
    NotStarted,
    TimedOut,
    Stopped,
    Cancelled,
}

pub struct Toolbox {
    pub is_embedded: bool,
    project: PathBuf,
    folders: Vec<PathBuf>,
}

impl Toolbox {
    pub fn outside(project: &Path, search_path: Option<&OsStr>, is_embedded: bool) -> Self {
        let mut seen = HashSet::new();
        let path = match search_path {
            Some(path) => path.to_owned(),
            None => env::var_os("PATH").unwrap_or_default(),
        };
        let folders = env::split_paths(&path)
            .filter(|folder| folder.is_absolute())
            .filter(|folder| {
                let real = folder.canonicalize();
                real.is_ok_and(|real| !real.starts_with(project) && seen.insert(real))
            })
            .collect();
        Self {
            is_embedded,
            project: project.to_path_buf(),
            folders,
        }
    }

    pub fn find(&self, name: &str) -> Option<PathBuf> {
        let endings: &[&str] = if cfg!(windows) {
            &[".exe", ".cmd", ".bat"]
        } else {
            &[""]
        };
        self.folders.iter().find_map(|folder| {
            endings.iter().find_map(|ending| {
                let path = folder.join(format!("{name}{ending}"));
                let real = path.canonicalize().ok()?;
                (is_program(&real) && !real.starts_with(&self.project)).then_some(path)
            })
        })
    }

    pub fn command(&self, program: &Path, folder: &Path) -> Command {
        let mut command = Command::new(program);
        command
            .current_dir(folder)
            .env("PATH", self.path())
            .stdin(Stdio::null())
            .stderr(Stdio::null());
        for name in REPOSITORY_VARIABLES {
            command.env_remove(name);
        }
        if self.is_embedded {
            separate(&mut command);
        }
        command
    }

    fn path(&self) -> OsString {
        env::join_paths(&self.folders).unwrap_or_default()
    }

    pub fn run(
        &self,
        program: &Path,
        arguments: &[impl AsRef<OsStr>],
        folder: &Path,
        output: &Path,
        limit: Duration,
        is_cancelled: &AtomicBool,
    ) -> Result<i32, Problem> {
        if is_cancelled.load(Ordering::Relaxed) {
            return Err(Problem::Cancelled);
        }
        let output = File::create(output).map_err(|_| Problem::NotStarted)?;
        let mut child = self
            .command(program, folder)
            .args(arguments)
            .stdout(output)
            .spawn()
            .map_err(|_| Problem::NotStarted)?;
        let started = Instant::now();
        loop {
            match child.try_wait() {
                Ok(Some(status)) => return status.code().ok_or(Problem::Stopped),
                Ok(None) if started.elapsed() < limit && !is_cancelled.load(Ordering::Relaxed) => {
                    thread::sleep(POLL);
                }
                result => {
                    self.stop(&mut child);
                    return Err(match result {
                        Ok(_) if is_cancelled.load(Ordering::Relaxed) => Problem::Cancelled,
                        Ok(_) => Problem::TimedOut,
                        Err(_) => Problem::Stopped,
                    });
                }
            }
        }
    }

    fn stop(&self, child: &mut Child) {
        if self.is_embedded || cfg!(windows) {
            stop_tree(child.id());
        }
        let _ = child.kill();
        let _ = child.wait();
    }
}

#[cfg(unix)]
fn separate(command: &mut Command) {
    use std::os::unix::process::CommandExt;
    command.process_group(0);
}

#[cfg(windows)]
fn separate(command: &mut Command) {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    command.creation_flags(CREATE_NO_WINDOW);
}

fn stop_tree(id: u32) {
    let mut command = if cfg!(windows) {
        let mut command = Command::new("taskkill");
        command.args(["/PID", &id.to_string(), "/T", "/F"]);
        separate(&mut command);
        command
    } else {
        let mut command = Command::new("kill");
        command.args(["-KILL", "--", &format!("-{id}")]);
        command
    };
    let _ = command
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
}

#[cfg(unix)]
fn is_program(path: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    fs::metadata(path)
        .is_ok_and(|metadata| metadata.is_file() && metadata.permissions().mode() & 0o111 != 0)
}

#[cfg(not(unix))]
fn is_program(path: &Path) -> bool {
    fs::metadata(path).is_ok_and(|metadata| metadata.is_file())
}
