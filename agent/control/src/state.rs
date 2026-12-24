//! Durable record of executed commands: replay protection that survives restarts, and the stored outcome that is
//! re-reported when the server redelivers a command whose result it never received.
use std::collections::HashMap;
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufRead, BufReader, Write};
#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

/// Owner-only file mode (0600) on Unix. Windows has no such mode bits: there the file takes the permissions of the directory it is created in.
fn private(o: &mut OpenOptions) -> &mut OpenOptions {
    #[cfg(unix)]
    {
        o.mode(0o600)
    }
    #[cfg(not(unix))]
    {
        o
    }
}

const KEEP: usize = 10_000;
/// Older agents kept the policy floor as a line of this log, where compaction could drop it. It is still READ (and moved to its own
/// file) so an upgrade never lowers a floor.
const LEGACY_POLICY_FLOOR_KEY: &str = "__policy_floor";
/// Marker outcome written BEFORE an action starts. A log that ends with this marker for a command means the agent stopped between starting
/// the action and recording its result: the action may or may not have happened.
pub const EXECUTING: i32 = -1;

/// Write a small state file so that a crash or full disk can never leave a half-written or missing file in its place: write a temporary
/// file, flush it to disk, rename it over the old one, then flush the directory. Fails (never silently succeeds) when any step fails.
pub fn write_durable(path: &Path, text: &str) -> io::Result<()> {
    let dir = path.parent().filter(|d| !d.as_os_str().is_empty()).unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(dir)?;
    let tmp = PathBuf::from(format!("{}.tmp", path.display()));
    {
        let mut f = private(OpenOptions::new().create(true).write(true).truncate(true)).open(&tmp)?;
        f.write_all(text.as_bytes())?;
        f.sync_all()?;
    }
    fs::rename(&tmp, path)?;
    #[cfg(unix)]
    File::open(dir)?.sync_all()?;
    Ok(())
}

pub struct Executed {
    path: PathBuf,
    map: HashMap<String, (i32, String)>,
    floor_path: PathBuf,
    floor: i64,
    floor_problem: Option<String>,
}

fn open_append(path: &Path) -> io::Result<File> {
    private(OpenOptions::new().create(true).append(true)).open(path)
}

impl Executed {
    pub fn open(path: &Path) -> io::Result<Self> {
        if let Some(dir) = path.parent() {
            fs::create_dir_all(dir)?;
        }
        let mut lines: Vec<String> = Vec::new();
        if path.exists() {
            for l in BufReader::new(File::open(path)?).lines() {
                lines.push(l?);
            }
        }
        if lines.len() > 2 * KEEP {
            lines.drain(..lines.len() - KEEP); // keep the newest entries
            let tmp = path.with_extension("tmp");
            let mut f = private(OpenOptions::new().create(true).write(true).truncate(true)).open(&tmp)?;
            for l in &lines {
                writeln!(f, "{l}")?;
            }
            f.sync_all()?;
            fs::rename(&tmp, path)?;
        }
        let mut map = HashMap::new();
        for l in lines {
            let mut p = l.splitn(3, '\t');
            if let (Some(id), Some(o), Some(j)) = (p.next(), p.next(), p.next()) {
                if let Ok(o) = o.parse::<i32>() {
                    map.insert(id.to_string(), (o, j.to_string()));
                }
            }
        }
        // The policy floor has its own file: it must outlive the compaction of the log above. A floor file that exists but cannot be
        // read is NOT zero: it is reported through floor_problem() and the agent then refuses to run commands.
        let floor_path = path.with_file_name("policy_floor");
        let legacy = map.get(LEGACY_POLICY_FLOOR_KEY).map(|(o, _)| *o as i64).unwrap_or(0);
        let (mut floor, mut floor_problem) = (0i64, None::<String>);
        match fs::read_to_string(&floor_path) {
            Ok(t) => match t.trim().parse::<i64>() {
                Ok(v) if v >= 0 => floor = v,
                _ => floor_problem = Some(format!("{} is corrupt: refusing to guess a floor", floor_path.display())),
            },
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => floor_problem = Some(format!("cannot read {}: {e}", floor_path.display())),
        }
        let me = Self { path: path.to_path_buf(), map, floor_path, floor: floor.max(legacy), floor_problem };
        if me.floor_problem.is_none() && legacy > floor {
            let _ = write_durable(&me.floor_path, &me.floor.to_string()); // move an old in-log floor to its own file; the in-memory value holds either way
        }
        Ok(me)
    }

    /// Any entry for this command, including an unfinished one.
    pub fn contains(&self, id: &str) -> bool {
        self.map.contains_key(id)
    }

    /// The final stored outcome of a command (never the unfinished marker).
    pub fn get(&self, id: &str) -> Option<&(i32, String)> {
        self.map.get(id).filter(|(o, _)| *o != EXECUTING)
    }

    /// True when the log shows the action was started and no result was ever recorded (the agent stopped in between).
    pub fn interrupted(&self, id: &str) -> bool {
        matches!(self.map.get(id), Some((o, _)) if *o == EXECUTING)
    }

    /// Record, durably, that the action is about to start. If this fails the action must NOT run.
    pub fn begin(&mut self, id: &str) -> io::Result<()> {
        self.record(id, EXECUTING, "{}")
    }

    /// Highest policy version of any command this agent has executed (0 if none).
    pub fn policy_floor(&self) -> i64 {
        self.floor
    }

    /// Set when the floor file exists but cannot be trusted. While set, no command may run.
    pub fn floor_problem(&self) -> Option<&str> {
        self.floor_problem.as_deref()
    }

    /// Raise the floor (never lower it), durably. Fails when it cannot be stored, and the caller must then not run the command.
    pub fn raise_policy_floor(&mut self, v: i64) -> io::Result<()> {
        if v > self.floor {
            write_durable(&self.floor_path, &v.to_string())?;
            self.floor = v;
        }
        Ok(())
    }

    /// Durable before it returns: a crash after this point can never lead to a second execution.
    pub fn record(&mut self, id: &str, outcome: i32, result_json: &str) -> io::Result<()> {
        let json = result_json.replace(['\t', '\n', '\r'], " ");
        let mut f = open_append(&self.path)?;
        writeln!(f, "{id}\t{outcome}\t{json}")?;
        f.sync_data()?;
        self.map.insert(id.to_string(), (outcome, json));
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn survives_a_restart_and_keeps_the_outcome() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("sub").join("executed.log");
        {
            let mut s = Executed::open(&p).unwrap();
            assert!(!s.contains("a"));
            s.record("a", 1, r#"{"pong":"x\ty"}"#).unwrap();
            s.record("b", 3, r#"{"reason":"expired"}"#).unwrap();
        }
        let s = Executed::open(&p).unwrap();
        assert!(s.contains("a") && s.contains("b"));
        assert_eq!(s.get("b").unwrap().0, 3);
        assert_eq!(s.get("a").unwrap().0, 1);
    }

    #[cfg(unix)] // checks the 0600 file mode, which Windows does not have
    #[test]
    fn file_is_private_and_garbage_lines_are_ignored() {
        use std::os::unix::fs::PermissionsExt;
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("e.log");
        let mut s = Executed::open(&p).unwrap();
        s.record("a", 1, "{}").unwrap();
        assert_eq!(fs::metadata(&p).unwrap().permissions().mode() & 0o777, 0o600);
        fs::OpenOptions::new().append(true).open(&p).unwrap().write_all(b"junk\nx\ty\tz\n").unwrap();
        let s = Executed::open(&p).unwrap();
        assert!(s.contains("a") && !s.contains("junk") && !s.contains("x"));
    }

    #[test]
    fn old_entries_are_trimmed_when_the_file_grows_large() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("e.log");
        let mut f = File::create(&p).unwrap();
        for i in 0..(2 * KEEP + 5) {
            writeln!(f, "id{i}\t1\t{{}}").unwrap();
        }
        let s = Executed::open(&p).unwrap();
        assert!(!s.contains("id0") && s.contains(&format!("id{}", 2 * KEEP + 4)));
        assert_eq!(s.map.len(), KEEP);
    }

    #[test]
    fn the_policy_floor_only_rises_and_survives_a_restart() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("e.log");
        {
            let mut s = Executed::open(&p).unwrap();
            assert_eq!(s.policy_floor(), 0);
            s.raise_policy_floor(4).unwrap();
            s.raise_policy_floor(2).unwrap();
            assert_eq!(s.policy_floor(), 4);
        }
        assert_eq!(Executed::open(&p).unwrap().policy_floor(), 4);
    }

}
