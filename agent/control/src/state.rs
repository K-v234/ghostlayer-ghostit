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
const POLICY_FLOOR_KEY: &str = "__policy_floor";

pub struct Executed {
    path: PathBuf,
    map: HashMap<String, (i32, String)>,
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
        Ok(Self { path: path.to_path_buf(), map })
    }

    pub fn contains(&self, id: &str) -> bool {
        self.map.contains_key(id)
    }

    pub fn get(&self, id: &str) -> Option<&(i32, String)> {
        self.map.get(id)
    }

    /// Highest policy version of any command this agent has executed (0 if none). Kept in the same durable log.
    pub fn policy_floor(&self) -> i64 {
        self.map.get(POLICY_FLOOR_KEY).map(|(o, _)| *o as i64).unwrap_or(0)
    }

    /// Raise the floor (never lower it). A command signed under an older policy than one already executed is then refused.
    pub fn raise_policy_floor(&mut self, v: i64) -> io::Result<()> {
        if v > self.policy_floor() && v <= i32::MAX as i64 {
            self.record(POLICY_FLOOR_KEY, v as i32, "{}")
        } else {
            Ok(())
        }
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
