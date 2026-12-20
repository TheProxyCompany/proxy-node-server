#![cfg(all(unix, feature = "node-host"))]
use proxy_node_server::worksite::git::{TimedGitOutcome, git_timed};
use std::time::{Duration, Instant};

#[test]
fn timed_git_reaps_the_alias_and_its_pipe_writer() {
    let dir = tempfile::tempdir_in(env!("CARGO_MANIFEST_DIR")).unwrap();
    proxy_node_server::worksite::git::git(dir.path(), &["init"]).unwrap();
    let start = Instant::now();
    let alias = "alias.hang=!trap '' TERM; sleep 60 & echo $$ $! > pids; wait";
    assert!(matches!(
        git_timed(
            dir.path(),
            &["-c", alias, "hang"],
            Duration::from_millis(400),
            false
        ),
        TimedGitOutcome::TimedOut
    ));
    assert!(start.elapsed() < Duration::from_millis(1500));
    let pids = std::fs::read_to_string(dir.path().join("pids")).unwrap();
    assert_eq!(pids.split_whitespace().count(), 2);
    for pid in pids.split_whitespace() {
        let pid = pid.parse::<i32>().unwrap();
        while unsafe { libc::kill(pid, 0) } == 0 && start.elapsed() < Duration::from_secs(2) {
            std::thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(unsafe { libc::kill(pid, 0) }, -1);
        assert_eq!(
            std::io::Error::last_os_error().raw_os_error(),
            Some(libc::ESRCH)
        );
    }
}
