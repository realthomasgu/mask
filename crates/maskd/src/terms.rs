use std::process::{Command, Stdio};

use mask_core::{Kind, Term};

// account names that are also plain words
const GENERIC: &[&str] = &[
    "root",
    "user",
    "admin",
    "ubuntu",
    "runner",
    "vscode",
    "node",
    "docker",
    "guest",
    "test",
    "build",
    "deploy",
    "home",
    "work",
    "localhost",
];

fn run(cmd: &str, args: &[&str]) -> Option<String> {
    let out = Command::new(cmd)
        .args(args)
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .ok()?;
    let text = String::from_utf8(out.stdout).ok()?;
    let text = text.trim();
    (out.status.success() && !text.is_empty()).then(|| text.to_owned())
}

fn full_name(user: Option<&str>) -> Option<String> {
    // mac has id -F, linux keeps the name in passwd
    run("id", &["-F"]).or_else(|| {
        let line = run("getent", &["passwd", user?])?;
        let gecos = line.split(':').nth(4)?;
        let name = gecos.split(',').next()?.trim();
        (!name.is_empty()).then(|| name.to_owned())
    })
}

/// Names tied to this machine and its owner.
pub fn from_env() -> Vec<Term> {
    let mut out = Vec::new();
    let mut add = |text: Option<String>, kind| {
        if let Some(t) = text.filter(|t| !GENERIC.contains(&t.to_lowercase().as_str())) {
            out.push(Term::new(&t, kind));
        }
    };
    let user = std::env::var("USER").ok().or_else(|| run("id", &["-un"]));
    add(full_name(user.as_deref()), Kind::Person);
    add(user, Kind::PathUser);
    add(run("hostname", &["-s"]), Kind::Custom);
    add(run("git", &["config", "--get", "user.name"]), Kind::Person);
    let email = run("git", &["config", "--get", "user.email"]);
    // the part before the @ tends to double as a handle on other sites
    add(email.as_deref().and_then(handle), Kind::PathUser);
    add(email, Kind::Email);
    out
}

fn handle(email: &str) -> Option<String> {
    let (local, _) = email.split_once('@')?;
    let letters = local.chars().filter(|c| c.is_alphabetic()).count();
    (letters >= 5).then(|| local.to_owned())
}

#[cfg(test)]
mod tests {
    use super::handle;

    #[test]
    fn handle_comes_from_the_mailbox() {
        assert_eq!(handle("jdoe.dev@example.org").as_deref(), Some("jdoe.dev"));
        assert_eq!(handle("me@example.org"), None);
        assert_eq!(handle("12345678@example.org"), None);
        assert_eq!(handle("no at sign"), None);
    }
}
