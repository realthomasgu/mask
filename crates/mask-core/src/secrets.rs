use std::sync::LazyLock;

use aho_corasick::AhoCorasick;
use regex::Regex;

use crate::span::{Detector, Error, Kind, Level, Span, Tier};

// id, literal prefixes, body regex. Ids follow gitleaks where it has the rule.
// A row with no prefix is a full regex, and group 1 is the secret if present.
#[rustfmt::skip]
const RULES: &[(&str, &[&str], &str)] = &[
    ("anthropic-api-key", &["sk-ant-api03-", "sk-ant-admin01-", "sk-ant-oat01-", "sk-ant-"], r"[A-Za-z0-9_-]{20,}"),
    ("openai-api-key", &["sk-proj-", "sk-svcacct-", "sk-admin-"], r"[A-Za-z0-9_-]{20,}"),
    ("openai-legacy-api-key", &["sk-"], r"[A-Za-z0-9]{32,}"),
    ("openrouter-api-key", &["sk-or-v1-", "sk-or-"], r"[A-Za-z0-9]{32,}"),
    ("groq-api-key", &["gsk_"], r"[A-Za-z0-9]{32,}"),
    ("xai-api-key", &["xai-"], r"[A-Za-z0-9]{32,}"),
    ("perplexity-api-key", &["pplx-"], r"[A-Za-z0-9]{32,}"),
    ("replicate-api-token", &["r8_"], r"[A-Za-z0-9]{30,}"),
    ("huggingface-access-token", &["hf_"], r"[A-Za-z0-9]{30,}"),
    ("huggingface-organization-api-token", &["api_org_"], r"[A-Za-z0-9]{30,}"),
    ("aws-access-token", &["AKIA", "ASIA", "ABIA", "ACCA"], r"[A-Z0-9]{16}\b"),
    ("gcp-api-key", &["AIza"], r"[A-Za-z0-9_-]{35}"),
    ("github-pat", &["ghp_"], r"[A-Za-z0-9]{36,}"),
    ("github-oauth", &["gho_"], r"[A-Za-z0-9]{36,}"),
    ("github-app-token", &["ghu_", "ghs_"], r"[A-Za-z0-9]{36,}"),
    ("github-refresh-token", &["ghr_"], r"[A-Za-z0-9]{36,}"),
    ("github-fine-grained-pat", &["github_pat_"], r"[A-Za-z0-9_]{36,}"),
    ("gitlab-pat", &["glpat-"], r"[A-Za-z0-9_-]{20,}"),
    ("gitlab-ptt", &["glptt-"], r"[a-f0-9]{40}"),
    ("gitlab-deploy-token", &["gldt-"], r"[A-Za-z0-9_-]{20,}"),
    ("gitlab-runner-authentication-token", &["glrt-"], r"[A-Za-z0-9_-]{20,}"),
    ("gitlab-rrt", &["GR1348941"], r"[A-Za-z0-9_-]{20,}"),
    ("gitlab-feed-token", &["glft-"], r"[A-Za-z0-9_-]{20,}"),
    ("gitlab-oauth-app-secret", &["gloas-"], r"[A-Za-z0-9_-]{20,}"),
    ("gitlab-cicd-job-token", &["glcbt-"], r"[A-Za-z0-9_-]{20,}"),
    ("gitlab-scim-token", &["glsoat-"], r"[A-Za-z0-9_-]{20,}"),
    ("gitlab-incoming-mail-token", &["glimt-"], r"[A-Za-z0-9_-]{20,}"),
    ("gitlab-kubernetes-agent-token", &["glagent-"], r"[A-Za-z0-9_-]{20,}"),
    ("slack-bot-token", &["xoxb-"], r"[A-Za-z0-9-]{20,}"),
    ("slack-user-token", &["xoxp-", "xoxe-"], r"[A-Za-z0-9-]{20,}"),
    ("slack-legacy-token", &["xoxa-", "xoxo-", "xoxr-", "xoxs-"], r"[A-Za-z0-9-]{10,}"),
    ("slack-app-token", &["xapp-"], r"[A-Za-z0-9-]{20,}"),
    ("slack-config-access-token", &["xoxe.xoxb-", "xoxe.xoxp-"], r"[A-Za-z0-9-]{20,}"),
    ("slack-webhook-url", &[], r"https://hooks\.slack\.com/(?:services|workflows|triggers)/([A-Za-z0-9+/]{20,})"),
    ("stripe-access-token", &["sk_live_", "rk_live_", "sk_test_", "rk_test_"], r"[A-Za-z0-9]{10,}"),
    ("stripe-webhook-secret", &["whsec_"], r"[A-Za-z0-9]{24,}"),
    ("sendgrid-api-token", &["SG."], r"[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}"),
    ("twilio-api-key", &["SK"], r"[0-9a-fA-F]{32}\b"),
    ("twilio-account-sid", &["AC"], r"[0-9a-f]{32}\b"),
    ("npm-access-token", &["npm_"], r"[A-Za-z0-9]{36}"),
    ("pypi-upload-token", &["pypi-AgEIcHlwaS5vcmc"], r"[A-Za-z0-9_-]{50,}"),
    ("rubygems-api-token", &["rubygems_"], r"[a-f0-9]{48}"),
    ("clojars-api-token", &["CLOJARS_"], r"[a-z0-9]{60}"),
    ("vercel-token", &["vcp_", "vci_", "vca_", "vcr_", "vck_"], r"[A-Za-z0-9]{24,}"),
    ("supabase-token", &["sbp_", "sb_secret_"], r"[A-Za-z0-9_-]{20,}"),
    ("linear-api-key", &["lin_api_", "lin_oauth_"], r"[A-Za-z0-9]{32,}"),
    ("notion-api-token", &["ntn_", "secret_"], r"[A-Za-z0-9]{40,}"),
    ("digitalocean-pat", &["dop_v1_"], r"[a-f0-9]{64}"),
    ("digitalocean-access-token", &["doo_v1_"], r"[a-f0-9]{64}"),
    ("digitalocean-refresh-token", &["dor_v1_"], r"[a-f0-9]{64}"),
    ("doppler-api-token", &["dp.pt."], r"[A-Za-z0-9]{40,}"),
    ("databricks-api-token", &["dapi"], r"[a-f0-9]{32}(?:-[0-9])?\b"),
    ("shopify-access-token", &["shpat_"], r"[a-fA-F0-9]{32}"),
    ("shopify-custom-access-token", &["shpca_"], r"[a-fA-F0-9]{32}"),
    ("shopify-private-app-access-token", &["shppa_"], r"[a-fA-F0-9]{32}"),
    ("shopify-shared-secret", &["shpss_"], r"[a-fA-F0-9]{32}"),
    ("postman-api-token", &["PMAK-"], r"[a-f0-9]{24}-[a-f0-9]{34}"),
    ("planetscale-api-token", &["pscale_tkn_"], r"[A-Za-z0-9_.-]{32,}"),
    ("planetscale-password", &["pscale_pw_"], r"[A-Za-z0-9_.-]{32,}"),
    ("planetscale-oauth-token", &["pscale_oauth_"], r"[A-Za-z0-9_.-]{32,}"),
    ("grafana-api-key", &["eyJrIjoi"], r"[A-Za-z0-9]{70,400}={0,2}"),
    ("grafana-cloud-api-token", &["glc_"], r"[A-Za-z0-9+/]{32,400}={0,2}"),
    ("grafana-service-account-token", &["glsa_"], r"[A-Za-z0-9]{32}_[A-Fa-f0-9]{8}"),
    ("vault-service-token", &["hvs."], r"[A-Za-z0-9_-]{24,}"),
    ("vault-batch-token", &["hvb."], r"[A-Za-z0-9_-]{24,}"),
    ("hashicorp-tf-api-token", &[], r"\b[a-z0-9]{14}\.atlasv1\.[a-z0-9_=-]{60,70}"),
    ("age-secret-key", &["AGE-SECRET-KEY-1"], r"[QPZRY9X8GF2TVDW0S3JN54KHCE6MUA7L]{58}"),
    ("sentry-user-token", &["sntryu_"], r"[a-f0-9]{64}"),
    ("sentry-org-token", &["sntrys_"], r"[A-Za-z0-9+/=_-]{40,}"),
    ("flyio-access-token", &["fo1_", "fm1r_", "fm1a_", "fm2_"], r"[A-Za-z0-9+/=_-]{40,}"),
    ("pulumi-api-token", &["pul-"], r"[a-f0-9]{40}"),
    ("dynatrace-api-token", &["dt0c01."], r"[A-Za-z0-9]{24}\.[A-Za-z0-9]{64}"),
    ("easypost-api-token", &["EZAK"], r"[A-Za-z0-9]{54}"),
    ("easypost-test-api-token", &["EZTK"], r"[A-Za-z0-9]{54}"),
    ("atlassian-api-token", &["ATATT3"], r"[A-Za-z0-9_=-]{180,}"),
    ("duffel-api-token", &["duffel_test_", "duffel_live_"], r"[A-Za-z0-9_=-]{43}"),
    ("frameio-api-token", &["fio-u-"], r"[A-Za-z0-9_=-]{64}"),
    ("prefect-api-token", &["pnu_"], r"[A-Za-z0-9]{36}"),
    ("readme-api-token", &["rdme_"], r"[a-z0-9]{70}"),
    ("scalingo-api-token", &["tk-us-"], r"[A-Za-z0-9_-]{48}"),
    ("sendinblue-api-token", &["xkeysib-"], r"[a-f0-9]{64}-[A-Za-z0-9]{16}"),
    ("shippo-api-token", &["shippo_live_", "shippo_test_"], r"[a-fA-F0-9]{40}"),
    ("typeform-api-token", &["tfp_"], r"[A-Za-z0-9_.=-]{59}"),
    ("new-relic-user-api-key", &["NRAK-"], r"[A-Za-z0-9]{27}"),
    ("new-relic-insert-key", &["NRII-"], r"[A-Za-z0-9_-]{32}"),
    ("new-relic-browser-api-token", &["NRJS-"], r"[a-f0-9]{19}"),
    ("alibaba-access-key-id", &["LTAI"], r"[A-Za-z0-9]{20}\b"),
    ("sourcegraph-access-token", &["sgp_"], r"(?:[a-fA-F0-9]{16}_|local_)?[a-fA-F0-9]{40}"),
    ("infracost-api-token", &["ico-"], r"[A-Za-z0-9]{32}"),
    ("openshift-user-token", &["sha256~"], r"[A-Za-z0-9_-]{43}"),
    ("defined-networking-api-token", &["dnkey-"], r"[A-Za-z0-9=_-]{26}-[A-Za-z0-9=_-]{52}"),
    ("mailgun-private-api-token", &["key-"], r"[a-f0-9]{32}\b"),
    ("mailgun-pub-key", &["pubkey-"], r"[a-f0-9]{32}\b"),
    ("mailchimp-api-key", &[], r"\b[a-f0-9]{32}-us[0-9]{1,2}\b"),
    ("square-access-token", &["sq0atp-", "sq0csp-", "EAAA"], r"[A-Za-z0-9_-]{22,}"),
    ("telegram-bot-api-token", &[], r"\b[0-9]{8,10}:AA[A-Za-z0-9_-]{33}\b"),
    ("discord-webhook-url", &[], r"https://(?:ptb\.|canary\.)?discord(?:app)?\.com/api/webhooks/[0-9]+/([A-Za-z0-9_-]{40,})"),
    ("azure-ad-client-secret", &[], r"\b[A-Za-z0-9_~.]{3}[0-9]Q~[A-Za-z0-9_~.-]{31,34}"),
    ("1password-service-account-token", &["ops_eyJ"], r"[A-Za-z0-9+/]{250,}={0,3}"),
    ("cloudflare-origin-ca-key", &["v1.0-"], r"[a-f0-9]{24}-[a-f0-9]{146}"),
    ("heroku-api-key-v2", &["HRKU-AA"], r"[A-Za-z0-9_-]{58}"),
    ("octopus-deploy-api-key", &["API-"], r"[A-Z0-9]{26}\b"),
    ("dockerhub-pat", &["dckr_pat_"], r"[A-Za-z0-9_-]{27,}"),
    ("figma-pat", &["figd_"], r"[A-Za-z0-9_-]{40,}"),
    ("tailscale-key", &["tskey-"], r"[a-z]+-[A-Za-z0-9]+-[A-Za-z0-9]{20,}"),
    ("netlify-pat", &["nfp_"], r"[A-Za-z0-9]{36,}"),
    ("render-api-key", &["rnd_"], r"[A-Za-z0-9]{28,}"),
    ("neon-api-key", &["napi_"], r"[A-Za-z0-9]{40,}"),
    ("pinecone-api-key", &["pcsk_"], r"[A-Za-z0-9_]{40,}"),
    ("langsmith-api-key", &["lsv2_pt_", "lsv2_sk_"], r"[A-Za-z0-9_]{32,}"),
    ("resend-api-key", &["re_"], r"[A-Za-z0-9]{8}_[A-Za-z0-9]{24}\b"),
];

struct Rule {
    id: &'static str,
    re: Regex,
}

struct Set {
    rules: Vec<Rule>,
    // rules with no literal prefix run on every text
    always: Vec<usize>,
    prefixes: AhoCorasick,
    // prefix pattern id to rule id
    owner: Vec<usize>,
}

static SET: LazyLock<Set> = LazyLock::new(|| {
    let mut rules = Vec::new();
    let mut always = Vec::new();
    let mut pats = Vec::new();
    let mut owner = Vec::new();
    for (i, (id, pre, body)) in RULES.iter().enumerate() {
        let re = if pre.is_empty() {
            always.push(i);
            (*body).to_owned()
        } else {
            let alts: Vec<String> = pre.iter().map(|p| regex::escape(p)).collect();
            for p in *pre {
                pats.push(*p);
                owner.push(i);
            }
            format!(r"\b(?:{})(?:{})", alts.join("|"), body)
        };
        rules.push(Rule {
            id,
            re: Regex::new(&re).expect("rule regex"),
        });
    }
    Set {
        rules,
        always,
        prefixes: AhoCorasick::new(pats).expect("prefix automaton"),
        owner,
    }
});

static PREFIXES: LazyLock<Vec<&str>> = LazyLock::new(|| {
    let mut all: Vec<&str> = RULES.iter().flat_map(|r| r.1.iter().copied()).collect();
    all.sort_by_key(|p| std::cmp::Reverse(p.len()));
    all
});

/// length of the vendor prefix on a key, 0 if none
pub(crate) fn prefix_len(s: &str) -> usize {
    PREFIXES
        .iter()
        .find(|p| s.starts_with(**p))
        .map_or(0, |p| p.len())
}

fn re(src: &str) -> Regex {
    Regex::new(src).expect("regex")
}

static JWT: LazyLock<Regex> =
    LazyLock::new(|| re(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}"));
static PEM: LazyLock<Regex> = LazyLock::new(|| {
    re(
        r"(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----.*?-----END [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----",
    )
});
static BEARER: LazyLock<Regex> = LazyLock::new(|| re(r"(?i)\bbearer\s+([A-Za-z0-9._~+/-]{16,}=*)"));
static BASIC: LazyLock<Regex> = LazyLock::new(|| {
    re(r#"(?i)authorization["']?\s*[:=]\s*["']?basic\s+([A-Za-z0-9+/]{8,}={0,2})"#)
});
static URL_CRED: LazyLock<Regex> =
    LazyLock::new(|| re(r"[A-Za-z][A-Za-z0-9+.-]*://[^\s:/@]*:([^\s/@]{3,})@"));
static ASSIGN: LazyLock<Regex> = LazyLock::new(|| {
    re(concat!(
        r"(?i)([a-z0-9_.-]*(?:pass|pwd|secret|token|key|auth|credential)[a-z0-9_.-]*)",
        r#"["']?\]?\s*(?::=|=>|[:=])\s*"#,
        r#"(?:"([^"\n]{8,})"|'([^'\n]{8,})'|([^\s"',;]{8,}))"#,
    ))
});
static AWS_SECRET: LazyLock<Regex> =
    LazyLock::new(|| re(r"(?:^|[^A-Za-z0-9/+])([A-Za-z0-9/+]{40})(?:[^A-Za-z0-9/+=]|$)"));
static ENTROPY: LazyLock<Regex> = LazyLock::new(|| {
    re(concat!(
        r#"["'`]([A-Za-z0-9+/=_.~-]{24,})["'`]"#,
        r"|[=:]\s*([A-Za-z0-9+/=_.~-]{24,})(?:[\s,;)]|$)",
    ))
});
static UUID: LazyLock<Regex> =
    LazyLock::new(|| re(r"^[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}$"));
static DOTTED: LazyLock<Regex> =
    LazyLock::new(|| re(r"^[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)+$"));
static IDENT: LazyLock<Regex> =
    LazyLock::new(|| re(r"^(?:[a-z]+(?:[A-Z][a-z]+)+|[a-z]+(?:_[a-z]+)+|[A-Z]+(?:_[A-Z]+)+)$"));

fn secret_key(name: &str) -> bool {
    let k: String = name
        .chars()
        .filter(char::is_ascii_alphanumeric)
        .collect::<String>()
        .to_lowercase();
    const HAS: &[&str] = &[
        "password",
        "passwd",
        "passphrase",
        "secret",
        "apikey",
        "privatekey",
        "accesskey",
        "signingkey",
        "encryptionkey",
        "credential",
        "authtoken",
        "authorization",
    ];
    const ENDS: &[&str] = &["token", "auth", "pwd", "pass"];
    HAS.iter().any(|w| k.contains(w)) || ENDS.iter().any(|w| k.ends_with(w))
}

fn placeholder(v: &str) -> bool {
    let low = v.to_lowercase();
    let first = v.chars().next().unwrap_or(' ');
    const WORDS: &[&str] = &[
        "changeme",
        "change_me",
        "example",
        "placeholder",
        "redacted",
        "your_",
        "your-",
        "yourkey",
        "yourtoken",
        "dummy",
    ];
    v.starts_with('<')
        || v.starts_with("${")
        || v.starts_with("$(")
        || v.starts_with("{{")
        || v.starts_with('%')
        || (first == '$' && v[1..].starts_with(|c: char| c.is_ascii_alphabetic() || c == '_'))
        || v.chars().all(|c| "xX*.-_#".contains(c))
        || WORDS.iter().any(|w| low.contains(w))
        || ["password", "secret", "undefined", "required", "optional"].contains(&low.as_str())
}

fn secret_value(v: &str, quoted: bool) -> bool {
    if placeholder(v) {
        return false;
    }
    // prose, not a secret
    if v.contains(char::is_whitespace) && !v.contains(|c: char| c.is_ascii_digit()) {
        return false;
    }
    if quoted {
        return true;
    }
    // unquoted values that read as code
    !(v.contains(['(', ')', '[', ']', '{', '}']) || DOTTED.is_match(v) || IDENT.is_match(v))
}

pub(crate) fn entropy(s: &str) -> f64 {
    let mut counts = [0usize; 256];
    for b in s.bytes() {
        counts[b as usize] += 1;
    }
    let len = s.len() as f64;
    counts
        .iter()
        .filter(|&&c| c > 0)
        .map(|&c| {
            let p = c as f64 / len;
            -p * p.log2()
        })
        .sum()
}

fn random_looking(text: &str, start: usize, s: &str) -> bool {
    if s.bytes().filter(u8::is_ascii_digit).count() < 3 || UUID.is_match(s) {
        return false;
    }
    // hashes are public
    if s.starts_with("sha") || s.starts_with("md5") {
        return false;
    }
    let before = &text.as_bytes()[start.saturating_sub(24)..start];
    let before = String::from_utf8_lossy(before).to_lowercase();
    if [
        "sha1",
        "sha256",
        "sha512",
        "integrity",
        "checksum",
        "digest",
        "md5",
    ]
    .iter()
    .any(|w| before.contains(w))
    {
        return false;
    }
    // paths and kebab names carry whole words
    if s.contains(['/', '.', '-', '_']) {
        let mut run = 0;
        for c in s.chars() {
            run = if c.is_ascii_lowercase() { run + 1 } else { 0 };
            if run >= 7 {
                return false;
            }
        }
    }
    entropy(s) > 4.0
}

fn floor(text: &str, mut i: usize) -> usize {
    while !text.is_char_boundary(i) {
        i -= 1;
    }
    i
}

fn ceil(text: &str, mut i: usize) -> usize {
    i = i.min(text.len());
    while !text.is_char_boundary(i) {
        i += 1;
    }
    i
}

fn mixed(s: &str) -> bool {
    s.contains(|c: char| c.is_ascii_uppercase())
        && s.contains(|c: char| c.is_ascii_lowercase())
        && s.contains(|c: char| c.is_ascii_digit())
}

pub struct Secrets;

impl Detector for Secrets {
    fn scan(&self, text: &str, level: Level, out: &mut Vec<Span>) -> Result<(), Error> {
        let set = &*SET;
        let hit = |s: usize, e: usize, kind, rule| Span::new(s, e, kind, Tier::Secret, rule);

        let mut live = vec![false; set.rules.len()];
        for &i in &set.always {
            live[i] = true;
        }
        for m in set.prefixes.find_overlapping_iter(text) {
            live[set.owner[m.pattern().as_usize()]] = true;
        }
        for (rule, _) in set.rules.iter().zip(&live).filter(|(_, on)| **on) {
            for c in rule.re.captures_iter(text) {
                let m = c.get(1).or(c.get(0)).expect("group 0");
                out.push(hit(m.start(), m.end(), Kind::Secret, rule.id));
                if rule.id == "aws-access-token" {
                    // the 40 char secret tends to sit a line or two away
                    let from = floor(text, m.start().saturating_sub(300));
                    let to = ceil(text, m.end() + 300);
                    for c in AWS_SECRET.captures_iter(&text[from..to]) {
                        let g = c.get(1).expect("group 1");
                        if mixed(g.as_str()) {
                            let (s, e) = (from + g.start(), from + g.end());
                            out.push(hit(s, e, Kind::Secret, "aws-secret-access-key"));
                        }
                    }
                }
            }
        }

        for m in JWT.find_iter(text) {
            out.push(hit(m.start(), m.end(), Kind::Jwt, "jwt"));
        }
        for m in PEM.find_iter(text) {
            out.push(hit(m.start(), m.end(), Kind::Pem, "private-key"));
        }
        for c in BEARER.captures_iter(text) {
            let m = c.get(1).expect("group 1");
            if m.as_str().contains(|c: char| c.is_ascii_digit()) && !placeholder(m.as_str()) {
                out.push(hit(m.start(), m.end(), Kind::Secret, "bearer-token"));
            }
        }
        for c in BASIC.captures_iter(text) {
            let m = c.get(1).expect("group 1");
            out.push(hit(m.start(), m.end(), Kind::Secret, "basic-auth"));
        }
        for c in URL_CRED.captures_iter(text) {
            let m = c.get(1).expect("group 1");
            if !placeholder(m.as_str()) {
                out.push(hit(m.start(), m.end(), Kind::Password, "url-credentials"));
            }
        }
        for c in ASSIGN.captures_iter(text) {
            if !secret_key(&c[1]) {
                continue;
            }
            let quoted = c.get(2).or(c.get(3));
            let m = quoted.or(c.get(4)).expect("a value group");
            // "auth: Authentication for the api" is a sentence
            let rest = &text[m.end()..];
            let sentence = quoted.is_none()
                && m.as_str().chars().all(char::is_alphabetic)
                && rest
                    .strip_prefix(' ')
                    .is_some_and(|r| r.starts_with(char::is_alphabetic));
            if !sentence && secret_value(m.as_str(), quoted.is_some()) {
                out.push(hit(m.start(), m.end(), Kind::Password, "secret-assignment"));
            }
        }
        if level != Level::Lean {
            for c in ENTROPY.captures_iter(text) {
                let m = c.get(1).or(c.get(2)).expect("a group");
                if random_looking(text, m.start(), m.as_str()) {
                    out.push(hit(m.start(), m.end(), Kind::Secret, "high-entropy"));
                }
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // filler that no scanner will take for a live key
    fn fill(n: usize, set: &str) -> String {
        let set: Vec<char> = set.chars().collect();
        (0..n).map(|i| set[(i * 7 + 3) % set.len()]).collect()
    }

    const ALNUM: &str = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
    const HEX: &str = "0123456789abcdef";
    const UPPER: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    const BECH: &str = "QPZRY9X8GF2TVDW0S3JN54KHCE6MUA7L";

    // one sample per rule, built from parts
    fn sample(id: &str) -> String {
        let a = |n| fill(n, ALNUM);
        let h = |n| fill(n, HEX);
        let pre = |id: &str| RULES.iter().find(|r| r.0 == id).unwrap().1[0];
        match id {
            "aws-access-token" | "octopus-deploy-api-key" => {
                format!(
                    "{}{}",
                    pre(id),
                    fill(if id.starts_with("aws") { 16 } else { 26 }, UPPER)
                )
            }
            "gitlab-ptt" | "pulumi-api-token" | "shippo-api-token" | "sourcegraph-access-token" => {
                format!("{}{}", pre(id), h(40))
            }
            "twilio-api-key"
            | "twilio-account-sid"
            | "databricks-api-token"
            | "mailgun-private-api-token"
            | "mailgun-pub-key"
            | "shopify-access-token"
            | "shopify-custom-access-token"
            | "shopify-private-app-access-token"
            | "shopify-shared-secret" => format!("{}{}", pre(id), h(32)),
            "digitalocean-pat"
            | "digitalocean-access-token"
            | "digitalocean-refresh-token"
            | "sentry-user-token" => format!("{}{}", pre(id), h(64)),
            "rubygems-api-token" => format!("{}{}", pre(id), h(48)),
            "new-relic-browser-api-token" => format!("{}{}", pre(id), h(19)),
            "clojars-api-token" => format!("{}{}", pre(id), h(60)),
            "readme-api-token" => format!("{}{}", pre(id), h(70)),
            "postman-api-token" => format!("{}{}-{}", pre(id), h(24), h(34)),
            "sendinblue-api-token" => format!("{}{}-{}", pre(id), h(64), a(16)),
            "cloudflare-origin-ca-key" => format!("{}{}-{}", pre(id), h(24), h(146)),
            "sendgrid-api-token" => format!("{}{}.{}", pre(id), a(22), a(43)),
            "dynatrace-api-token" => format!("{}{}.{}", pre(id), a(24), a(64)),
            "grafana-service-account-token" => format!("{}{}_{}", pre(id), a(32), h(8)),
            "defined-networking-api-token" => format!("{}{}-{}", pre(id), a(26), a(52)),
            "resend-api-key" => format!("{}{}_{}", pre(id), a(8), a(24)),
            "tailscale-key" => format!("{}auth-{}-{}", pre(id), a(12), a(32)),
            "age-secret-key" => format!("{}{}", pre(id), fill(58, BECH)),
            "atlassian-api-token" => format!("{}{}", pre(id), a(186)),
            "1password-service-account-token" => format!("{}{}", pre(id), a(260)),
            "grafana-api-key" => format!("{}{}", pre(id), a(80)),
            "slack-webhook-url" => format!(
                "https://hooks.slack.com/services/{}/{}/{}",
                fill(9, UPPER),
                fill(9, UPPER),
                a(24)
            ),
            "discord-webhook-url" => {
                format!(
                    "https://discord.com/api/webhooks/123456789012345678/{}",
                    a(68)
                )
            }
            "hashicorp-tf-api-token" => format!("{}.atlasv1.{}", h(14), h(64)),
            "mailchimp-api-key" => format!("{}-us12", h(32)),
            "telegram-bot-api-token" => format!("123456789:AA{}", a(33)),
            "azure-ad-client-secret" => format!("{}8Q~{}", a(3), a(34)),
            "gcp-api-key" => format!("{}{}", pre(id), a(35)),
            "npm-access-token" | "prefect-api-token" => format!("{}{}", pre(id), a(36)),
            "new-relic-user-api-key" => format!("{}{}", pre(id), a(27)),
            "new-relic-insert-key" | "infracost-api-token" => format!("{}{}", pre(id), a(32)),
            "alibaba-access-key-id" => format!("{}{}", pre(id), a(20)),
            "easypost-api-token" | "easypost-test-api-token" => format!("{}{}", pre(id), a(54)),
            "duffel-api-token" | "openshift-user-token" => format!("{}{}", pre(id), a(43)),
            "scalingo-api-token" => format!("{}{}", pre(id), a(48)),
            "typeform-api-token" => format!("{}{}", pre(id), a(59)),
            "heroku-api-key-v2" => format!("{}{}", pre(id), a(58)),
            _ => format!("{}{}", pre(id), a(64)),
        }
    }

    fn scan(text: &str) -> Vec<(String, &'static str, Kind)> {
        let mut out = Vec::new();
        Secrets.scan(text, Level::Std, &mut out).unwrap();
        crate::resolve(text, out)
            .into_iter()
            .map(|s| (text[s.start..s.end].to_owned(), s.rule, s.kind))
            .collect()
    }

    fn values(text: &str) -> Vec<String> {
        scan(text).into_iter().map(|h| h.0).collect()
    }

    #[test]
    fn every_rule_finds_its_sample() {
        for (id, _, _) in RULES {
            let key = sample(id);
            for text in [
                key.clone(),
                format!("use {key} here"),
                format!("X=\"{key}\""),
                format!("- {key}\n"),
            ] {
                let got = scan(&text);
                let want = if id.ends_with("webhook-url") {
                    key.rsplit('/').next().unwrap()
                } else {
                    key.as_str()
                };
                assert!(
                    got.iter().any(|(v, _, _)| v.contains(want)),
                    "{id} missed in {text:?}, got {got:?}"
                );
            }
            // the rule itself fires, not just a catch-all
            let mut raw = Vec::new();
            Secrets.scan(&key, Level::Lean, &mut raw).unwrap();
            assert!(raw.iter().any(|s| s.rule == *id), "{id} never fired");
        }
    }

    #[test]
    fn rule_ids_are_unique() {
        let mut ids: Vec<&str> = RULES.iter().map(|r| r.0).collect();
        ids.sort();
        ids.dedup();
        assert_eq!(ids.len(), RULES.len());
    }

    #[test]
    fn key_inside_a_word_is_left_alone() {
        let key = sample("github-pat");
        assert!(values(&format!("x{key}")).is_empty());
        assert!(values("ghp_short").is_empty());
        assert!(values("the task-force sk-something").is_empty());
        assert!(values("AKIA is a prefix, SK too, and AC").is_empty());
    }

    #[test]
    fn prefix_len_picks_the_longest() {
        assert_eq!(prefix_len("sk-ant-api03-xyz"), 13);
        assert_eq!(prefix_len("sk-ant-xyz"), 7);
        assert_eq!(prefix_len("sk-or-v1-abc"), 9);
        assert_eq!(prefix_len("sk-abc"), 3);
        assert_eq!(prefix_len("AKIAIOSFODNN7EXAMPLE"), 4);
        assert_eq!(prefix_len("hunter2"), 0);
    }

    #[test]
    fn aws_secret_next_to_the_key_id() {
        let secret = fill(40, ALNUM);
        let text =
            format!("[default]\naws_access_key_id = AKIAIOSFODNN7EXAMPLE\naws_thing = {secret}\n");
        let got = scan(&text);
        assert!(
            got.contains(&(secret.clone(), "aws-secret-access-key", Kind::Secret)),
            "{got:?}"
        );
        assert!(got.iter().any(|h| h.0 == "AKIAIOSFODNN7EXAMPLE"));
        let env =
            format!("AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE\nAWS_SECRET_ACCESS_KEY={secret}\n");
        assert_eq!(
            scan(&env)[1],
            (secret.clone(), "aws-secret-access-key", Kind::Secret)
        );
        // far away, or a plain git sha, does not count
        let far = format!("AKIAIOSFODNN7EXAMPLE{}{secret}", " pad".repeat(100));
        assert_eq!(values(&far), ["AKIAIOSFODNN7EXAMPLE"]);
        let sha = format!("AKIAIOSFODNN7EXAMPLE at commit {}", fill(40, HEX));
        assert_eq!(values(&sha), ["AKIAIOSFODNN7EXAMPLE"]);
    }

    #[test]
    fn jwt_and_pem() {
        let jwt = format!(
            "eyJ{}.eyJ{}.{}",
            fill(17, ALNUM),
            fill(30, ALNUM),
            fill(43, ALNUM)
        );
        assert_eq!(
            scan(&format!("token {jwt} ok")),
            [(jwt.clone(), "jwt", Kind::Jwt)]
        );
        assert!(values("eyJhbGciOi only one part").is_empty());

        let pem = format!(
            "-----BEGIN RSA PRIVATE KEY-----\n{}\n{}\n-----END RSA PRIVATE KEY-----",
            fill(64, ALNUM),
            fill(40, ALNUM)
        );
        let text = format!("key:\n{pem}\ndone");
        assert_eq!(scan(&text), [(pem.clone(), "private-key", Kind::Pem)]);
        let escaped = pem.replace('\n', "\\n");
        assert_eq!(values(&format!("K=\"{escaped}\"")), [escaped]);
        let public = pem.replace("RSA PRIVATE", "PUBLIC");
        assert!(values(&public).is_empty());
    }

    #[test]
    fn bearer_and_basic_headers() {
        let tok = fill(40, ALNUM);
        let got = scan(&format!("Authorization: Bearer {tok}"));
        assert_eq!(got, [(tok.clone(), "bearer-token", Kind::Secret)]);
        let got = values(&format!("curl -H 'authorization: bearer {tok}'"));
        assert_eq!(got, [tok]);
        assert!(values("the bearer responsibilities are listed").is_empty());
        assert!(values("Authorization: Bearer <your-token-goes-here-1>").is_empty());

        let b64 = "dXNlcjpodW50ZXIyaHVudGVyMg==";
        assert_eq!(scan(&format!("Authorization: Basic {b64}"))[0].0, b64);
        assert!(values("a basic understanding of things").is_empty());
    }

    #[test]
    fn url_credentials() {
        let got = scan("DATABASE_URL=postgres://app:s3cr3t-Pw9@db.internal:5432/main");
        assert_eq!(
            got,
            [("s3cr3t-Pw9".to_owned(), "url-credentials", Kind::Password)]
        );
        assert_eq!(
            values("https://deploy:tok12345@git.example.org/r.git"),
            ["tok12345"]
        );
        assert!(values("https://example.org:8080/path@v2").is_empty());
        assert!(values("postgres://app:${DB_PASS}@db/main").is_empty());
        assert!(values("http://localhost:3000/a/b").is_empty());
    }

    #[test]
    fn assignments_in_each_syntax() {
        for text in [
            "DB_PASSWORD=hunter2hunter2",
            "export API_KEY=hunter2hunter2",
            "password: hunter2hunter2",
            "  client_secret: \"hunter2hunter2\"",
            "{\"apiKey\": \"hunter2hunter2\"}",
            "private_key = 'hunter2hunter2'",
            "auth_token := hunter2hunter2",
            "$config['passwd'] => 'hunter2hunter2'",
            "AUTH=hunter2hunter2",
            "accessToken=hunter2hunter2",
            "MY.SECRET.VALUE=hunter2hunter2",
        ] {
            let got = scan(text);
            assert_eq!(
                got,
                [(
                    "hunter2hunter2".to_owned(),
                    "secret-assignment",
                    Kind::Password
                )],
                "{text}"
            );
        }
        // spaces are fine in quotes when a digit shows up
        assert_eq!(
            values("password = \"correct horse 42 staple\""),
            ["correct horse 42 staple"]
        );
        assert_eq!(
            values("PASSWORD=correcthorsebattery"),
            ["correcthorsebattery"]
        );
    }

    #[test]
    fn assignments_that_are_not_secrets() {
        for text in [
            "password=short",
            "PASSWORD=changeme123",
            "API_KEY=<your-key-here>",
            "API_KEY=${API_KEY_FROM_VAULT}",
            "token: $GITHUB_TOKEN_VALUE",
            "secret: {{ vault_secret_value }}",
            "password=xxxxxxxxxxxx",
            "password: ************",
            "api_key = your_api_key_here",
            "password = \"Enter your password below\"",
            "token = get_token(user, scope)",
            "token = response.headers.authorization",
            "password: userPassword,",
            "secret = load_secret_value",
            "max_tokens: 4096000000",
            "author: Jane Austenworth",
            "tokenizer = whitespace_split",
            "keyboard: mechanical-brown",
            "monkey=bananas-and-more",
            "- vercel:auth: Authentication integration guidance",
            "token: Tokenization happens before the call",
        ] {
            assert!(values(text).is_empty(), "{text} gave {:?}", scan(text));
        }
    }

    #[test]
    fn specific_rule_beats_the_assignment() {
        let key = sample("github-pat");
        let got = scan(&format!("GITHUB_TOKEN={key}"));
        assert_eq!(got, [(key, "github-pat", Kind::Secret)]);
    }

    #[test]
    fn entropy_math() {
        assert_eq!(entropy("aaaa"), 0.0);
        assert!((entropy("abcd") - 2.0).abs() < 1e-9);
        assert!(entropy(&fill(40, HEX)) <= 4.0);
    }

    #[test]
    fn high_entropy_strings() {
        let blob = "q7Rz2LmX9vKp4TnB8wYc3HdF6sJg1ZaE";
        assert!(entropy(blob) > 4.0);
        for text in [
            format!("const k = \"{blob}\";"),
            format!("thing: {blob}\n"),
            format!("x = '{blob}'"),
            format!("SOMETHING={blob}"),
        ] {
            assert_eq!(
                scan(&text),
                [(blob.to_owned(), "high-entropy", Kind::Secret)],
                "{text}"
            );
        }
        // bare in prose is not an assignment or a quoted value
        assert!(values(&format!("see {blob} for more")).is_empty());
    }

    #[test]
    fn entropy_rule_skips_hashes_ids_and_paths() {
        let b64 = "q7Rz2LmX9vKp4TnB8wYc3HdF6sJg1ZaE";
        for text in [
            format!("commit = \"{}\"", fill(40, HEX)),
            "id: 123e4567-e89b-12d3-a456-426614174000\n".to_owned(),
            format!("\"integrity\": \"sha512-{b64}\""),
            format!("digest: sha256:{}\n", fill(64, HEX)),
            format!("checksum = \"{b64}\""),
            "import x from \"components/navigation/sidebar-item2/index123\"".to_owned(),
            "name = \"my-very-long-kebab-case-package-name-v2-1-0\"".to_owned(),
            "x = \"abcdefghijklmnopqrstuvwxyzabcdef\"".to_owned(),
        ] {
            assert!(values(&text).is_empty(), "{text} gave {:?}", scan(&text));
        }
    }

    #[test]
    fn lean_level_drops_the_entropy_rule() {
        let text = "k = \"q7Rz2LmX9vKp4TnB8wYc3HdF6sJg1ZaE\"";
        let mut out = Vec::new();
        Secrets.scan(text, Level::Lean, &mut out).unwrap();
        assert!(out.is_empty());
        Secrets.scan(text, Level::Std, &mut out).unwrap();
        assert_eq!(out.len(), 1);
    }

    #[test]
    fn plain_prose_and_code_stay_clean() {
        for text in [
            "The quick brown fox jumps over the lazy dog.",
            "fn main() { let total = items.iter().map(|i| i.price).sum::<u64>(); }",
            "git commit -m 'fix the parser' && git push origin main",
            "SELECT id, name FROM users WHERE created_at > '2026-01-01'",
            "See https://docs.example.org/guide/getting-started#install for details.",
            "version = \"1.98.1\"\nedition = \"2024\"\n",
        ] {
            assert!(values(text).is_empty(), "{text} gave {:?}", scan(text));
        }
    }
}
