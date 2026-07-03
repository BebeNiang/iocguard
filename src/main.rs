use iocguard::{cli, domain, report};
use std::collections::HashSet;
use std::fs;

fn main() -> Result<(), String> {
    let cfg = cli::parse()?;
    let allowlist: HashSet<String> = fs::read_to_string(&cfg.allowlist)
        .map(|c| c.lines().map(|l| l.trim().to_lowercase()).collect())
        .unwrap_or_default();

    let content = fs::read_to_string(&cfg.input).map_err(|e| e.to_string())?;
    let mut records = Vec::new();
    let (mut v, mut i, mut al, mut susp) = (0, 0, 0, 0);

    for line in content.lines().skip(1) {
        if line.trim().is_empty() {
            continue;
        }
        let parts: Vec<&str> = line.split(',').collect();
        if parts.len() < 2 {
            continue;
        }
        let norm = domain::normalize(parts[0]);
        let status = match domain::validate(&norm) {
            Ok(_) => {
                if allowlist.contains(&norm) {
                    al += 1;
                    domain::DomainStatus::Accepted
                } else if domain::is_suspicious(&norm) {
                    susp += 1;
                    domain::DomainStatus::Suspicious
                } else {
                    v += 1;
                    domain::DomainStatus::Accepted
                }
            }
            Err(e) => {
                i += 1;
                domain::DomainStatus::Rejected(e)
            }
        };
        records.push(domain::DomainRecord {
            original: parts[0].to_string(),
            normalized: Some(norm),
            source: parts[1].to_string(),
            status,
        });
    }

    report::save(&cfg.out, &records, records.len(), v, i, al, susp).map_err(|e| e.to_string())?;
    println!(
        "IOCGuard report\nProcessed lines : {}\nValid domains : {}\nInvalid domains : {}\nAllowlisted domains : {}\nSuspicious domains : {}\nReport directory : {}",
        records.len(),
        v,
        i,
        al,
        susp,
        cfg.out
    );
    Ok(())
}
