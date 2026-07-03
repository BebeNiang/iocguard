use crate::domain::{DomainRecord, DomainStatus};
use std::fs::{self, File};
use std::io::Write;

pub fn save(
    out_dir: &str,
    records: &[DomainRecord],
    total: usize,
    valid: usize,
    invalid: usize,
    allowlisted: usize,
    suspicious: usize,
) -> std::io::Result<()> {
    fs::create_dir_all(out_dir)?;
    let mut acc = File::create(format!("{}/accepted.csv", out_dir))?;
    let mut susp = File::create(format!("{}/suspicious.csv", out_dir))?;
    let mut rej = File::create(format!("{}/rejected.csv", out_dir))?;
    let mut sum = File::create(format!("{}/summary.txt", out_dir))?;

    writeln!(acc, "normalized_domain,source,status")?;
    writeln!(susp, "normalized_domain,source,status")?;
    writeln!(rej, "original_value,source,status,reason")?;

    for r in records {
        let norm = r.normalized.as_deref().unwrap_or("");
        match &r.status {
            DomainStatus::Accepted => writeln!(acc, "{},{},Accepted", norm, r.source)?,
            DomainStatus::Suspicious => writeln!(susp, "{},{},Suspicious", norm, r.source)?,
            DomainStatus::Rejected(reason) => {
                writeln!(rej, "{},{},Rejected,{}", r.original, r.source, reason)?
            }
        }
    }
    writeln!(
        sum,
        "Processed lines      : {}\nValid domains        : {}\nInvalid domains      : {}\nAllowlisted domains  : {}\nSuspicious domains   : {}",
        total, valid, invalid, allowlisted, suspicious
    )?;
    Ok(())
}
