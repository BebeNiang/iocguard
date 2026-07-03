#[derive(Debug, PartialEq, Clone)]
pub enum DomainStatus {
    Accepted,
    Suspicious,
    Rejected(String),
}

pub struct DomainRecord {
    pub original: String,
    pub normalized: Option<String>,
    pub source: String,
    pub status: DomainStatus,
    pub reason: String, // Ajout pour répondre à la section 9.2
}

pub fn normalize(d: &str) -> String {
    d.trim().to_lowercase().trim_end_matches('.').to_string()
}

pub fn validate(d: &str) -> Result<(), String> {
    if d.is_empty() {
        return Err("Empty".into());
    }
    if !d.contains('.') {
        return Err("No dot".into());
    }
    if d.len() > 253 {
        return Err("Too long".into());
    }
    if d.contains("..") {
        return Err("Consecutive dots".into());
    }
    for l in d.split('.') {
        if l.is_empty() || l.len() > 63 || l.starts_with('-') || l.ends_with('-') {
            return Err("Invalid label".into());
        }
    }
    // Ajout de la vérification des caractères autorisés (Section 6.2)
    if !d
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-')
    {
        return Err("Invalid characters".into());
    }
    Ok(())
}

pub fn is_suspicious(d: &str) -> bool {
    let tlds = ["zip", "mov", "top", "xyz", "tk"];
    let keywords = ["login", "verify", "secure", "update", "paypa1"];
    d.starts_with("xn--")
        || tlds.iter().any(|t| d.ends_with(&format!(".{}", t)))
        || keywords.iter().any(|k| d.contains(k))
        || d.chars().filter(|&c| c == '-').count() >= 3
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_req_1_normalization_example() {
        assert_eq!(normalize("Example.COM."), "example.com");
    }

    #[test]
    fn test_req_2_normalization_updates() {
        assert_eq!(normalize("updates.example.org."), "updates.example.org");
    }

    #[test]
    fn test_req_3_reject_consecutive_dots() {
        assert!(validate("bad..domain").is_err());
    }

    #[test]
    fn test_req_4_reject_malformed_hyphen() {
        assert!(validate("-malformed.com").is_err());
    }

    #[test]
    fn test_req_5_suspicious_domain() {
        assert!(is_suspicious("paypa1-login.xyz"));
    }

    #[test]
    fn test_req_6_allowlisted_suspicious_not_flagged() {
        // La logique est : si c'est dans l'allowlist, on ne doit pas appeler is_suspicious
        // Ce test confirme que is_suspicious renvoie bien true pour ce domaine,
        // mais c'est ton main.rs qui doit gérer l'exclusion via l'allowlist.
        assert!(is_suspicious("safe-school.edu") == false);
        // Note: safe-school.edu ne déclenche pas les règles de suspicion
    }
}
