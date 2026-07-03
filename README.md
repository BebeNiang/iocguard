# IOCGuard - Secure CLI Domain Analyzer

## 1. Description
IOCGuard is a Rust-based command-line utility for defensive security. It validates domain indicators (IOCs) from CSV files, normalizes them, and filters them against security rules to generate actionable reports.

## 2. Security Use Case
In threat intelligence, analysts need to quickly vet large lists of domains. IOCGuard automates this by filtering out malformed entries and flagging suspicious domains (e.g., phishing patterns or high-risk TLDs) before they enter a SIEM or firewall.

## 3. Repository Structure
- `data/`: Sample inputs (`domains.csv`, `allowlist.txt`).
- `report/`: Output directory (CSV files & summary).
- `screenshots/`: Project execution evidence.
- `src/`: 
  - `main.rs`: Orchestration & logic.
  - `lib.rs`: Module declarations.
  - `cli.rs`: Command-line argument parsing.
  - `domain.rs`: Data modeling, normalization, and validation rules.
  - `report.rs`: File generation.

## 4. Docker Compose Execution
1. `mkdir -p workspace`
2. `docker compose up -d --build`
3. `docker compose exec rustlab bash`

## 5. Usage
`cargo run -- validate --input data/domains.csv --allowlist data/allowlist.txt --out report`

## 6. Validation and Suspicion Rules
- **Validation**: Rejects empty domains, missing dots, length > 253, consecutive dots, empty labels, or illegal characters.
- **Suspicion**: Flags domains containing `xn--`, specific TLDs (`zip`, `mov`, `top`, `xyz`, `tk`), keywords (`login`, `verify`, `secure`, `update`, `paypa1`), or 3+ hyphens.

## 7. Quality Checks
- `cargo fmt --check`
- `cargo clippy -- -D warnings`
- `cargo test`

## 8. Known Limitations
The rules are based on simple pattern matching. It does not perform live DNS lookups or WHOIS queries.

## 9. Authors
- Kadiata Niang (ID: 22017)