pub struct Config {
    pub input: String,
    pub allowlist: String,
    pub out: String,
}

pub fn parse() -> Result<Config, String> {
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 8 {
        return Err(
            "Usage: cargo run -- validate --input <file> --allowlist <file> --out <dir>".into(),
        );
    }
    Ok(Config {
        input: args[3].clone(),
        allowlist: args[5].clone(),
        out: args[7].clone(),
    })
}
