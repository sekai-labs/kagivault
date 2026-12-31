//! Kagivault CLI: fetches encrypted secrets with a machine identity token,
//! decrypts them locally, and injects them into a child process environment.

use std::io::Read as _;

use kagivault_cli::inject::run_with_injected_secrets;
use kagivault_cli::machine::{CliError, decrypt_machine_response, fetch_environment_response};

fn parse_hex32(value: &str) -> Result<[u8; 32], CliError> {
    let trimmed = value.trim();
    if trimmed.len() != 64 {
        return Err(CliError::Config);
    }
    let mut out = [0u8; 32];
    for (i, chunk) in trimmed.as_bytes().chunks(2).enumerate() {
        let s = core::str::from_utf8(chunk).map_err(|_| CliError::Config)?;
        out[i] = u8::from_str_radix(s, 16).map_err(|_| CliError::Config)?;
    }
    Ok(out)
}

fn read_secret(value: Option<String>, path: Option<String>) -> Result<String, CliError> {
    if let Some(v) = value
        && !v.is_empty()
    {
        return Ok(v.trim().to_owned());
    }
    if let Some(path) = path {
        let mut file = std::fs::File::open(path).map_err(|_| CliError::Config)?;
        let mut text = String::new();
        file.read_to_string(&mut text)
            .map_err(|_| CliError::Config)?;
        let trimmed = text.trim().to_owned();
        if trimmed.is_empty() {
            return Err(CliError::Config);
        }
        return Ok(trimmed);
    }
    Err(CliError::Config)
}

fn run(args: &[String]) -> Result<i32, CliError> {
    if args.first().map(String::as_str) != Some("run") {
        return Err(CliError::Usage);
    }
    let mut server: Option<String> = None;
    let mut environment: Option<String> = None;
    let mut signer_pin: Option<[u8; 32]> = None;
    let mut token_file: Option<String> = None;
    let mut key_file: Option<String> = None;
    let mut command: Vec<String> = Vec::new();
    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--" => {
                command.extend_from_slice(&args[i + 1..]);
                break;
            }
            "--server" => {
                i += 1;
                server = args.get(i).cloned();
            }
            "--environment" => {
                i += 1;
                environment = args.get(i).cloned();
            }
            "--signer-key" => {
                i += 1;
                let raw = args.get(i).ok_or(CliError::Usage)?;
                signer_pin = Some(parse_hex32(raw)?);
            }
            "--token-file" => {
                i += 1;
                token_file = args.get(i).cloned();
            }
            "--key-file" => {
                i += 1;
                key_file = args.get(i).cloned();
            }
            _ => return Err(CliError::Usage),
        }
        i += 1;
    }
    let server = server.ok_or(CliError::Usage)?;
    let environment = environment.ok_or(CliError::Usage)?;
    if command.is_empty() {
        return Err(CliError::Usage);
    }
    let env_uuid = uuid::Uuid::parse_str(&environment).map_err(|_| CliError::Usage)?;
    let expected_environment = *env_uuid.as_bytes();
    let token = read_secret(std::env::var("KAGIVAULT_MACHINE_TOKEN").ok(), token_file)?;
    let key_text = read_secret(std::env::var("KAGIVAULT_MACHINE_KEY").ok(), key_file)?;
    let agreement_secret = parse_hex32(&key_text)?;
    let response = fetch_environment_response(&server, &environment, &token)?;
    let secrets = decrypt_machine_response(
        &response,
        &agreement_secret,
        &expected_environment,
        signer_pin.as_ref(),
    )?;
    let program = &command[0];
    let cmd_args: Vec<&str> = command[1..].iter().map(String::as_str).collect();
    let code =
        run_with_injected_secrets(program, &cmd_args, &secrets).map_err(|_| CliError::Config)?;
    Ok(code)
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match run(&args) {
        Ok(code) => std::process::exit(code),
        Err(err) => {
            eprintln!("kagivault-cli: {err}");
            std::process::exit(2);
        }
    }
}
