//! Shell completions and the man page, generated from the clap definition,
//! so they can't drift from the real flags. The release writes them into
//! every archive and package (`pq-doctor completions <shell>`, `pq-doctor man`).

use std::io::{self, Write};

use clap::Command;
use clap_complete::Shell;
use clap_mangen::Man;
use roff::{bold, roman, Roff};

const DOCS: &str = "https://fakiolinho.github.io/pq-doctor/";

/// The completion script for `shell`.
pub fn completions(mut cmd: Command, shell: Shell) -> Vec<u8> {
    let mut out = Vec::new();
    clap_complete::generate(shell, &mut cmd, "pq-doctor", &mut out);
    out
}

/// One man page (section 1) for the whole CLI: the global options, then
/// every command with its own synopsis and options, so `man pq-doctor`
/// is the complete reference without a page per subcommand.
pub fn man(cmd: Command) -> io::Result<Vec<u8>> {
    let mut cmd = cmd.disable_help_subcommand(true);
    cmd.build();
    let top = Man::new(cmd.clone());

    let mut page = preamble()?;
    // clap_mangen leaves the date empty and unquoted, which shifts the
    // source into the date field; there is no build date to put there, so
    // write the title line with an explicit empty date.
    page.push_str(&format!(
        ".TH PQ\\-DOCTOR 1 \"\" \"pq\\-doctor {}\" \"User Commands\"\n",
        cmd.get_version().unwrap_or_default()
    ));
    page.push_str(&piece(|w| top.render_name_section(w))?);
    page.push_str(&piece(|w| top.render_synopsis_section(w))?);
    page.push_str(&piece(|w| top.render_description_section(w))?);
    page.push_str(&piece(|w| top.render_options_section(w))?);

    page.push_str(&render(Roff::new().control("SH", ["COMMANDS"]))?);
    for sub in cmd.get_subcommands().filter(|s| !s.is_hide_set()) {
        page.push_str(&command_section(sub)?);
    }

    let mut tail = Roff::new();
    tail.control("SH", ["EXIT STATUS"])
        .control("TP", [])
        .text([bold("0")])
        .text([roman("The audit ran (whatever it found).")])
        .control("TP", [])
        .text([bold("1")])
        .text([roman("An error stopped pq-doctor, including a command-line usage error.")])
        .control("TP", [])
        .text([bold("2")])
        .text([
            roman("With "),
            bold("--strict"),
            roman(": at least one layer is not post-quantum. "),
            bold("verify"),
            roman(": the evidence pack did not verify (changed, added or missing files, a bad signature, another signer)."),
        ])
        .control("TP", [])
        .text([bold("3")])
        .text([
            roman("With "),
            bold("--strict"),
            roman(": nothing to judge (no row with a verdict, e.g. a log without key-exchange groups)."),
        ])
        .control("SH", ["ENVIRONMENT"])
        .control("TP", [])
        .text([bold("NO_COLOR")])
        .text([
            roman("When set and not empty, "),
            bold("--color auto"),
            roman(" prints no color."),
        ])
        .control("SH", ["SEE ALSO"])
        .text([roman(format!("Documentation: {DOCS}"))]);
    page.push_str(&render(&tail)?);
    page.push_str(&piece(|w| top.render_version_section(w))?);
    Ok(page.into_bytes())
}

/// `.SS pq-doctor <name>`: synopsis, description and the command's own
/// options (the global ones are listed once, under OPTIONS).
fn command_section(sub: &Command) -> io::Result<String> {
    let mut sub = sub.clone();
    let inherited: Vec<_> = sub
        .get_arguments()
        .filter(|a| a.is_global_set() || a.get_id() == "help")
        .map(|a| a.get_id().clone())
        .collect();
    for id in inherited {
        sub = sub.mut_arg(id, |a| a.hide(true));
    }
    let has_options = sub.get_arguments().any(|a| !a.is_hide_set());
    let name = format!("pq-doctor {}", sub.get_name());
    let man = Man::new(sub.bin_name(&name));

    let mut s = render(Roff::new().control("SS", [name.as_str()]))?;
    s.push_str(&body(piece(|w| man.render_synopsis_section(w))?));
    s.push_str(&render(Roff::new().control("PP", []))?);
    s.push_str(&body(piece(|w| man.render_description_section(w))?));
    if has_options {
        s.push_str(&body(piece(|w| man.render_options_section(w))?));
    }
    Ok(s)
}

/// The roff crate starts every rendering with the same two-line preamble
/// (an apostrophe string definition); the page needs it once.
fn preamble() -> io::Result<String> {
    let mut out = Vec::new();
    Roff::new().to_writer(&mut out)?;
    String::from_utf8(out).map_err(io::Error::other)
}

fn render(roff: &Roff) -> io::Result<String> {
    let mut out = Vec::new();
    roff.to_writer(&mut out)?;
    strip_preamble(out)
}

fn piece(f: impl FnOnce(&mut dyn Write) -> io::Result<()>) -> io::Result<String> {
    let mut out = Vec::new();
    f(&mut out)?;
    strip_preamble(out)
}

fn strip_preamble(out: Vec<u8>) -> io::Result<String> {
    let s = String::from_utf8(out).map_err(io::Error::other)?;
    let pre = preamble()?;
    Ok(s.strip_prefix(&pre).map(str::to_string).unwrap_or(s))
}

/// A section's content without its `.SH` heading line.
fn body(s: String) -> String {
    match s.strip_prefix(".SH ") {
        Some(rest) => rest
            .split_once('\n')
            .map(|(_, b)| b)
            .unwrap_or("")
            .to_string(),
        None => s,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::{Arg, ArgAction};

    fn demo() -> Command {
        Command::new("pq-doctor")
            .version("1.2.3")
            .about("Demo")
            .arg(
                Arg::new("json")
                    .long("json")
                    .global(true)
                    .action(ArgAction::SetTrue)
                    .help("Print JSON"),
            )
            .subcommand(Command::new("scan").about("Audit this machine"))
            .subcommand(
                Command::new("probe")
                    .about("Probe endpoints")
                    .arg(Arg::new("sni").long("sni").help("SNI to send")),
            )
    }

    #[test]
    fn man_lists_each_command_once_with_its_own_options() {
        let page = String::from_utf8(man(demo()).unwrap()).unwrap();
        assert!(page.starts_with(".ie "), "one preamble at the top");
        assert_eq!(page.matches(".ds Aq").count(), 2, "preamble only once");
        assert!(page.contains(".TH PQ\\-DOCTOR 1 \"\" \"pq\\-doctor 1.2.3\" \"User Commands\""));
        assert!(page.contains(".SS \"pq-doctor scan\""));
        assert!(page.contains(".SS \"pq-doctor probe\""));
        assert!(page.contains("SNI to send"));
        // --json is global: documented once, under OPTIONS, not per command.
        assert_eq!(page.matches("Print JSON").count(), 1);
        assert_eq!(page.matches(".SH OPTIONS").count(), 1);
        assert!(page.contains(".SH \"EXIT STATUS\""));
        assert!(page.contains("v1.2.3"));
    }

    const COMMANDS: [&str; 11] = [
        "scan",
        "probe",
        "k8s",
        "docker",
        "heal",
        "logs",
        "pcap",
        "app",
        "verify",
        "completions",
        "man",
    ];

    #[test]
    fn real_cli_completions_cover_every_command() {
        use clap::CommandFactory;
        for shell in [Shell::Bash, Shell::Zsh, Shell::Fish, Shell::PowerShell] {
            let s = String::from_utf8(completions(crate::Cli::command(), shell)).unwrap();
            for c in COMMANDS {
                // How each script names a subcommand it offers.
                let offered = match shell {
                    Shell::Bash => format!("pq__doctor,{c})"),
                    Shell::Zsh => format!("'{c}:"),
                    Shell::Fish => format!("-a \"{c}\""),
                    _ => format!("[CompletionResult]::new('{c}'"),
                };
                assert!(s.contains(&offered), "{shell} completion lacks {c}");
            }
            for flag in ["json", "strict", "sni", "from"] {
                let offered = match shell {
                    Shell::Fish => format!("-l {flag}"),
                    _ => format!("--{flag}"),
                };
                assert!(s.contains(&offered), "{shell} completion lacks --{flag}");
            }
        }
    }

    #[test]
    fn real_cli_man_page_documents_every_command() {
        use clap::CommandFactory;
        let page = String::from_utf8(man(crate::Cli::command()).unwrap()).unwrap();
        for c in COMMANDS {
            assert!(
                page.contains(&format!(".SS \"pq-doctor {c}\"")),
                "man page lacks a section for {c}"
            );
        }
        assert!(page.contains(env!("CARGO_PKG_VERSION")));
        assert!(page.contains("\\-\\-strict"));
    }

    #[test]
    fn completions_name_the_binary_and_commands() {
        for shell in [Shell::Bash, Shell::Zsh, Shell::Fish, Shell::PowerShell] {
            let s = String::from_utf8(completions(demo(), shell)).unwrap();
            assert!(s.contains("pq-doctor"), "{shell}");
            assert!(s.contains("probe"), "{shell}");
            assert!(s.contains("sni"), "{shell}");
        }
    }
}
