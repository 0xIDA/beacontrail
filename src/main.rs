mod ui;

use beacontrail::{Baseline, Trainer, Watchlist, analyze_with_model, demo, report};
use std::{
    env,
    ffi::OsString,
    fs::File,
    io::{self, BufWriter, IsTerminal},
    path::PathBuf,
    process::ExitCode,
};

const HELP: &str = "BeaconTrail · Offline network traffic analyzer

  beacontrail --train <new.btmodel> <normal.pcap> [more-normal.pcap ...]
  beacontrail <capture.pcap> [--ml | --model <file>] [--watchlist <file>] [--summary] [--html <new-report.html>]
  beacontrail --demo [--ml | --model <file>] [--watchlist <file>] [--summary] [--html <new-report.html>]

Opens a terminal dashboard for classic Ethernet or raw IP PCAP files.
Use --ml for the bundled CTU baseline or --model for a local baseline.
Train on trusted normal captures only. Analysis never updates the model.
Watchlists are local text files with one IP or exact domain per line.
Press 1 for findings, 2 for packets, 3 for HTTP/DNS/TLS/IRC, or 4 for peers.
Use left/right to switch findings and Enter to inspect selected evidence.
Use --summary for plain text. Redirected output and --html use text automatically.";

struct Options {
    input: Option<PathBuf>,
    model: Option<ModelSource>,
    html: Option<PathBuf>,
    watchlist: Option<PathBuf>,
    summary: bool,
}

enum ModelSource {
    Bundled,
    Local(PathBuf),
}

fn parse(mut args: impl Iterator<Item = OsString>) -> Option<Options> {
    let source = args.next()?;
    let input = if source == "--demo" {
        None
    } else if source.as_encoded_bytes().starts_with(b"-") {
        return None;
    } else {
        Some(PathBuf::from(source))
    };
    let mut html = None;
    let mut model = None;
    let mut watchlist = None;
    let mut summary = false;
    while let Some(arg) = args.next() {
        if arg == "--summary" && !summary {
            summary = true;
        } else if arg == "--ml" && model.is_none() {
            model = Some(ModelSource::Bundled);
        } else {
            let path = args.next()?;
            if path.as_encoded_bytes().starts_with(b"-") {
                return None;
            }
            let path = PathBuf::from(path);
            if arg == "--model" && model.is_none() {
                model = Some(ModelSource::Local(path));
            } else if arg == "--html" && html.is_none() {
                html = Some(path);
            } else if arg == "--watchlist" && watchlist.is_none() {
                watchlist = Some(path);
            } else {
                return None;
            }
        }
    }
    Some(Options {
        input,
        model,
        html,
        watchlist,
        summary,
    })
}

fn run(options: Options) -> io::Result<()> {
    let model = match options.model {
        Some(ModelSource::Bundled) => Some(Baseline::read(
            &include_bytes!("../models/ctu-normal.btmodel")[..],
        )?),
        Some(ModelSource::Local(path)) => Some(Baseline::read(File::open(path)?)?),
        None => None,
    };
    let watchlist =
        match options.watchlist {
            Some(path) => Watchlist::read(File::open(path).map_err(|err| {
                io::Error::new(err.kind(), format!("Cannot open watchlist. {err}"))
            })?)?,
            None => Watchlist::default(),
        };
    let analysis = match &options.input {
        Some(path) => analyze_with_model(File::open(path)?, watchlist, model.as_ref())?,
        None => analyze_with_model(demo::capture().as_slice(), watchlist, model.as_ref())?,
    };
    if let Some(path) = &options.html {
        let file = File::create_new(path)?;
        report::write_html(BufWriter::new(file), &analysis, options.input.is_none())?;
    }
    if options.summary
        || options.html.is_some()
        || !io::stdout().is_terminal()
        || !io::stdin().is_terminal()
    {
        if options.input.is_none() {
            println!("SYNTHETIC DEMO");
        }
        report::write_summary(io::stdout().lock(), &analysis)
    } else {
        ui::run(&analysis, options.input.is_none())
    }
}

fn train(output: &OsString, paths: &[OsString]) -> io::Result<()> {
    let mut trainer = Trainer::default();
    for path in paths {
        trainer.add(File::open(path)?)?;
    }
    let model = trainer.fit()?;
    model.write(BufWriter::new(File::create_new(output)?))?;
    let [hosts, tcp, udp] = model.counts();
    println!(
        "Trained on {} captures · {hosts} host, {tcp} TCP and {udp} UDP examples",
        paths.len()
    );
    if model.counts().contains(&0) {
        eprintln!("A profile with fewer than 20 examples was disabled. Add more normal traffic.");
    }
    Ok(())
}

fn main() -> ExitCode {
    let mut args = env::args_os().skip(1).peekable();
    if args.peek().is_some_and(|a| a == "--help" || a == "-h") {
        println!("{HELP}");
        return ExitCode::SUCCESS;
    }
    let result = if args.peek().is_some_and(|a| a == "--train") {
        let paths: Vec<_> = args.skip(1).collect();
        if paths.len() < 2 || paths.iter().any(|a| a.as_encoded_bytes().starts_with(b"-")) {
            eprintln!("{HELP}");
            return ExitCode::from(2);
        }
        train(&paths[0], &paths[1..])
    } else if let Some(options) = parse(args) {
        run(options)
    } else {
        eprintln!("{HELP}");
        return ExitCode::from(2);
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) if e.kind() == io::ErrorKind::BrokenPipe => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("beacontrail: {e}");
            ExitCode::FAILURE
        }
    }
}
