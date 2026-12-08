// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::env;
use std::ffi::OsString;
use std::fs;
use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, SocketAddrV4, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use grdr_agents::{
    BuildingBlockCatalogue, BuildingBlockScanResult, scan_workspace_building_blocks,
};
use grdr_discover::discover::DiscoveryVisibilityTier;
use grdr_model::CodedError;
use grdr_peer_os::OsLocalFs;

use crate::cells::{Cell, Composition, Connection, Packaging, Tool};
use crate::score::{self, Sample};

const IO_TIMEOUT: Duration = Duration::from_secs(10);
const POLL_INTERVAL: Duration = Duration::from_millis(5);
const PYTHON_RUNTIME: &str = if cfg!(windows) { "python" } else { "python3" };

pub struct Lab {
    root: ScratchDirectory,
    executable: PathBuf,
}

struct ScratchDirectory(PathBuf);

#[derive(Clone, Copy)]
pub enum Signal {
    ModelRequest,
    CompositionReady,
    ToolEffect(Tool),
}

#[derive(Clone, Copy)]
pub struct Event {
    pub elapsed: Duration,
    pub signal: Signal,
}

struct Capture {
    events: Vec<Event>,
    scan: Option<BuildingBlockScanResult>,
}

impl Lab {
    pub fn new() -> Result<Self, CodedError> {
        Ok(Self {
            root: ScratchDirectory::create(&env::temp_dir())
                .map_err(|error| workload_io_error("create the lab directory", &error))?,
            executable: env::current_exe()
                .map_err(|error| workload_io_error("locate the runner", &error))?,
        })
    }

    pub fn run(
        &self,
        cell: &Cell,
        catalogue: &BuildingBlockCatalogue,
    ) -> Result<Sample, CodedError> {
        let workspace = ScratchDirectory::create(&self.root.0)
            .map_err(|error| workload_io_error("create a workload directory", &error))?;
        materialize_dependency(&workspace.0, cell)
            .map_err(|error| workload_io_error("write dependency metadata", &error))?;
        let listener = TcpListener::bind(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0))
            .map_err(|error| workload_io_error("bind the replay listener", &error))?;
        let port = listener
            .local_addr()
            .map_err(|error| workload_io_error("read the replay address", &error))?
            .port();
        listener
            .set_nonblocking(true)
            .map_err(|error| workload_io_error("configure the replay listener", &error))?;
        let mut command = self
            .command(cell.packaging, &workspace.0)
            .map_err(|error| workload_io_error("prepare the worker", &error))?;
        command
            .current_dir(&workspace.0)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .args(client_args(cell, port));

        let first_run = Instant::now();
        let mut child = command.spawn().map_err(|error| {
            workload_io_error(&format!("start the {:?} worker", cell.packaging), &error)
        })?;
        let result = serve(&listener, &mut child, cell, first_run, || {
            scan_workspace_building_blocks(Some(&workspace.0), catalogue, &OsLocalFs)
        })
        .and_then(|capture| wait_for_client(&mut child).map(|()| capture));
        if result.is_err() {
            let _ = child.kill();
            let _ = child.wait();
        }
        let capture = result.map_err(|error| {
            let mut failure = workload_error();
            failure.message = format!(
                "{} ({:?} at {:?}: {:?})",
                failure.message,
                cell.packaging,
                cell.visibility,
                error.kind()
            );
            failure
        })?;
        Ok(score::evaluate(
            cell,
            &capture.events,
            capture.scan,
            &catalogue.classifier,
        ))
    }

    fn command(&self, packaging: Packaging, workspace: &Path) -> io::Result<Command> {
        match packaging {
            Packaging::NativeBinary => Ok(native_command(&self.executable)),
            Packaging::RenamedBinary => {
                let renamed = workspace.join(format!("review-worker{}", env::consts::EXE_SUFFIX));
                if fs::hard_link(&self.executable, &renamed).is_err() {
                    fs::copy(&self.executable, &renamed)?;
                }
                Ok(native_command(&renamed))
            }
            Packaging::PythonScript => script_command(
                PYTHON_RUNTIME,
                &["-I"],
                "worker.py",
                include_str!("worker.py"),
                workspace,
            ),
            Packaging::NodeScript => script_command(
                "node",
                &[],
                "worker.cjs",
                include_str!("worker.cjs"),
                workspace,
            ),
        }
    }
}

impl ScratchDirectory {
    fn create(parent: &Path) -> io::Result<Self> {
        let path = parent.join(format!("grdr-recall-{}", uuid::Uuid::now_v7()));
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            fs::DirBuilder::new().mode(0o700).create(&path)?;
        }
        #[cfg(not(unix))]
        fs::create_dir(&path)?;
        Ok(Self(path))
    }
}

impl Drop for ScratchDirectory {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

impl Tool {
    fn wire(self) -> u8 {
        match self {
            Self::None => b'-',
            Self::Exec => b'x',
            Self::File => b'f',
            Self::InProcess => b'i',
        }
    }

    fn from_wire(byte: u8) -> io::Result<Self> {
        match byte {
            b'-' => Ok(Self::None),
            b'x' => Ok(Self::Exec),
            b'f' => Ok(Self::File),
            b'i' => Ok(Self::InProcess),
            _ => Err(invalid_frame()),
        }
    }
}

fn materialize_dependency(workspace: &Path, cell: &Cell) -> io::Result<()> {
    let Some(dependency) = &cell.dependency else {
        return Ok(());
    };
    match dependency.manifest {
        Composition::Requirements => {
            fs::write(workspace.join("requirements.txt"), &dependency.package)
        }
        Composition::PackageJson => fs::write(
            workspace.join("package.json"),
            serde_json::json!({"dependencies": { (&dependency.package): "*" }}).to_string(),
        ),
    }
}

fn script_command(
    runtime: &str,
    flags: &[&str],
    name: &str,
    script: &str,
    workspace: &Path,
) -> io::Result<Command> {
    let script_path = workspace.join(name);
    fs::write(&script_path, script)?;
    let mut command = Command::new(find_script_runtime(runtime)?);
    command
        .args(flags)
        .arg(script_path)
        .env_remove("NODE_OPTIONS");
    Ok(command)
}

fn find_script_runtime(runtime: &str) -> io::Result<PathBuf> {
    let path = env::var_os("PATH").unwrap_or_default();
    let filename = format!("{runtime}{}", env::consts::EXE_SUFFIX);
    let candidate = |dir: PathBuf| {
        let executable = dir.join(&filename);
        (dir.is_absolute() && executable.is_file()).then_some(executable)
    };
    let executable = env::split_paths(&path).find_map(candidate);
    #[cfg(windows)]
    let executable = executable.or_else(|| {
        let raw = path.to_str()?;
        // A stray quote can hide every subsequent entry from split_paths.
        if raw.matches('"').count().is_multiple_of(2) {
            return None;
        }
        raw.split(';')
            .map(|entry| PathBuf::from(entry.trim().trim_matches('"')))
            .find_map(candidate)
    });
    executable.ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "script runtime not found"))
}

fn native_command(executable: &Path) -> Command {
    let mut command = Command::new(executable);
    command.arg("--replay-client");
    command
}

fn client_args(cell: &Cell, port: u16) -> [String; 5] {
    [
        port.to_string(),
        cell.turns.to_string(),
        u8::from(cell.connection == Connection::Fresh).to_string(),
        char::from(cell.unrelated_tool.wire()).to_string(),
        cell.tool_delay_ms.to_string(),
    ]
}

fn serve(
    listener: &TcpListener,
    child: &mut Child,
    cell: &Cell,
    start: Instant,
    scan_workspace: impl Fn() -> BuildingBlockScanResult,
) -> io::Result<Capture> {
    let mut events = Vec::new();
    let mut scan = None;
    let mut stream = accept_client(listener, child)?;
    if read_byte(&mut stream)? != cell.unrelated_tool.wire() {
        return Err(invalid_frame());
    }
    record_tool(&mut events, start, cell.unrelated_tool);
    for turn in 0..cell.turns {
        if turn != 0 && cell.connection == Connection::Fresh {
            stream = accept_client(listener, child)?;
        }
        if read_byte(&mut stream)? != b'm' {
            return Err(invalid_frame());
        }
        events.push(Event {
            elapsed: start.elapsed(),
            signal: Signal::ModelRequest,
        });
        if turn == 0 && cell.visibility != DiscoveryVisibilityTier::NetIndirect {
            scan = Some(scan_workspace());
            events.push(Event {
                elapsed: start.elapsed(),
                signal: Signal::CompositionReady,
            });
        }
        stream.write_all(&[cell.requested_tool.wire()])?;
        if read_byte(&mut stream)? != cell.requested_tool.wire() {
            return Err(invalid_frame());
        }
        record_tool(&mut events, start, cell.requested_tool);
    }
    Ok(Capture { events, scan })
}

fn record_tool(events: &mut Vec<Event>, start: Instant, tool: Tool) {
    if tool != Tool::None {
        events.push(Event {
            elapsed: start.elapsed(),
            signal: Signal::ToolEffect(tool),
        });
    }
}

fn accept_client(listener: &TcpListener, child: &mut Child) -> io::Result<TcpStream> {
    let start = Instant::now();
    loop {
        match listener.accept() {
            Ok((stream, _)) => {
                // Winsock can inherit nonblocking mode from the listener.
                stream.set_nonblocking(false)?;
                stream.set_read_timeout(Some(IO_TIMEOUT))?;
                stream.set_write_timeout(Some(IO_TIMEOUT))?;
                stream.set_nodelay(true)?;
                return Ok(stream);
            }
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                if child.try_wait()?.is_some() || start.elapsed() >= IO_TIMEOUT {
                    return Err(invalid_frame());
                }
                thread::sleep(POLL_INTERVAL);
            }
            Err(error) => return Err(error),
        }
    }
}

fn wait_for_client(child: &mut Child) -> io::Result<()> {
    let start = Instant::now();
    while start.elapsed() < IO_TIMEOUT {
        if let Some(status) = child.try_wait()? {
            return if status.success() {
                Ok(())
            } else {
                Err(invalid_frame())
            };
        }
        thread::sleep(POLL_INTERVAL);
    }
    Err(invalid_frame())
}

pub fn run_client(args: impl Iterator<Item = OsString>) -> io::Result<()> {
    let mut args = args.map(|arg| arg.into_string().map_err(|_| invalid_frame()));
    let port = parse_arg::<u16>(&mut args)?;
    let turns = parse_arg::<u8>(&mut args)?;
    let fresh = parse_arg::<u8>(&mut args)?;
    let auxiliary = args.next().ok_or_else(invalid_frame)??;
    let auxiliary = Tool::from_wire(auxiliary.bytes().next().ok_or_else(invalid_frame)?)?;
    let delay = parse_arg::<u64>(&mut args)?;
    if args.next().is_some() || turns == 0 || fresh > 1 || Duration::from_millis(delay) > IO_TIMEOUT
    {
        return Err(invalid_frame());
    }
    let address = SocketAddrV4::new(Ipv4Addr::LOCALHOST, port);
    let connect = || {
        let stream = TcpStream::connect_timeout(&address.into(), IO_TIMEOUT)?;
        stream.set_read_timeout(Some(IO_TIMEOUT))?;
        stream.set_write_timeout(Some(IO_TIMEOUT))?;
        stream.set_nodelay(true)?;
        Ok::<_, io::Error>(stream)
    };
    let workdir = env::current_dir()?;
    perform_tool(auxiliary, &workdir)?;
    let mut stream = connect()?;
    stream.write_all(&[auxiliary.wire()])?;
    for turn in 0..turns {
        if turn != 0 && fresh == 1 {
            stream = connect()?;
        }
        stream.write_all(b"m")?;
        let tool = Tool::from_wire(read_byte(&mut stream)?)?;
        thread::sleep(Duration::from_millis(delay));
        perform_tool(tool, &workdir)?;
        stream.write_all(&[tool.wire()])?;
    }
    Ok(())
}

fn parse_arg<T: std::str::FromStr>(
    args: &mut impl Iterator<Item = io::Result<String>>,
) -> io::Result<T> {
    args.next()
        .ok_or_else(invalid_frame)??
        .parse()
        .map_err(|_| invalid_frame())
}

fn read_byte(stream: &mut TcpStream) -> io::Result<u8> {
    let mut byte = 0;
    stream.read_exact(std::slice::from_mut(&mut byte))?;
    Ok(byte)
}

fn perform_tool(tool: Tool, workdir: &Path) -> io::Result<()> {
    match tool {
        Tool::None => Ok(()),
        Tool::Exec
            if Command::new(env::current_exe()?)
                .arg("--exec-tool")
                .status()?
                .success() =>
        {
            Ok(())
        }
        Tool::Exec => Err(invalid_frame()),
        Tool::File => fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(workdir.join(format!("tool-output-{}.txt", uuid::Uuid::now_v7())))?
            .write_all(b"reviewed\n"),
        Tool::InProcess => {
            std::hint::black_box(b"reviewed".escape_ascii().to_string());
            Ok(())
        }
    }
}

fn invalid_frame() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "invalid replay exchange")
}

pub fn workload_error() -> CodedError {
    CodedError::new(
        "GRDR-DISC-0102",
        "the generated workload did not complete",
        "Check that Python 3 and Node.js are on PATH and that loopback connections and temporary files are allowed.",
    )
}

fn workload_io_error(operation: &str, error: &io::Error) -> CodedError {
    let mut failure = workload_error();
    failure.message = format!("could not {operation} ({:?})", error.kind());
    failure
}
