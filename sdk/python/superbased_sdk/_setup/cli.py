"""``superbased-sdk setup``: the one command (plan 3.5 to 3.8;
sdk-api-surface.md section 17).

``uvx superbased-sdk setup``, ``pipx run superbased-sdk setup`` or
``python -m superbased_sdk setup``. The planner (``plan``) decides; this
module executes: detect, choose the destination, install, get the
credential (the online device sign-in) or turn AI Apps on (local), send
the hello span and wait for it, then print the one init line.

It sets up the ingest gateway only, nothing else (SDKQS-10), never prints
the SDK key, the device code or the redeem secret (every write passes the
``out.Secrets`` guard), never installs Observer (ruling R8), never edits a
source file (ruling R5), and never calls the machine's SDK credential
routes or its key-minting and key-installing CLI verbs (R-165, SDKQS-8).

``--json`` writes ONE JSON document on stdout (v1.49.0 lane sdk, CV2-8;
the TypeScript SDK's shape): ``{api_version, command, ok, exit, phases,
result, error}``. ``phases`` lists ``detect``, ``destination``,
``install``, ``enable``, ``approve``, ``credential``, ``hello``, ``next``
as they ran, ending with ``done`` (``trace_url``, ``exit``) or ``error``
(``code``, ``message``, ``exit``; the codes in ``SETUP_ERROR_CODES``).

The read and check verbs (``whoami``, ``doctor``, ``traces``, ``admit``,
``cost``, ``budget``, ``prompts``) live in ``verbs``; ``main`` hands them
over.
"""

from __future__ import annotations

import argparse
import os
import platform as _platform
import re
import shlex
import shutil
import socket
import subprocess
import sys
import traceback
import unicodedata
import webbrowser
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Tuple

from .. import _config, _credfile, _destination, _http
from . import cloud, detect, hello, local, store
from . import plan as P
from .out import Output, Secrets, capture_sdk_logs

DOCS_URL = "https://superbased.app/docs/sdk/python"
KEYS_DOCS_URL = "https://superbased.app/docs/sdk/keys-and-scopes"
INIT_LINE = "import superbased_sdk; superbased_sdk.init()"
KEY_SENTENCE = "Traces need this SDK key, and nothing else."

#: setup's error codes (the --json document's error.code; v1.49.0 lane sdk,
#: CV2-8) and their exits: sdk/contract/setup-error-codes.json, the same table
#: the TypeScript setup has. The device sign-in also passes the cloud's or the
#: organization's own code through (plan_required, not_a_member, declined,
#: expired and the like).
SETUP_ERROR_CODES: Dict[str, Tuple[int, str]] = {
    "usage": (4, "an unknown flag, two destination flags, a bad --team, a non-loopback --node-url"),
    "self_hosted": (4, "--org-url names a self-hosted organization (use an admin-issued key)"),
    "no_supported_language": (4, "no project in this SDK's language here (the message names the other language's command)"),
    "package_manager_missing": (4, "the project's package manager is not on PATH"),
    "install_failed": (4, "the package manager failed (run the printed command yourself)"),
    "cloud_url": (4, "the cloud address is not usable (it must be https)"),
    "no_credential_path": (4, "no place for the SDK key file (set SUPERBASED_CREDENTIAL_FILE)"),
    "write_failed": (4, "the SDK key file could not be written"),
    "bad_server_url": (4, "the cloud named an organization address setup cannot use"),
    "bad_gateway_url": (4, "the organization named a gateway address setup cannot use"),
    "rate_limited": (4, "the organization is limiting requests (run setup again in a minute)"),
    "observer_not_answering": (4, "this computer's Observer did not answer (its AI Apps status)"),
    "enable_failed": (4, "turning AI Apps on failed"),
    "declined": (2, "a person said no (to turning AI Apps on, or in the browser)"),
    "waiting_for_enable": (2, "AI Apps is still off on this computer"),
    "local_not_running": (4, "--local, but Observer is not running (start it)"),
    "local_no_observer": (4, "--local, but Observer is not installed"),
    "observer_not_running": (4, "no destination flag, Observer not running and no terminal to ask"),
    "observer_not_running_declined": (2, "no destination flag, Observer not running, and the online dashboard declined"),
    "hello_failed": (4, "the hello trace could not be sent"),
    "arrival": (4, "the hello trace was refused on arrival (the message says why)"),
    "unauthorized": (3, "the organization did not accept the SDK key"),
    "plan_refusal": (3, "the plan or the month's allowance refused the traces"),
    "expired": (2, "the sign-in request expired before it was approved"),
    "device_flow": (4, "the device sign-in failed without a code of its own"),
    "interrupted": (2, "stopped (Ctrl-C)"),
    "unexpected": (1, "anything else (the message says what)"),
}

SETUP_EPILOG = (
    "Output: without --json, lines for people go to stdout and warnings to stderr. With --json, stdout carries "
    "exactly one JSON document, {api_version, command, ok, exit, phases, result, error}, and every line for people "
    "goes to stderr; phases lists what ran in order, error is {code, message, exit} or null.\n\n"
    "Error codes (error.code):\n"
    + "\n".join(f"  {c:<34}{e}  {m}" for c, (e, m) in SETUP_ERROR_CODES.items())
    + "\n  and from the device sign-in: the cloud's or the organization's own code (plan_required, not_a_member, ...)\n\n"
    "Exit codes: 0 done (--dry-run: planned); 1 unexpected; 2 waiting for a person; 3 refused; 4 environment or "
    "usage; 5 sent, not seen in time.\n\n"
    "The other verbs (whoami, doctor, traces, admit, cost, budget, prompts): superbased-sdk --help"
)


def _version() -> str:
    from .. import __version__

    return __version__


class _UsageError(Exception):
    pass


class _Parser(argparse.ArgumentParser):
    def error(self, message: str) -> Any:  # argparse's own exit 2 would read as "waiting for a person"
        raise _UsageError(message)


def parser() -> argparse.ArgumentParser:
    p = _Parser(
        prog="superbased-sdk setup",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=SETUP_EPILOG,
        description=(
            "Set up superbased tracing for this project: detect the model libraries, install the SDK, "
            "get an SDK key with one browser approval (online) or turn AI Apps on (this computer), "
            "send one hello trace and print a link to it."
        ),
    )
    where = p.add_mutually_exclusive_group()
    where.add_argument("--local", dest="flag", action="store_const", const=P.LOCAL, help="send traces to this computer's Observer only")
    where.add_argument("--online", dest="flag", action="store_const", const=P.ONLINE, help="send traces to your online dashboard only")
    where.add_argument("--both", dest="flag", action="store_const", const=P.BOTH, help="send traces to this computer and your online dashboard")
    p.add_argument("--key-only", action="store_true", help="only get the SDK key (or check this computer) and send the hello: for Go and Java projects")
    p.add_argument("--replace", action="store_true", help="with --online or --both: get a new SDK key even though one is stored; the old key is REVOKED once the new one is made")
    p.add_argument("--forget", action="store_true", help="revoke the stored SDK key and remove its file")
    p.add_argument("--status", action="store_true", help="say what is configured (never the key)")
    p.add_argument("--json", action="store_true", help="one JSON document on stdout (for agents, below); people lines go to stderr")
    p.add_argument(
        "--dry-run",
        action="store_true",
        help="plan only: detect, choose where traces go, print the install command and the next steps; no key, no change to this computer, no hello",
    )
    p.add_argument("--team", metavar="SLUG", default="", help="preselect this team's dashboard on the approval page")
    p.add_argument("--org-url", metavar="URL", default="", help="a self-hosted organization (setup gets keys for hosted ones only)")
    p.add_argument("--dir", "--project", dest="dir", metavar="PATH", default="", help="the project folder (default: the current folder)")
    p.add_argument("--no-install", action="store_true", help="print the install command instead of running it")
    p.add_argument("--no-browser", action="store_true", help="never open a browser; print the address instead")
    p.add_argument("--cloud-url", default="", help=argparse.SUPPRESS)
    p.set_defaults(flag="")
    return p


def _open_browser(url: str) -> bool:
    """Open ``url`` in a browser when this computer has a desktop; never a
    console browser that would take over the terminal."""
    if sys.platform.startswith("linux") and not (os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY")):
        return False
    try:
        return bool(webbrowser.open(url, new=2))
    except Exception:  # noqa: BLE001
        return False


def _ask(prompt: str) -> str:
    try:
        return input(prompt)
    except (EOFError, KeyboardInterrupt):
        return ""


@dataclass
class Deps:
    """The I/O seams (the tests replace them)."""

    http: Callable[..., _http.Response] = _http.request
    clock: cloud.Clock = field(default_factory=cloud.Clock)
    open_browser: Callable[[str], bool] = _open_browser
    which: Callable[[str], Optional[str]] = shutil.which
    runner: detect.Runner = detect.run
    terminal: Optional[bool] = None
    ask: Callable[[str], str] = _ask
    install: Optional[Callable[[Sequence[str], str], Tuple[int, str]]] = None
    arrival_wait: float = hello.ARRIVAL_WAIT
    enable_poll_for: float = local.POLL_FOR


def main(argv: Optional[Sequence[str]] = None) -> int:
    """The console entry (``superbased-sdk``): ``superbased-sdk setup [flags]``."""
    args = list(sys.argv[1:] if argv is None else argv)
    from .._cli import verbs

    if args and verbs.is_verb(args):
        return verbs.run_verb(args)
    if args and args[0] in ("-h", "--help", "help"):
        # The command's own help lists every verb; `setup --help` is setup's.
        sys.stdout.write(verbs.VERB_USAGE + "\n")
        return P.EXIT_DONE
    if args and args[0] == "setup":
        args = args[1:]
    elif args and not args[0].startswith("-"):
        sys.stderr.write(f"superbased-sdk: unknown command {args[0]!r}; the commands: setup, " + ", ".join(verbs.FIRST_WORDS) + "\n")
        return P.EXIT_USAGE
    return run(args)


def run(argv: Sequence[str], *, env: Optional[Mapping[str, str]] = None, deps: Optional[Deps] = None, stdout: Any = None, stderr: Any = None) -> int:
    """One setup run; the exit code (sdk-api-surface.md section 17)."""
    env = dict(os.environ if env is None else env)
    deps = deps or Deps()
    secrets = Secrets()
    out = Output(secrets, json_mode="--json" in argv, stdout=stdout, stderr=stderr)
    try:
        args = parser().parse_args(list(argv))
    except _UsageError as exc:
        code = _stop(out, "usage", f"superbased-sdk setup: {exc}", P.EXIT_USAGE)
        out.finish("setup", code)
        return code
    except SystemExit as exc:  # --help
        return int(exc.code or 0)
    code = P.EXIT_UNEXPECTED
    with capture_sdk_logs(out):
        try:
            code = _Run(args, env, deps, out, secrets).go()
        except store.StoreError as exc:
            code = _stop(out, "write_failed", str(exc), P.EXIT_ENVIRONMENT)
        except KeyboardInterrupt:
            code = _stop(out, "interrupted", "stopped", P.EXIT_WAITING)
        except Exception as exc:  # noqa: BLE001 - a setup bug: exit 1, the stack on stderr only
            out.warn(traceback.format_exc(), fold=False)
            code = _stop(out, "unexpected", f"setup failed: {type(exc).__name__}: {exc}", P.EXIT_UNEXPECTED)
        finally:
            out.finish("setup", code)
    return code


def _stop(out: Output, code: str, message: str, exit_code: int) -> int:
    """Say why the run ends and end it with an ``error`` event."""
    if message:
        out.say(message)
    out.event("error", code=code, message=message, exit=exit_code)
    return exit_code


def machine_name() -> str:
    """The host name: control and bidi characters removed, trimmed, at
    most 64 characters (the connect flow's rule)."""
    raw = socket.gethostname() or "unknown"
    clean = "".join(c for c in raw if unicodedata.category(c) not in ("Cc", "Cf"))
    return clean.strip()[:64] or "unknown"


def _arch() -> str:
    return re.sub(r"[^a-z0-9_]", "", (_platform.machine() or "").lower())[:16] or "unknown"


def _os() -> str:
    return re.sub(r"[^a-z0-9_]", "", sys.platform.lower())[:16] or "unknown"


class _Stop(Exception):
    """An early end of the run: the error event's code, message and exit."""

    def __init__(self, code: str, message: str, exit_code: int) -> None:
        super().__init__(code)
        self.code = code
        self.message = message
        self.exit_code = exit_code


class _Run:
    def __init__(self, args: argparse.Namespace, env: Dict[str, str], deps: Deps, out: Output, secrets: Secrets) -> None:
        self.a = args
        self.env = env
        self.d = deps
        self.out = out
        self.secrets = secrets
        self.root = os.path.abspath(args.dir or os.getcwd())
        self.node_url = (env.get("SUPERBASED_NODE_URL") or _destination.DEFAULT_NODE_URL).strip().rstrip("/")
        self.terminal = deps.terminal if deps.terminal is not None else (_isatty(sys.stdin) and _isatty(sys.stdout))
        if args.json:
            self.terminal = False
        self.held_path, self.held_problem = _credfile.default_path(env)
        self.held = _credfile.read(self.held_path, env=env) if self.held_path else _credfile.Record()
        self.dashboard = ""

    def go(self) -> int:
        try:
            return self._go()
        except _Stop as stop:
            return _stop(self.out, stop.code, stop.message, stop.exit_code)

    def _go(self) -> int:
        a = self.a
        if a.dry_run and (a.status or a.forget):
            raise _Stop("usage", "--dry-run goes with a setup run, not --forget or --status", P.EXIT_USAGE)
        if a.org_url:
            self.org_url()
        if a.status:
            return self.status()
        if a.forget:
            return self.forget()
        if a.replace and a.flag == P.LOCAL:
            raise _Stop("usage", "--replace gets a new SDK key; it goes with --online or --both, not --local", P.EXIT_USAGE)
        phases = P.phases(a.key_only)
        project = _config.find_project(self.root, home=_config._user_home())
        svc, svc_source = _config.service_name_ladder(None, self.env, project)
        project_name = _config.normalize_service_name(svc) or _config.DEFAULT_SERVICE_NAME

        det: Optional[detect.Detection] = None
        if P.DETECT in phases:
            det = detect.detect(detect.gather(self.root, self.d.runner, self.d.which), _version())
            self.check_language(det)
            libs = ", ".join(det.targets) or "none found (one added later is traced on its first import)"
            self.out.say(f"Python project ({det.package_manager}). Model libraries: {libs}.")
            self.out.event(
                "detect",
                language=det.language,
                package_manager=det.package_manager,
                targets=list(det.targets),
                extras=list(det.extras),
                entries=list(det.entries),
                service_name=svc,
                service_name_source=svc_source,
            )
        self.out.say(f"Service name: {svc} (from the {_SOURCE_WORDS.get(svc_source, svc_source)}).")

        choice, dest, answered = self.destination()
        if a.replace and choice.device_flow and self.held.state == _credfile.VALID and self.held.key_id:
            # CV2-8: --replace revokes the key kept here once the new one is made.
            self.out.warn(
                f"--replace: the SDK key {self.held.key_id} kept here is revoked once the new key is made; "
                "an app still using it stops sending."
            )
            self.out.event("replace", revokes_key_id=self.held.key_id, dry_run=bool(a.dry_run))

        if P.INSTALL in phases and det is not None:
            self.install(det)

        if a.dry_run:
            # --dry-run stops here: no key, no enable, no hello (nothing is sent).
            if choice.device_flow:
                self.out.say("Would get an SDK key with one browser approval.")
            if choice.enable:
                self.out.say("Would turn AI Apps on on this computer (it asks first).")
            self.out.say("Would send one hello trace and print its link.")
            if P.NEXT_STEPS in phases and det is not None:
                self.next_steps(det)
            self.out.event("done", dry_run=True, destination=dest, trace_url="", exit=P.EXIT_DONE)
            return P.EXIT_DONE

        if choice.enable:
            self.enable()
        if choice.device_flow:
            self.device_flow(dest, project_name)

        hello_dest = dest
        if dest == P.BOTH and not answered:
            hello_dest = P.ONLINE  # no machine here yet: the hello checks the online copy
        code, links = self.hello(hello_dest, svc)

        if P.NEXT_STEPS in phases and det is not None:
            self.next_steps(det)
        else:
            self.out.say("Your app's SDK reads this setup by itself: no environment variable is needed.")
        trace_url = links.get(P.ONLINE) or links.get(P.LOCAL) or ""
        self.out.event("done", trace_url=trace_url, trace_urls=links, exit=code)
        return code

    # --- self-hosted (ruling R3) ---------------------------------------------------------

    def org_url(self) -> None:
        from urllib.parse import urlsplit

        try:
            host = (urlsplit(self.a.org_url).hostname or "").lower()
        except ValueError:
            host = ""
        if host == "superbased.app" or host.endswith(".superbased.app"):
            self.out.say("--org-url is not needed for a hosted organization: you choose the dashboard on the approval page.")
            return
        raise _Stop(
            "self_hosted",
            "This organization is self-hosted: setup gets SDK keys for hosted organizations only. Use an admin-issued key "
            "in SUPERBASED_API_KEY (with SUPERBASED_ORG_URL), or sign Observer in on a machine that runs it; "
            f"see {KEYS_DOCS_URL}",
            P.EXIT_ENVIRONMENT,
        )

    # --- phase 1 ------------------------------------------------------------------------------

    def check_language(self, det: detect.Detection) -> None:
        if det.language == detect.PYTHON:
            return
        msg = {
            detect.NODE: "This is a Node project: run `npx @superbased/sdk setup` here instead.",
            detect.GO: "This is a Go project: run `uvx superbased-sdk setup --key-only` to get the SDK key the Go SDK reads.",
            detect.JAVA: "This is a Java project: run `uvx superbased-sdk setup --key-only` to get the SDK key the Java SDK reads.",
        }.get(
            det.language,
            "No Python project found here (no pyproject.toml, requirements.txt or .py file). Run setup in the project folder, "
            "or with --key-only for another language.",
        )
        self.out.event("detect", language=det.language or None)
        raise _Stop("no_supported_language", msg, P.EXIT_ENVIRONMENT)

    # --- phase 2 ------------------------------------------------------------------------------

    def destination(self) -> Tuple[P.Choice, str, bool]:
        body: Optional[Dict[str, Any]] = None
        if _config.env_flag(self.env, ("SUPERBASED_DISCOVER",), True):
            body, _err = _destination.discover(self.node_url, self.d.http)
        answered = body is not None
        raw_local = (body or {}).get("local")
        local_info: Dict[str, Any] = raw_local if isinstance(raw_local, dict) else {}
        facts = P.Facts(
            flag=self.a.flag,
            answered=answered,
            signed_in=bool((body or {}).get("signed_in")),
            apps_on=bool(local_info.get("enabled") is True),
            on_path=bool(self.d.which("observer")),
            held=P.held(self.held.state, self.held.usable, self.held.expired()),
            replace=self.a.replace,
            terminal=self.terminal,
        )
        choice = P.choose(facts)
        if self.a.dry_run and choice.destination == P.ASK:
            choice = P.after_ask(P.read_answer(P.ASK, ""))  # --dry-run asks nothing: the default answer
        elif self.a.dry_run and choice.destination == P.ASK_ONLINE:
            choice = P.after_ask_online(P.read_answer(P.ASK_ONLINE, ""))
        elif choice.destination == P.ASK:
            raw = self.d.ask("AI Apps is on here. Send traces to this computer only, or also to your online dashboard? [local/both] (local): ")
            choice = P.after_ask(P.read_answer(P.ASK, raw))
        elif choice.destination == P.ASK_ONLINE:
            raw = self.d.ask("Observer is installed but not running. Set up your online dashboard instead? [y/N] ")
            choice = P.after_ask_online(P.read_answer(P.ASK_ONLINE, raw))
        if self.held.state == _credfile.REFUSED:
            self.out.warn(self.held.error)
        if choice.stop:
            msg = P.stop_message(choice.stop, windows=os.name == "nt")
            self.out.event("destination", row=choice.row, stop=choice.stop)
            raise _Stop(choice.stop, msg, choice.exit_code)
        dest = choice.destination
        if dest in (P.HELD, P.HELD_OR_ONLINE):
            dest = self.held.destination if self.held.state == _credfile.VALID and self.held.destination else P.ONLINE
        for note in choice.notes:
            self.out.say(P.MESSAGES[note])
        self.out.say(f"Destination: {_DEST_WORDS[dest]}.")
        if dest in (P.ONLINE, P.BOTH) and (self.env.get("SUPERBASED_API_KEY") or "").strip() and not choice.machine_key:
            self.out.say("Note: SUPERBASED_API_KEY is set in this shell; an app started from it uses that key, not the one setup stores.")
        self.out.event(
            "destination",
            destination=dest,
            row=choice.row,
            device_flow=choice.device_flow,
            enable=choice.enable,
            notes=list(choice.notes),
        )
        return choice, dest, answered

    # --- phase 3 ------------------------------------------------------------------------------

    def install(self, det: detect.Detection) -> None:
        cmd = list(det.install)
        shown = shlex.join(cmd)
        if self.a.no_install or self.a.dry_run:
            self.out.say(f"Install (not run, {'--dry-run' if self.a.dry_run else '--no-install'}): {shown}")
            self.out.event("install", command=cmd, ran=False)
            return
        if det.tool_missing:
            self.out.event("install", command=cmd, ran=False)
            raise _Stop("package_manager_missing", f"This project uses {det.tool_missing}, which is not on PATH. Install it, or run: {shown}", P.EXIT_ENVIRONMENT)
        self.out.say(f"Installing: {shown}")
        code, tail = (self.d.install or _install)(cmd, self.root)
        if code != 0:
            for line in tail.splitlines()[-15:]:
                self.out.say("  " + line)
            self.out.event("install", command=cmd, ran=True, ok=False)
            raise _Stop("install_failed", f"The install failed (exit {code}). Run it yourself and then setup again: {shown}", P.EXIT_ENVIRONMENT)
        self.out.event("install", command=cmd, ran=True, ok=True)

    # --- phase 4, local (3.7) -------------------------------------------------------------------

    def enable(self) -> None:
        st = local.status(self.d.http, self.node_url)
        if not st.answered:
            raise _Stop("observer_not_answering", "This computer's Observer did not answer its AI Apps status; is it a current version?", P.EXIT_ENVIRONMENT)
        if st.on:
            self.reread_machine()  # turned on since the destination phase read it off
            return
        if self.terminal:
            if st.consent:
                self.out.say(st.consent)
            raw = self.d.ask("Turn on AI Apps on this computer? [y/N] ")
            if raw.strip().lower() not in ("y", "yes"):
                self.out.event("enable", state="declined")
                raise _Stop("declined", P.MESSAGES["enable_declined"], P.EXIT_WAITING)
            r = local.enable(self.d.http, self.node_url, st.token)
            if not r.ok:
                self.out.event("enable", state="failed")
                raise _Stop("enable_failed", f"AI Apps could not be turned on: {r.message}" + (f" {r.fix}" if r.fix else ""), P.EXIT_ENVIRONMENT)
            self.turned_on("terminal")
            return
        url = local.page_url(self.node_url)
        opened = (not self.a.no_browser) and self.d.open_browser(url)
        if not opened:
            self.out.event("enable", state="waiting", url=url)
            raise _Stop(
                "waiting_for_enable",
                f"Turn on AI Apps on this computer: open {url} and click Turn on (or run `observer apps on`). Then run setup again.",
                P.EXIT_WAITING,
            )
        self.out.say(f"Opened {url}: click Turn on there to let this computer receive traces. Waiting for it...")
        self.out.event("enable", state="opened", url=url)
        deadline = self.d.clock.monotonic() + self.d.enable_poll_for
        while self.d.clock.monotonic() < deadline:
            self.d.clock.sleep(local.POLL_EVERY)
            if local.status(self.d.http, self.node_url).on:
                self.turned_on("dashboard")
                return
        raise _Stop("waiting_for_enable", "AI Apps is still off. Turn it on (the page above, or `observer apps on`) and run setup again.", P.EXIT_WAITING)

    def turned_on(self, by: str) -> None:
        """AI Apps is now on: say so, and read the machine again."""
        self.reread_machine()
        self.out.say("AI Apps is on.")
        self.out.event("enable", state="on", by=by)

    def reread_machine(self) -> None:
        """Drop the discovery answer the destination phase read: it said AI
        Apps was off, and the SDK keeps an answer for the whole process. The
        hello's init then reads the machine again and reports its state after
        the enable, not before it (AA-14: a stale "observability is off"
        after a successful enable)."""
        _destination.reset_cache()

    # --- phase 4, online (3.6) ------------------------------------------------------------------

    def device_flow(self, dest: str, project_name: str) -> None:
        base, problem = cloud.cloud_base(self.env, self.a.cloud_url)
        if problem:
            raise _Stop("cloud_url", f"The cloud address is not usable: {problem}", P.EXIT_ENVIRONMENT)
        if not self.held_path:
            raise _Stop("no_credential_path", self.held_problem or "there is no place for the SDK key on this computer", P.EXIT_ENVIRONMENT)
        secret, rhash = cloud.redeem_pair()
        self.secrets.add(secret)
        body = {
            "purpose": cloud.PURPOSE,
            "client": cloud.CLIENT,
            "client_version": _version(),
            "project_name": project_name,
            "machine_name": machine_name(),
            "os": _os(),
            "arch": _arch(),
            "target_hint": self.a.team or "",
            "redeem_hash": rhash,
        }
        created, st, resp = cloud.create(self.d.http, base, body)
        if created is None:
            msg = cloud.server_message(resp) if resp.status else P.MESSAGES.get(st.message, "")
            raise _Stop(cloud._code(resp, "code") or st.message or "create_failed", f"Could not start the sign-in at {base}: {msg}", st.exit_code)
        self.secrets.add(created.device_code)
        self.out.say(f"Approve in your browser: {created.approve_url}  (code {created.user_code})")
        self.out.say(f"Sign in or sign up, check that the page shows code {created.user_code}, and click Approve. {KEY_SENTENCE}")
        self.out.event("approve", approve_url=created.approve_url, user_code=created.user_code, verify_url=created.verify_url, expires_in=created.expires_in)
        if not self.a.no_browser and self.d.open_browser(created.approve_url):
            self.out.say("Opened your browser.")

        deadline = self.d.clock.monotonic() + created.expires_in
        interval = max(1.0, created.interval)
        said_ready = False
        while True:
            if self.d.clock.monotonic() >= deadline:
                raise _Stop("expired", P.MESSAGES["expired"], P.EXIT_WAITING)
            self.d.clock.sleep(interval)
            pr = cloud.poll_once(self.d.http, base, created)
            if pr.response is not None and isinstance(pr.response.body, dict):
                interval = max(1.0, cloud._num(pr.response.body.get("interval"), interval))
            if pr.step.action == P.REDEEM:
                break
            if pr.step.action == P.STOP:
                body_now = pr.response.body if pr.response is not None and isinstance(pr.response.body, dict) else {}
                state = str(body_now.get("status") or "")
                code = state if state in ("declined", "expired") else (cloud._code(pr.response, "code") if pr.response is not None else "")
                raise _Stop(code or pr.step.message or "stopped", P.MESSAGES.get(pr.step.message, ""), pr.step.exit_code)
            if pr.step.action == P.WAIT and pr.response is not None:
                self.d.clock.sleep(cloud.retry_after(pr.response, interval))
            if pr.step.message == "approved_not_ready" and not said_ready:
                said_ready = True
                self.out.say(P.MESSAGES["approved_not_ready"])
                self.out.event("approve", state="approved_not_ready")

        self.secrets.add(pr.grant)
        target = pr.target
        problem = _destination.gateway_problem(target.server_url)
        if problem:
            raise _Stop("bad_server_url", f"The cloud named an organization address setup cannot use ({problem}).", P.EXIT_ENVIRONMENT)
        self.out.say(f"Approved for {target.display_name or target.slug or target.server_url}.")
        self.out.event("approve", state="approved", dashboard=target.slug, kind=target.kind)

        replaces = self.held.key_id if self.a.replace and self.held.state == _credfile.VALID else ""
        # The key is bound to the app setup found (contract 2.1).
        rr = cloud.redeem_once(self.d.http, target.server_url, pr.grant, secret, body["machine_name"], replaces, service=project_name)
        if rr.step.action == P.WAIT:  # a 429 (or no answer) is retried once, after Retry-After
            self.d.clock.sleep(cloud.retry_after(rr.response, 2.0) if rr.response is not None else 2.0)
            rr = cloud.redeem_once(self.d.http, target.server_url, pr.grant, secret, body["machine_name"], replaces, service=project_name)
            if rr.step.action == P.WAIT:
                raise _Stop("rate_limited", "The organization is busy (rate limited); run setup again in a minute. No SDK key was stored.", P.EXIT_ENVIRONMENT)
        if rr.minted is None:
            self.redeem_refused(rr)
        minted = rr.minted
        assert minted is not None
        self.secrets.add(minted.key)
        problem = _destination.gateway_problem(minted.gateway_url)
        if problem:
            raise _Stop("bad_gateway_url", f"The organization answered a gateway address setup cannot use ({problem}); no key was stored.", P.EXIT_ENVIRONMENT)
        dashboard = minted.dashboard_url if minted.dashboard_url and not _credfile.dashboard_problem(minted.dashboard_url) else ""
        rec = store.write(
            self.held_path,
            store.lines(minted.key, minted.gateway_url, dest, dashboard, minted.expires_at, seam_lines_for(minted)),
        )
        self.held = rec
        self.dashboard = dashboard
        expiry = f" It expires {minted.expires_at};" if minted.expires_at else ""
        self.out.say(
            f"Stored the SDK key for this user in {self.held_path} (it is never printed).{expiry} "
            "revoke it on the dashboard, or with setup --forget."
        )
        # CV2-8: what the key may do.
        if minted.scopes:
            self.out.say(f"Its scopes: {', '.join(minted.scopes)} ({'; '.join(_SCOPE_WORDS.get(x, x) for x in minted.scopes)}).")
        if minted.replaced:
            self.out.say("Revoked the key it replaces.")
        self.out.event(
            "credential",
            written=True,
            path=self.held_path,
            key_id=minted.key_id,
            scopes=list(minted.scopes),
            replaced=minted.replaced,
            gateway_url=minted.gateway_url,
            dashboard_url=dashboard,
            expires_at=minted.expires_at,
            destination=dest,
        )
        if minted.plan_refusal:
            refusal = minted.plan_refusal
            raw_quota = refusal.get("quota")
            quota: Dict[str, Any] = raw_quota if isinstance(raw_quota, dict) else {}
            lines = hello.refusal_lines(
                str(refusal.get("error") or ""),
                str(refusal.get("message") or ""),
                str(refusal.get("upgrade_url") or ""),
                str(quota.get("resets_at") or ""),
            )
            raise _Stop(str(refusal.get("error") or "plan_refusal"), "\n".join(lines), P.EXIT_REFUSED)

    def redeem_refused(self, rr: cloud.RedeemResult) -> None:
        resp = rr.response
        body = resp.body if resp is not None and isinstance(resp.body, dict) else {}
        code = str(body.get("error") or "")
        message = str(body.get("message") or "").strip()
        if code == "plan_required":
            lines = hello.refusal_lines(code, message, str(body.get("upgrade_url") or ""))
        else:
            lines = [message or P.MESSAGES.get(rr.step.message) or (cloud.server_message(resp) if resp is not None else "no answer")]
        lines.append("No SDK key was stored.")
        raise _Stop(code or rr.step.message or "redeem_failed", "\n".join(lines), rr.step.exit_code)

    # --- phase 5 (3.8) ----------------------------------------------------------------------------

    def hello(self, dest: str, svc: str) -> Tuple[int, Dict[str, str]]:
        sent = hello.send(dest, svc, self.env, machine_warnings=P.machine_warnings_shown(dest))
        links: Dict[str, str] = {}
        try:
            self.out.event("hello", trace_id=sent.trace_id, service_name=svc, destination=dest)
            for w in sent.warnings:
                self.out.warn(w)
            if sent.refusal:
                raise _Stop(sent.refusal_code or "plan_refusal", "\n".join(sent.refusal), P.EXIT_REFUSED)
            if sent.unauthorized:
                raise _Stop("unauthorized", "The organization did not accept the SDK key. Run setup --online --replace to get a new one.", P.EXIT_REFUSED)
            plan = sent.plan
            if plan is None or not plan.exporters:
                raise _Stop("hello_failed", "Nothing could be sent: " + (plan.degraded if plan is not None and plan.degraded else "no destination"), P.EXIT_ENVIRONMENT)
            self.out.say(f"Sent a hello trace ({sent.trace_id}); checking it arrived...")
            sides = hello.wait_for_arrival(
                self.d.http, plan, sent.trace_id, sleep=self.d.clock.sleep, monotonic=self.d.clock.monotonic, wait=self.d.arrival_wait
            )
            bases = {P.LOCAL: plan.node_url, P.ONLINE: self.dashboard or plan.dashboard_url}
            code = P.EXIT_DONE
            for name, state in sides.items():
                url = hello.link(name, bases.get(name, ""), sent.trace_id, svc)
                if url:
                    links[name] = url
                where = "this computer" if name == P.LOCAL else "your online dashboard"
                if state == "yes":
                    self.out.say(f"Your first trace ({where}): {url}" if url else f"Your first trace arrived on {where} (trace {sent.trace_id}).")
                elif state == "unauthorized":
                    raise _Stop("unauthorized", "The organization did not accept the SDK key. Run setup --online --replace to get a new one.", P.EXIT_REFUSED)
                else:
                    self.out.say(f"Sent, not seen yet on {where}: {url or sent.trace_id}")
                    code = P.EXIT_NOT_SEEN
            self.out.event("hello", state="arrival", sides=sides, trace_urls=links)
            return code, links
        finally:
            hello.stop_sdk()

    # --- phase 6 ----------------------------------------------------------------------------------

    def next_steps(self, det: detect.Detection) -> None:
        where = det.entries[0] if det.entries else "the module that starts your app"
        self.out.say("")
        self.out.say(f"Next: add this line near the top of {where}:")
        self.out.say(f"    {INIT_LINE}")
        self.out.say("Then run the app once: on a terminal it prints a link to its own first trace.")
        more = [
            "wrap the request handler with @superbased_sdk.observe(kind=superbased_sdk.AGENT)",
            "set the end user with superbased_sdk.propagate_attributes(user=<an opaque id>)",
        ]
        if "openai-agents" in det.named_only:
            more.append(
                "to trace OpenAI Agents SDK runs, call superbased_sdk.init(instrument=[\"openai\", \"openai-agents\"]) "
                "and install superbased-sdk[openai-agents] (this stops the Agents SDK uploading its own traces to OpenAI)"
            )
        self.out.say("Later, to make it richer: " + "; ".join(more) + f". Docs: {DOCS_URL}")
        self.out.event("next", init_line=INIT_LINE, where=where, more=more, docs=DOCS_URL)

    # --- --status and --forget ----------------------------------------------------------------------

    def status(self) -> int:
        rec = self.held
        if rec.state == _credfile.VALID:
            exp = f", expires {rec.expires_at}" if rec.expires_at else ""
            self.out.say(f"SDK key file: {rec.path} (key {rec.key_id} for {rec.gateway_url or 'no address'}, destination {rec.destination or 'not set'}{exp})")
            warn = _credfile.expiry_warning(rec)
            if warn:
                self.out.say(warn)
        elif rec.state == _credfile.REFUSED:
            self.out.say(f"SDK key file: {rec.error}")
        else:
            self.out.say(f"SDK key file: none ({self.held_path or self.held_problem})")
        body: Optional[Dict[str, Any]] = None
        if _config.env_flag(self.env, ("SUPERBASED_DISCOVER",), True):
            body, _err = _destination.discover(self.node_url, self.d.http)
        machine: Dict[str, Any] = {"answered": body is not None, "node_url": self.node_url}
        if body is not None:
            raw_info = body.get("local")
            info: Dict[str, Any] = raw_info if isinstance(raw_info, dict) else {}
            machine.update(signed_in=bool(body.get("signed_in")), apps_on=info.get("enabled") is True)
            self.out.say(
                f"This computer: Observer at {self.node_url}, AI Apps {'on' if machine['apps_on'] else 'off'}, "
                f"{'signed in' if machine['signed_in'] else 'not signed in'}."
            )
        else:
            self.out.say(f"This computer: no Observer answering at {self.node_url}.")
        s = _config.Settings.resolve(self.env)
        p = _destination.resolve(s, self.env, fetch=self.d.http)
        self.out.say(f"Apps started here send to: {p.destination} (from {p.source}); credential: {p.credential_source or 'none'}.")
        for w in p.warnings:
            self.out.say("  " + w)
        if p.degraded:
            self.out.say("  " + p.degraded)
        file_facts: Dict[str, Any] = dict(p.sdk_file) if p.sdk_file else {"path": self.held_path, "state": "absent", "reason": ""}
        file_facts.update(key_id=rec.key_id, expires_at=rec.expires_at, destination=rec.destination)
        self.out.event(
            "status",
            sdk_file=file_facts,
            machine=machine,
            destination=p.destination,
            destination_source=p.source,
            credential_source=p.credential_source,
            warnings=list(p.warnings),
        )
        self.out.event("done", trace_url="", exit=P.EXIT_DONE)
        return P.EXIT_DONE

    def forget(self) -> int:
        rec = self.held
        if rec.state == _credfile.ABSENT:
            self.out.say(f"No SDK key file at {self.held_path}; nothing to forget.")
            self.out.event("forget", removed=False, revoked=False)
            self.out.event("done", trace_url="", exit=P.EXIT_DONE)
            return P.EXIT_DONE
        revoked = False
        if rec.usable:
            self.secrets.add(rec.key)
            ok, resp = cloud.revoke(self.d.http, rec.gateway_url, rec.key)
            revoked = ok
            if ok:
                note = f"Revoked SDK key {rec.key_id}."
            elif resp.status == 401:
                note = f"SDK key {rec.key_id} was already revoked or is not valid."
            else:
                note = (
                    f"Could not revoke SDK key {rec.key_id} ({cloud.server_message(resp)}); it stays valid until "
                    f"{rec.expires_at or 'it expires'}: revoke it on the dashboard."
                )
        else:
            note = "The key in the file could not be used, so it was not revoked; revoke it on the dashboard if it is still listed."
        removed = store.remove(rec.path)
        self.out.say(note)
        self.out.say(f"Removed {rec.path}." if removed else f"{rec.path} was already gone.")
        self.out.event("forget", key_id=rec.key_id or None, revoked=revoked, removed=removed)
        self.out.event("done", trace_url="", exit=P.EXIT_DONE)
        return P.EXIT_DONE


_SOURCE_WORDS = {
    _config.NAME_ARGUMENT: "argument",
    _config.NAME_ENV: "environment",
    _config.NAME_MANIFEST: "project's pyproject.toml",
    _config.NAME_ENTRY_DIR: "project folder's name",
    _config.NAME_DEFAULT: "default; set SUPERBASED_SERVICE_NAME to name it",
}

_SCOPE_WORDS = {
    "admit": "admit: ask the org's admission policy",
    "sdk:read": "sdk:read: read traces, costs, prompts, budgets",
    "sdk:write": "sdk:write: write scores and runs",
    "sdk:eval": "sdk:eval: datasets and experiments",
}

_DEST_WORDS = {
    P.LOCAL: "this computer only",
    P.ONLINE: "your online dashboard",
    P.BOTH: "this computer and your online dashboard",
}


def _isatty(stream: Any) -> bool:
    try:
        return bool(stream is not None and stream.isatty())
    except Exception:  # noqa: BLE001
        return False


def _install(cmd: Sequence[str], cwd: str) -> Tuple[int, str]:
    """Run the install with the project's own tool. A ``VIRTUAL_ENV`` that
    is setup's own (``uvx``) is not handed on; the child gets no secret
    (the key is never in this process's environment or argv)."""
    env = dict(os.environ)
    venv = env.get("VIRTUAL_ENV", "")
    if venv and os.path.abspath(venv) == os.path.abspath(sys.prefix):
        env.pop("VIRTUAL_ENV", None)
    try:
        r = subprocess.run(list(cmd), cwd=cwd, env=env, capture_output=True, text=True, timeout=900, check=False)
    except (OSError, subprocess.SubprocessError) as exc:
        return 127, f"{type(exc).__name__}: {exc}"
    return r.returncode, (r.stdout or "") + (r.stderr or "")


def seam_lines_for(minted: cloud.Minted) -> List[str]:
    """The AI Apps seam lines for a minted key (contract 2.1, 2.2, 2.7):
    with the organization's policy key, the org id and the bound app in the
    authenticated answer, its pin, the org id, the service and environment
    id the key is bound to, and admission_route=in-sdk; without any of them,
    none, so the file reads as it always did (an online destination already
    means the org check)."""
    from .. import _seam

    pin = _seam.pin_for(minted.org_policy_public_key)
    if not pin or not minted.org_id or not minted.service:
        return []
    return _credfile.seam_lines(_seam.IN_SDK, pin, minted.org_id, minted.service, minted.environment_id)
