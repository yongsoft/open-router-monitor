#!/usr/bin/env python3
from __future__ import annotations

import argparse
import getpass
import hashlib
import json
import os
import pathlib
import plistlib
import random
import re
import shutil
import socket
import ssl
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import settings
from scripts.update_oui import DEFAULT_URL, update_oui

SUPPORTED_HARDWARE = {
    "RA80": {
        "name": "Xiaomi AX3000",
        "model": "xiaomi.router.ra80",
        "notes": "Qualcomm IPQ5000 + QCN6102, dual-band Wi-Fi 6, tested with stock firmware 1.0.58 and 1.0.61",
    },
    "RA80V2": {
        "name": "Xiaomi AX3000 (RA80V2)",
        "model": "xiaomi.router.ra80",
        "notes": "RA80 V2 variant; hardware peripherals may differ by batch",
    },
}
IGNORED_LOCAL_IP_HINTS = ("127.", "169.254.")


class XiaomiError(RuntimeError):
    pass


def _ssl_context() -> ssl.SSLContext:
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    return ctx


def http_request(
    host: str,
    path: str,
    scheme: str = "http",
    method: str = "GET",
    body: bytes | None = None,
    headers: dict[str, str] | None = None,
    timeout: int = 10,
) -> tuple[int, str]:
    url = f"{scheme}://{host}{path}"
    req_headers = {"User-Agent": "RouterMonitor/1.0"}
    if headers:
        req_headers.update(headers)
    request = urllib.request.Request(url, data=body, method=method, headers=req_headers)
    handlers: list[Any] = []
    if scheme == "https":
        handlers.append(urllib.request.HTTPSHandler(context=_ssl_context()))
    opener = urllib.request.build_opener(*handlers)
    try:
        with opener.open(request, timeout=timeout) as response:
            return response.status, response.read().decode("utf-8", "ignore")
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode("utf-8", "ignore")
    except Exception as exc:
        raise XiaomiError(f"Request to {url} failed: {exc}") from exc


def xiaomi_login(host: str, username: str, password: str) -> dict[str, Any]:
    last_error: Exception | None = None
    for scheme in ("http", "https"):
        try:
            _, page = http_request(host, "/cgi-bin/luci/web", scheme=scheme)
            device_match = re.search(r"var deviceId = '([^']+)'", page)
            key_match = re.search(r"key: '([^']+)'", page)
            if not device_match or not key_match:
                raise XiaomiError(
                    "Could not parse router login page. Make sure the router web UI is initialized."
                )
            device_id = device_match.group(1)
            nonce_key = key_match.group(1)
            _, info_text = http_request(host, "/cgi-bin/luci/api/xqsystem/init_info", scheme=scheme)
            info = json.loads(info_text)
            if not isinstance(info, dict) or info.get("code", 0) != 0:
                raise XiaomiError(f"Unexpected init_info response: {info_text[:200]}")
            encrypt_mode = int(info.get("newEncryptMode", 0) or 0)
            hash_name = "sha256" if encrypt_mode else "sha1"

            def xqhash(value: bytes) -> str:
                return hashlib.new(hash_name, value).hexdigest()

            account = xqhash((password + nonce_key).encode("utf-8"))
            nonce = f"0_{device_id}_{int(time.time())}_{random.randint(1000, 10000)}"
            digest = xqhash((nonce + account).encode("utf-8"))
            body = urllib.parse.urlencode(
                {
                    "username": username,
                    "password": digest,
                    "logtype": "2",
                    "nonce": nonce,
                }
            ).encode("utf-8")
            _, login_text = http_request(
                host,
                "/cgi-bin/luci/api/xqsystem/login",
                scheme=scheme,
                method="POST",
                body=body,
                headers={"Content-Type": "application/x-www-form-urlencoded"},
            )
            try:
                result = json.loads(login_text)
            except Exception as exc:
                raise XiaomiError(f"Invalid login response: {login_text[:200]}") from exc
            if result.get("code") != 0 or not result.get("token"):
                code = result.get("code")
                if code == 1582:
                    raise XiaomiError("WEB password is not correct (error 1582).")
                raise XiaomiError(f"Router login failed: {result}")
            return {"scheme": scheme, "stok": result["token"], "info": info, "device_id": device_id}
        except XiaomiError as exc:
            last_error = exc
            if "WEB password is not correct" in str(exc):
                raise
            continue
    raise last_error or XiaomiError("Could not connect to router web API")


def check_supported(info: dict[str, Any]) -> tuple[bool, dict[str, Any] | None, str]:
    hardware = str(info.get("hardware") or "").upper()
    model = str(info.get("model") or "")
    for key, meta in SUPPORTED_HARDWARE.items():
        if hardware == key or hardware.startswith(key):
            return True, {"hardware": hardware, **meta}, ""
        if model == meta["model"]:
            return True, {"hardware": hardware or key, **meta}, ""
    return False, None, hardware or model or "unknown"


def print_device_info(info: dict[str, Any], login: dict[str, Any]) -> None:
    print("")
    print("Xiaomi router information")
    print("-" * 52)
    print(f"  Display name : {info.get('displayName') or 'unknown'}")
    print(f"  Hardware     : {info.get('hardware') or 'unknown'}")
    print(f"  Model        : {info.get('model') or 'unknown'}")
    print(f"  Firmware     : {info.get('romversion') or 'unknown'}")
    print(f"  Region       : {info.get('countrycode') or 'unknown'}")
    print(f"  Serial ID    : {info.get('id') or 'unknown'}")
    print(f"  Router name  : {info.get('routername') or 'unknown'}")
    print(f"  Login        : OK ({login.get('scheme')})")
    print("")


def detect_local_ip(router_host: str) -> str | None:
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.connect((router_host, 9))
        ip = sock.getsockname()[0]
        sock.close()
        if ip and not ip.startswith(IGNORED_LOCAL_IP_HINTS):
            return ip
    except OSError:
        pass
    return None


def port_open(host: str, port: int, timeout: float = 2.5) -> bool:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


def ensure_ssh_key(secrets_dir: Path) -> Path:
    secrets_dir.mkdir(parents=True, exist_ok=True)
    key_path = secrets_dir / "router_monitor_rsa"
    if not key_path.exists():
        print(f"Generating SSH key: {key_path}")
        subprocess.run(
            [
                "ssh-keygen", "-q", "-t", "rsa", "-b", "2048", "-N", "",
                "-C", "RouterMonitor", "-f", str(key_path),
            ],
            check=True,
        )
        os.chmod(key_path, 0o600)
        os.chmod(secrets_dir, 0o700)
    return key_path


def require_paramiko() -> Any:
    try:
        import paramiko
        return paramiko
    except ImportError as exc:
        raise SystemExit(
            "The initialization script needs 'paramiko'. Install dependencies first:\n"
            "  python3 -m venv .venv && .venv/bin/pip install -r requirements.txt"
        ) from exc


def ssh_connect(host: str, port: int, user: str, key_path: Path, password: str | None) -> Any:
    paramiko = require_paramiko()
    client = paramiko.SSHClient()
    client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    errors: list[str] = []
    common: dict[str, Any] = {
        "hostname": host, "port": port, "username": user,
        "look_for_keys": False, "allow_agent": False, "timeout": 8,
        "disabled_algorithms": {"pubkeys": ["rsa-sha2-512", "rsa-sha2-256"]},
    }
    if key_path.exists():
        try:
            pkey = paramiko.RSAKey.from_private_key_file(str(key_path))
            client.connect(pkey=pkey, **common)
            return client
        except Exception as exc:
            errors.append(f"key auth: {exc}")
    if password is not None:
        try:
            client.connect(password=password, **common)
            return client
        except Exception as exc:
            errors.append(f"password auth: {exc}")
    raise XiaomiError("SSH login failed: " + "; ".join(errors))


def run_remote(client: Any, command: str, timeout: int = 30) -> tuple[int, str, str]:
    stdin, stdout, stderr = client.exec_command(command, timeout=timeout)
    out = stdout.read().decode("utf-8", "ignore")
    err = stderr.read().decode("utf-8", "ignore")
    code = stdout.channel.recv_exit_status()
    return code, out, err


def upload_file(client: Any, remote_path: str, content: bytes, mode: str = "0644") -> None:
    parent = str(pathlib.PurePosixPath(remote_path).parent)
    code, _, err = run_remote(client, f"mkdir -p '{parent}'")
    if code != 0:
        raise XiaomiError(f"Cannot create {parent}: {err.strip()}")
    command = f"cat > '{remote_path}' && chmod {mode} '{remote_path}'"
    stdin, stdout, stderr = client.exec_command(command, timeout=30)
    stdin.write(content)
    stdin.flush()
    stdin.channel.shutdown_write()
    err = stderr.read().decode("utf-8", "ignore")
    code = stdout.channel.recv_exit_status()
    if code != 0:
        raise XiaomiError(f"Cannot upload {remote_path}: {err.strip()}")


def maybe_enable_ssh_with_xmir(host: str, password: str, xmir_dir: str | None) -> bool:
    if not xmir_dir:
        return False
    path = Path(xmir_dir).expanduser().resolve()
    if not (path / "connect.py").exists():
        print(f"xmir-patcher not found at {path}")
        return False
    py = path / ".venv" / "bin" / "python"
    if not py.exists():
        py = Path(sys.executable)
    print(f"Enabling root SSH using xmir-patcher at {path} ...")
    subprocess.run([str(py), "gateway.py", host], cwd=str(path), check=False)
    result = subprocess.run(
        [str(py), "connect.py"],
        cwd=str(path),
        input=(password + "\n").encode("utf-8"),
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        timeout=240,
    )
    output = result.stdout.decode("utf-8", "ignore")
    print(output[-1200:])
    return port_open(host, 22)


def deploy_router_files(
    client: Any,
    pubkey: str,
    install_dir: str = "/data/router-monitor",
    transport: str = "udp",
    udp_target: str | None = None,
) -> None:
    router_dir = ROOT / "router"
    required = ["agent.lua", "capture.sh", "capture_udp.lua", "flow_agent_armv7", "init.sh"]
    for name in required:
        if not (router_dir / name).exists():
            raise XiaomiError(f"Missing router support file: {router_dir / name}")
    files: list[tuple[str, bytes, str]] = [
        (f"{install_dir}/authorized_keys", (pubkey.strip() + "\n").encode("utf-8"), "0600"),
        (f"{install_dir}/agent.lua", (router_dir / "agent.lua").read_bytes(), "0644"),
        (f"{install_dir}/capture.sh", (router_dir / "capture.sh").read_bytes(), "0755"),
        (f"{install_dir}/capture_udp.lua", (router_dir / "capture_udp.lua").read_bytes(), "0644"),
        (f"{install_dir}/flow_agent_armv7", (router_dir / "flow_agent_armv7").read_bytes(), "0755"),
        (f"{install_dir}/init.sh", (router_dir / "init.sh").read_bytes(), "0755"),
    ]
    if transport == "udp" and udp_target:
        files.append((f"{install_dir}/udp_target", (udp_target.strip() + "\n").encode("utf-8"), "0644"))
    for remote_path, content, mode in files:
        upload_file(client, remote_path, content, mode)
        print(f"  uploaded {remote_path}")
    if transport != "udp":
        run_remote(client, f"rm -f {install_dir}/udp_target")
    code, out, err = run_remote(client, f"sh {install_dir}/init.sh; sleep 2; echo INIT_DONE", timeout=40)
    if code != 0:
        raise XiaomiError(f"Router initialization failed: {err.strip() or out.strip()}")
    print(f"  router init: {out.strip()}")


def write_config(
    host: str,
    http_port: int,
    transport: str = "udp",
    udp_bind_host: str = "0.0.0.0",
    udp_telemetry_port: int = 8789,
    udp_capture_port: int = 8790,
) -> Path:
    config_path = ROOT / "config.json"
    config = {
        "host": host,
        "ssh_port": 22,
        "ssh_user": "root",
        "ssh_key": "secrets/router_monitor_rsa",
        "http_host": "127.0.0.1",
        "http_port": http_port,
        "data_dir": "data",
        "transport": transport,
        "udp_bind_host": udp_bind_host,
        "udp_telemetry_port": udp_telemetry_port,
        "udp_capture_port": udp_capture_port,
    }
    config_path.write_text(json.dumps(config, indent=2) + "\n", encoding="utf-8")
    return config_path


def install_launchd(http_port: int) -> None:
    if sys.platform != "darwin":
        print(f"Run the collector manually: {sys.executable} {ROOT / 'collector.py'}")
        return
    data_dir = settings.DATA_DIR
    data_dir.mkdir(parents=True, exist_ok=True)
    label = "com.routermonitor"
    plist_path = Path.home() / "Library" / "LaunchAgents" / f"{label}.plist"
    plist_path.parent.mkdir(parents=True, exist_ok=True)
    python_bin = shutil.which("python3") or sys.executable
    payload = {
        "Label": label,
        "ProgramArguments": [python_bin, str(ROOT / "collector.py")],
        "WorkingDirectory": str(ROOT),
        "RunAtLoad": True,
        "KeepAlive": True,
        "ThrottleInterval": 5,
        "StandardOutPath": str(data_dir / "collector.log"),
        "StandardErrorPath": str(data_dir / "collector.err.log"),
        "EnvironmentVariables": {"PYTHONUNBUFFERED": "1"},
    }
    with plist_path.open("wb") as fh:
        plistlib.dump(payload, fh)
    uid = os.getuid()
    subprocess.run(["launchctl", "bootout", f"gui/{uid}/{label}"], capture_output=True)
    time.sleep(1)
    boot_error = ""
    for _ in range(3):
        result = subprocess.run(
            ["launchctl", "bootstrap", f"gui/{uid}", str(plist_path)],
            capture_output=True, text=True,
        )
        if result.returncode == 0:
            boot_error = ""
            break
        boot_error = (result.stderr or result.stdout).strip()
        time.sleep(1)
    if boot_error:
        raise SystemExit(f"Failed to install launchd service: {boot_error}")
    print(f"Installed launchd service: {plist_path}")
    for _ in range(20):
        time.sleep(0.5)
        try:
            with urllib.request.urlopen(f"http://127.0.0.1:{http_port}/api/health", timeout=2) as resp:
                if resp.status == 200:
                    print(f"Dashboard: http://127.0.0.1:{http_port}")
                    return
        except Exception:
            continue
    print(f"Collector started; open http://127.0.0.1:{http_port} in a moment.")


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Check a Xiaomi router and install RouterMonitor on it."
    )
    parser.add_argument("--host", default=None, help="Router IP address (default: 10.1.1.1)")
    parser.add_argument("--username", default="admin", help="Xiaomi router web username (default: admin)")
    parser.add_argument("--password", default=None, help="Xiaomi router web admin password")
    parser.add_argument("--root-password", default=None, help="SSH password for router root user (default: prompt, fallback 'root')")
    parser.add_argument("--http-port", type=int, default=8788)
    parser.add_argument("--transport", choices=["udp", "ssh"], default="udp", help="Router-to-Mac transport (default: udp)")
    parser.add_argument("--udp-host", default=None, help="This computer's LAN IP that the router sends UDP to (auto-detected)")
    parser.add_argument("--udp-telemetry-port", type=int, default=8789)
    parser.add_argument("--udp-capture-port", type=int, default=8790)
    parser.add_argument("--xmir-patcher", default=None, help="Optional path to xmir-patcher for enabling SSH")
    parser.add_argument("--check-only", action="store_true", help="Only verify login and device support")
    parser.add_argument("--force", action="store_true", help="Continue even if the model is not in the supported list")
    parser.add_argument("--skip-router-deploy", action="store_true", help="Skip uploading router files")
    parser.add_argument("--no-service", action="store_true", help="Do not install the macOS launchd service")
    parser.add_argument("--update-oui", action="store_true", help="Force refresh the MAC OUI vendor database")
    args = parser.parse_args()

    host = args.host or input("Router IP address [10.1.1.1]: ").strip() or "10.1.1.1"
    username = args.username or "admin"
    password = args.password
    if not password:
        password = getpass.getpass(f"Xiaomi router web password for '{username}': ")
    if not password:
        raise SystemExit("A router web password is required.")

    print(f"Checking router at {host} ...")
    try:
        login = xiaomi_login(host, username, password)
    except XiaomiError as exc:
        raise SystemExit(f"Check failed: {exc}")
    info = login["info"]
    print_device_info(info, login)
    supported, meta, detected = check_supported(info)
    if supported and meta:
        print(f"Support status: SUPPORTED - {meta['name']} ({meta['hardware']})")
        print(f"Notes: {meta['notes']}")
    else:
        print(f"Support status: NOT IN SUPPORTED LIST (detected: {detected})")
        if not args.force:
            print("Aborting. Re-run with --force to try anyway.")
            raise SystemExit(2)

    if args.check_only:
        return

    if not port_open(host, 22):
        if args.xmir_patcher:
            if not maybe_enable_ssh_with_xmir(host, password, args.xmir_patcher):
                raise SystemExit("SSH is still not reachable after running xmir-patcher.")
        else:
            raise SystemExit(
                "SSH port 22 is closed.\n"
                "On stock Xiaomi firmware, root SSH must be enabled once with xmir-patcher:\n"
                "  https://github.com/openwrt-xiaomi/xmir-patcher\n"
                "Run xmir-patcher's connect option with the router web password, then re-run this script.\n"
                "Tip: pass --xmir-patcher /path/to/xmir-patcher to let this script run it for you."
            )

    key_path = ensure_ssh_key(ROOT / "secrets")
    pubkey = Path(str(key_path) + ".pub").read_text(encoding="utf-8")

    root_password = args.root_password
    client = None
    try:
        client = ssh_connect(host, 22, "root", key_path, root_password)
    except XiaomiError:
        if root_password is None:
            if sys.stdin.isatty():
                root_password = getpass.getpass("Router root SSH password [root]: ") or "root"
            else:
                root_password = "root"
            client = ssh_connect(host, 22, "root", key_path, root_password)
        else:
            raise
    udp_host = args.udp_host or detect_local_ip(host)
    if args.transport == "udp" and not udp_host:
        if sys.stdin.isatty():
            udp_host = input("This computer's LAN IP for router UDP delivery: ").strip()
        if not udp_host:
            raise SystemExit("Could not determine the local LAN IP; pass --udp-host <mac-ip>.")
    udp_target = f"{udp_host} {args.udp_telemetry_port} {args.udp_capture_port}" if args.transport == "udp" else None

    try:
        if not args.skip_router_deploy:
            print("Deploying RouterMonitor router components ...")
            deploy_router_files(client, pubkey, transport=args.transport, udp_target=udp_target)
            client.close()
            print("Verifying key-based SSH login ...")
            client = ssh_connect(host, 22, "root", key_path, None)
            code, out, err = run_remote(client, "echo SSH_KEY_OK; ls /data/router-monitor")
            if code != 0 or "SSH_KEY_OK" not in out:
                raise XiaomiError(f"Key SSH check failed: {err.strip()}")
            print("  SSH key login OK")
    finally:
        try:
            client.close()
        except Exception:
            pass

    bind_host = udp_host if args.transport == "udp" and udp_host else "0.0.0.0"
    write_config(
        host,
        args.http_port,
        transport=args.transport,
        udp_bind_host=bind_host,
        udp_telemetry_port=args.udp_telemetry_port,
        udp_capture_port=args.udp_capture_port,
    )
    if args.transport == "udp":
        print(f"UDP target: {udp_target} (router -> this computer)")
    try:
        update_oui(DEFAULT_URL, force=args.update_oui)
    except Exception as exc:
        print(f"Warning: could not update OUI database ({exc}); continuing without vendor names.")

    print("")
    print("RouterMonitor is ready.")
    print(f"  Config  : {ROOT / 'config.json'}")
    print(f"  Data    : {settings.DATA_DIR}")
    if args.no_service:
        print(f"  Start   : {sys.executable} {ROOT / 'collector.py'}")
    else:
        install_launchd(args.http_port)


if __name__ == "__main__":
    main()
