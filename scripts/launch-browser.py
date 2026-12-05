"""Launch the bundled local dashboard in a browser. Never exposes a public interface."""
from __future__ import annotations
import argparse
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request
import webbrowser

ROOT = Path(__file__).resolve().parents[1]

def main():
    parser = argparse.ArgumentParser(description='Start the private CodeGuard browser dashboard.')
    parser.add_argument('--root', type=Path, help='Existing project directory to authorize')
    parser.add_argument('--no-browser', action='store_true', help='Print URL without opening a browser (for QA/headless use)')
    args = parser.parse_args()
    if sys.version_info < (3, 11):
        raise SystemExit('CodeGuard needs Python 3.11 or newer. Install it from python.org, then try again.')
    if not (ROOT / 'frontend/dist/dashboard/index.html').is_file():
        raise SystemExit('The bundled dashboard is missing. Extract the complete source release.')
    env_python = ROOT / '.venv' / ('Scripts/python.exe' if os.name == 'nt' else 'bin/python')
    if not env_python.exists():
        print('First launch: creating a private Python environment. Dependencies need an internet connection. No model will be downloaded.', flush=True)
        subprocess.run([sys.executable, '-m', 'venv', str(ROOT / '.venv')], check=True)
    probe = subprocess.run([str(env_python), '-c', 'import codeguard, fastapi, uvicorn, bandit'], capture_output=True)
    if probe.returncode:
        print('Installing CodeGuard and its local API dependencies…', flush=True)
        subprocess.run([str(env_python), '-m', 'pip', 'install', '-e', str(ROOT / 'backend') + '[api,bandit]'], check=True)
    target = args.root
    if target is None:
        print('\nChoose the folder CodeGuard may scan. You can scan projects inside it.\nNo project is uploaded. Avoid authorizing your entire home directory.', flush=True)
        value = input('Paste an existing project folder path: ').strip().strip('"').strip("'")
        if not value:
            raise SystemExit('No folder selected. Run the launcher again when ready.')
        target = Path(value).expanduser()
    # Do not resolve away symlinks: the backend must validate every path component.
    target = Path(os.path.abspath(target.expanduser()))
    if not target.is_dir() or target == Path(target.anchor):
        raise SystemExit('Choose an existing project directory, not the filesystem root.')
    port = None
    for candidate in range(8765, 8795):
        with socket.socket() as sock:
            try:
                sock.bind(('127.0.0.1', candidate)); port = candidate; break
            except OSError:
                continue
    if port is None:
        raise SystemExit('No free CodeGuard port between 8765 and 8794. Stop an old instance and retry.')
    command = [str(env_python), '-m', 'codeguard', 'serve', '--host', '127.0.0.1', '--port', str(port), '--allow-root', str(target), '--frontend-dir', str(ROOT / 'frontend/dist/dashboard'), '--config', str(ROOT / 'config/codeguard-mac.toml')]
    # Explicit source path prevents another checkout's editable install from being used.
    environment = dict(os.environ, PYTHONPATH=str(ROOT / 'backend/src'))
    child = subprocess.Popen(command, cwd=ROOT, env=environment)
    url = f'http://127.0.0.1:{port}'
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        for _ in range(150):
            if child.poll() is not None:
                raise SystemExit('The backend could not start. Read the error above and retry.')
            try:
                with opener.open(url + '/api/v1/health', timeout=1) as response:
                    ready = json.load(response).get('ready')
                if ready:
                    break
            except (OSError, ValueError, urllib.error.URLError):
                pass
            time.sleep(.2)
        else:
            raise SystemExit('Backend startup timed out. Read the terminal output for details.')
        print(f'\nCodeGuard is ready: {url}\nKeep this window open. Press Ctrl+C to stop.\n', flush=True)
        if not args.no_browser and not webbrowser.open(url):
            print('Open the address above in your browser.', flush=True)
        child.wait()
    except KeyboardInterrupt:
        print('\nStopping the local dashboard…', flush=True)
    finally:
        if child.poll() is None:
            child.terminate()
            try:
                child.wait(timeout=15)
            except subprocess.TimeoutExpired:
                child.kill(); child.wait()

if __name__ == '__main__':
    main()
