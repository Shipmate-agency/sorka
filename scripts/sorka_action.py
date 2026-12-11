"""GitHub Actions entry point for the read-only doctor and offline receipt gate."""
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import shutil
import subprocess
import sys
import tempfile
from urllib.error import URLError
from urllib.request import Request, urlopen

ROOT = Path(__file__).resolve().parents[1]
MARKER = "<!-- sorka-doctor-report -->"


def release_binary(directory, ref):
    """Select a raw release asset only when GitHub supplies its SHA-256 digest."""
    if not re.fullmatch(r"v[0-9]+(?:\.[0-9]+){0,2}(?:-[\w.-]+)?", ref):
        return None
    machine = platform.machine().lower()
    arch = {"arm64": "aarch64", "amd64": "x86_64"}.get(machine, machine)
    name = f"sorka-{platform.system().lower()}-{arch}"
    if os.name == "nt":
        name += ".exe"
    api = f"https://api.github.com/repos/Shipmate-agency/sorka/releases/tags/{ref}"
    try:
        with urlopen(api, timeout=15) as response:
            release = json.load(response)
        for asset in release["assets"]:
            if asset["name"] != name or not asset.get("digest"):
                continue
            binary = directory / name
            with urlopen(asset["browser_download_url"], timeout=30) as response, binary.open("wb") as out:
                shutil.copyfileobj(response, out)
            if "sha256:" + hashlib.sha256(binary.read_bytes()).hexdigest() != asset["digest"]:
                raise ValueError("Release binary SHA-256 mismatch.")
            binary.chmod(0o700)
            return binary
    except (URLError, TimeoutError):
        pass
    return None


def command(directory):
    if binary := os.getenv("SORKA_BIN"):
        return [os.path.abspath(binary)]
    if binary := release_binary(directory, os.getenv("SORKA_ACTION_REF", "")):
        return [str(binary)]
    if cargo := shutil.which("cargo"):
        build = subprocess.run([cargo, "build", "--release", "--locked", "--target-dir", directory], cwd=ROOT)
        if build.returncode == 0:
            return [str(directory / "release" / ("sorka.exe" if os.name == "nt" else "sorka"))]
    print("Using the bundled Python SDK.", file=sys.stderr)
    return [sys.executable, "-E", "-s", "-B", "-m", "sorka"]


def scan(cli):
    result = subprocess.run([*cli, "doctor", "--dry-run", os.path.abspath(os.getenv("SORKA_PATH", "."))],
                            cwd=ROOT, capture_output=True, text=True)
    match = re.search(
        r"^Sorka Security Grade: ([A-F]) \(read-only configuration scan\)\n"
        r"Configs scanned: (\d+) \| Unwrapped MCP servers: (\d+)\n"
        r"Plaintext secret-like values: (\d+) \(redacted\)\n"
        r"Allowlist or domain policy: (missing|found)$"
        r"(?:\nConfigs skipped \(unreadable, invalid, or unsafe path\): (\d+)$)?",
        result.stdout, re.MULTILINE)
    if not match:
        raise ValueError("Doctor failed to return a recognized scan report.")
    grade, checked, unwrapped, secrets, policy, skipped = match.groups()
    findings = int(unwrapped) + int(secrets) + (policy == "missing") + int(skipped or 0)
    details = (f"{checked} configs scanned · {unwrapped} unwrapped MCP servers · "
               f"{secrets} plaintext secret-like values · policy {policy} · {skipped or 0} skipped")
    return grade, findings, details, result.returncode


def verify(cli, receipt):
    args = [*cli, "verify-receipt", os.path.abspath(receipt), "--require-clean-lineage"]
    key = os.getenv("SORKA_KEY_FILE") or os.getenv("SORKA_VERIFY_KEY_FILE")
    for flag, path in [("--ledger", os.getenv("SORKA_LEDGER")), ("--key", key)]:
        if path:
            args.extend([flag, os.path.abspath(path)])
    return subprocess.run(args, cwd=ROOT, capture_output=True).returncode == 0


def sticky_comment(token, body, event_path):
    with open(event_path, encoding="utf-8") as event:
        number = int(json.load(event)["pull_request"]["number"])
    base = os.getenv("GITHUB_API_URL", "https://api.github.com")
    issues = f"{base}/repos/{os.environ['GITHUB_REPOSITORY']}/issues"
    comments = f"{issues}/{number}/comments"
    headers = {"Authorization": f"Bearer {token}", "Accept": "application/vnd.github+json",
               "Content-Type": "application/json"}

    def request(url, method="GET"):
        data = json.dumps({"body": f"{MARKER}\n{body}"}).encode() if method in {"POST", "PATCH"} else None
        with urlopen(Request(url, data=data, headers=headers, method=method), timeout=15) as response:
            if method != "DELETE":
                return json.load(response)

    def first_report():
        page = 1
        while True:
            entries = request(f"{comments}?per_page=100&page={page}")
            for entry in entries:
                if entry["user"]["login"] == "github-actions[bot]" and entry["body"].startswith(MARKER):
                    return int(entry["id"])
            if len(entries) < 100:
                return None
            page += 1

    existing = first_report()
    if existing is not None:
        request(f"{issues}/comments/{existing}", "PATCH")
        return
    created = int(request(comments, "POST")["id"])
    # Concurrent first runs can both post. Keep the earliest bot-owned report.
    earliest = first_report()
    if earliest is not None and earliest != created:
        request(f"{issues}/comments/{created}", "DELETE")


def append_env_file(name, content):
    if path := os.getenv(name):
        with open(path, "a", encoding="utf-8") as stream:
            print(content, file=stream)


def main():
    token = os.environ.pop("GITHUB_TOKEN", "")
    threshold = os.getenv("SORKA_FAIL_ON_GRADE", "D").upper()
    comment = os.getenv("SORKA_COMMENT_PR", "true").lower()
    receipt = os.getenv("SORKA_RECEIPT")
    problems = []
    grade = findings = ""
    details = ""
    receipt_status = "Pending" if receipt else "Not requested"
    try:
        if threshold not in {"NONE", "B", "C", "D", "F"}:
            raise ValueError("fail-on-grade must be none, F, D, C, or B.")
        if comment not in {"true", "false"}:
            raise ValueError("comment-pr must be true or false.")
        if not receipt and (os.getenv("SORKA_LEDGER") or os.getenv("SORKA_KEY_FILE")):
            raise ValueError("A receipt is required when supplying a ledger or key-file.")
        with tempfile.TemporaryDirectory() as directory:
            cli = command(Path(directory))
            grade, findings, details, scan_status = scan(cli)
            if scan_status:
                problems.append("Doctor could not complete the scan.")
            if threshold != "NONE" and grade >= threshold:
                problems.append(f"Grade {grade} meets the failure threshold ({threshold}).")
            if receipt:
                receipt_status = "Verified" if verify(cli, receipt) else "Failed"
                if receipt_status == "Failed":
                    problems.append("Receipt verification failed. Check the ledger, out-of-band key and lineage.")
    except ValueError as error:
        problems.append(str(error))
    except OSError:
        problems.append("Could not run Sorka or read a required file.")
    if receipt_status == "Pending":
        receipt_status = "Not checked"
    report = (f"## Sorka gate · {'Failed' if problems else 'Passed'}\n\n"
              f"Grade **{grade or 'unavailable'}** · Findings **{findings if grade else 'unavailable'}**"
              f" · Receipt **{receipt_status}**\n\n")
    if details:
        report += details + "\n\n"
    if problems:
        report += "\n".join(f"- {message}" for message in problems) + "\n\n"
    report += "[Sorka by Shipmate](https://sorka.shipmate.agency)"
    print(report)
    append_env_file("GITHUB_STEP_SUMMARY", report)
    append_env_file("GITHUB_OUTPUT", f"grade={grade}\nfindings={findings}\nreceipt-verified="
                    + str(receipt_status == "Verified").lower())
    event_path = os.getenv("GITHUB_EVENT_PATH")
    if comment == "true" and token and event_path and os.getenv("GITHUB_EVENT_NAME") == "pull_request":
        try:
            sticky_comment(token, report, event_path)
        except (OSError, ValueError, KeyError) as error:
            print(f"::warning::PR comment unavailable ({type(error).__name__}). Check pull-requests: write.")
    return int(bool(problems))


if __name__ == "__main__":
    sys.exit(main())
