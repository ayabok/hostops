from __future__ import annotations

import os
import re
import shlex
from typing import Literal

RiskLevel = Literal["safe", "caution", "destructive"]

_RISK_RANK: dict[str, int] = {"safe": 0, "caution": 1, "destructive": 2}

_OSC_RE = re.compile(r"\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)")
_CSI_RE = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]")
_ESC_2_RE = re.compile(r"\x1b[@-Z\\-_]")
_CTRL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")

_PIPE_REMOTE_SH_RE = re.compile(
    r"\b(?:curl|wget)\b[^\n;]*\|\s*(?:sudo\s+)?(?:env\s+)?(?:[a-zA-Z0-9_./-]*/)?(?:sh|bash|zsh|dash)\b"
)
_FORK_BOMB_RE = re.compile(r":\(\)\s*\{")
_DEV_REDIRECT_RE = re.compile(r">{1,2}\s*/dev/(?:sd|nvme|vd|hd|mmcblk|xvd|loop|md)\S*")
_SENSITIVE_REDIRECT_RE = re.compile(r">{1,2}\s*/etc/(?:shadow|sudoers|passwd)\b")
_ENV_ASSIGN_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=.*$")

_DESTRUCTIVE_COMMANDS = {
    "reboot",
    "shutdown",
    "poweroff",
    "halt",
    "fdisk",
    "parted",
    "sfdisk",
    "wipefs",
    "blkdiscard",
    "userdel",
    "passwd",
    "visudo",
    "killall",
}

_CRITICAL_RM_PATHS = {
    "/",
    "/*",
    "/etc",
    "/etc/",
    "/etc/*",
    "/var",
    "/var/",
    "/var/*",
    "/usr",
    "/usr/",
    "/usr/*",
    "/boot",
    "/boot/",
    "/boot/*",
    "/home",
    "/home/",
    "/home/*",
    "/root",
    "/root/",
    "/root/*",
}

_SAFE_UNCONDITIONAL_BINS = {
    "ls",
    "ll",
    "pwd",
    "cat",
    "head",
    "tail",
    "grep",
    "egrep",
    "fgrep",
    "wc",
    "uniq",
    "cut",
    "tr",
    "df",
    "du",
    "free",
    "uptime",
    "uname",
    "hostname",
    "whoami",
    "id",
    "date",
    "timedatectl",
    "who",
    "w",
    "last",
    "ps",
    "ss",
    "netstat",
    "journalctl",
    "dmesg",
    "lsblk",
    "lscpu",
    "lsmod",
    "lspci",
    "stat",
    "file",
    "which",
    "env",
    "printenv",
    "dig",
    "nslookup",
    "true",
    "false",
    "echo",
    "printf",
}

_READONLY_SYSTEMCTL_ACTIONS = {
    "status",
    "list-units",
    "list-unit-files",
    "list-timers",
    "list-sockets",
    "is-active",
    "is-enabled",
    "is-failed",
    "show",
    "cat",
    "--failed",
}

_READONLY_IP_OBJECTS = {"addr", "a", "address", "route", "r", "link", "neigh", "n"}


def _split_shell_segments(command: str) -> list[str]:
    """Split a shell command on unquoted &&, ||, ;, |, and newlines."""
    segments: list[str] = []
    buf: list[str] = []
    in_single = False
    in_double = False
    escaped = False
    i = 0
    n = len(command)

    while i < n:
        ch = command[i]
        if escaped:
            buf.append(ch)
            escaped = False
            i += 1
            continue
        if ch == "\\" and not in_single:
            buf.append(ch)
            escaped = True
            i += 1
            continue
        if ch == "'" and not in_double:
            in_single = not in_single
            buf.append(ch)
            i += 1
            continue
        if ch == '"' and not in_single:
            in_double = not in_double
            buf.append(ch)
            i += 1
            continue

        if not in_single and not in_double:
            if ch in "\n;":
                seg = "".join(buf).strip()
                if seg:
                    segments.append(seg)
                buf.clear()
                i += 1
                continue
            if ch == "&" and i + 1 < n and command[i + 1] == "&":
                seg = "".join(buf).strip()
                if seg:
                    segments.append(seg)
                buf.clear()
                i += 2
                continue
            if ch == "|":
                seg = "".join(buf).strip()
                if seg:
                    segments.append(seg)
                buf.clear()
                i += 2 if (i + 1 < n and command[i + 1] == "|") else 1
                continue

        buf.append(ch)
        i += 1

    tail = "".join(buf).strip()
    if tail:
        segments.append(tail)
    return segments


def _has_unsafe_shell_syntax(command: str) -> bool:
    """Return True if command contains unquoted redirection, backgrounding, or substitution."""
    in_single = False
    in_double = False
    escaped = False
    n = len(command)
    i = 0

    while i < n:
        ch = command[i]
        if escaped:
            escaped = False
            i += 1
            continue
        if ch == "\\" and not in_single:
            escaped = True
            i += 1
            continue
        if ch == "'" and not in_double:
            in_single = not in_single
            i += 1
            continue
        if ch == '"' and not in_single:
            in_double = not in_double
            i += 1
            continue

        if not in_single:
            if ch == "`":
                return True
            if ch == "$" and i + 1 < n and command[i + 1] == "(":
                return True

        if not in_single and not in_double:
            if ch == ">":
                return True
            if ch == "<" and i + 1 < n and command[i + 1] == "(":
                return True
            if ch == "&":
                if i + 1 < n and command[i + 1] == "&":
                    i += 2
                    continue
                return True
        i += 1

    return False


def _strip_wrappers(tokens: list[str]) -> list[str]:
    """Strip leading env assignments and sudo/env/nohup/time prefixes."""
    idx = 0
    while idx < len(tokens):
        tok = tokens[idx]
        if _ENV_ASSIGN_RE.match(tok):
            idx += 1
            continue
        base = os.path.basename(tok)
        if base in ("sudo", "env", "nohup", "time", "command"):
            idx += 1
            while idx < len(tokens) and tokens[idx].startswith("-"):
                flag = tokens[idx]
                idx += 1
                if base == "sudo" and flag in ("-u", "-g", "-h", "-p") and idx < len(tokens):
                    idx += 1
            continue
        break
    return tokens[idx:]


def _tokenize(segment: str) -> list[str]:
    try:
        return shlex.split(segment)
    except ValueError:
        return segment.split()


def _check_segment_destructive(segment: str) -> list[str]:
    reasons: list[str] = []
    tokens = _tokenize(segment)
    if not tokens:
        return reasons

    core = _strip_wrappers(tokens)
    if not core:
        return reasons

    cmd = os.path.basename(core[0])
    args = core[1:]

    # Inspect inline shell execution such as `bash -c "..."`
    if cmd in ("sh", "bash", "zsh", "dash"):
        for idx, arg in enumerate(args):
            if arg in ("-c", "-lc") and idx + 1 < len(args):
                nested_risk, nested_reasons = classify_command_risk(args[idx + 1])
                if nested_risk == "destructive":
                    reasons.extend(nested_reasons)

    if cmd in _DESTRUCTIVE_COMMANDS or cmd.startswith("mkfs"):
        reasons.append(f"Destructive command detected: {cmd}")
    elif cmd in ("init", "telinit") and any(a in ("0", "6") for a in args):
        reasons.append(f"System power-state change detected: {cmd}")
    elif cmd == "systemctl" and any(a in ("reboot", "poweroff", "halt", "kexec") for a in args):
        reasons.append("System power-state change via systemctl")
    elif cmd == "dd" and any(a.startswith("of=/dev/") for a in args):
        reasons.append("Direct block device write via dd")
    elif cmd == "rm":
        has_r = False
        has_f = False
        has_no_preserve = False
        targets: list[str] = []
        for a in args:
            if a == "--no-preserve-root":
                has_no_preserve = True
            elif a == "--recursive":
                has_r = True
            elif a == "--force":
                has_f = True
            elif a.startswith("-") and len(a) > 1 and not a.startswith("--"):
                flags = a[1:]
                if "r" in flags or "R" in flags:
                    has_r = True
                if "f" in flags:
                    has_f = True
            else:
                targets.append(a)
        if (has_r and has_f) or has_no_preserve:
            reasons.append("Recursive/forced file removal (rm -rf)")
        elif any(t in _CRITICAL_RM_PATHS for t in targets):
            reasons.append("File removal targeting critical system path")
    elif cmd == "chmod":
        has_r = any(a in ("-R", "--recursive") or (a.startswith("-") and not a.startswith("--") and "R" in a) for a in args)
        if has_r and "777" in args and any(a == "/" or a.startswith("/etc") for a in args):
            reasons.append("Recursive world-writable permission change on system path")
    elif cmd == "chown":
        has_r = any(a in ("-R", "--recursive") or (a.startswith("-") and not a.startswith("--") and "R" in a) for a in args)
        if has_r and any(a == "/" for a in args):
            reasons.append("Recursive ownership change on root filesystem")
    elif cmd in ("iptables", "ip6tables") and any(a in ("-F", "--flush") for a in args):
        reasons.append(f"Firewall rule flush via {cmd}")
    elif cmd == "ufw" and any(a in ("disable", "reset") for a in args):
        reasons.append("Firewall disable/reset via ufw")
    elif cmd == "nft" and "flush" in args:
        reasons.append("Firewall rule flush via nft")
    elif cmd == "kill" and "-9" in args and "1" in args:
        reasons.append("Kill signal targeting PID 1")
    elif cmd == "pkill" and "-9" in args:
        reasons.append("Forceful process kill via pkill -9")
    elif cmd == "sed" and any(a == "-i" or a.startswith("-i") for a in args):
        if any("/etc/shadow" in a or "/etc/sudoers" in a for a in args):
            reasons.append("In-place edit of sensitive auth file")
    elif cmd == "tee" and any("/etc/shadow" in a or "/etc/sudoers" in a for a in args):
        reasons.append("Write to sensitive auth file via tee")

    return reasons


_SED_ALLOWED_SINGLE_CMDS = set("pPdDqQnN=lgGhHx")
_SED_SAFE_LONG_FLAGS = {
    "--quiet",
    "--silent",
    "--regexp-extended",
    "--posix",
    "--unbuffered",
    "--null-data",
    "--separate",
    "--binary",
}


def _scan_sed_delimited(script: str, start: int, delim: str) -> int:
    """Return index immediately after closing delimiter, or -1 if unclosed."""
    i = start
    n = len(script)
    while i < n:
        ch = script[i]
        if ch == "\\":
            i += 2
            continue
        if ch == delim:
            return i + 1
        i += 1
    return -1


def _is_sed_script_readonly(script: str) -> bool:
    """Allow only strictly read-only sed scripts (no e/w/W/r/R execution or file output)."""
    if not script or not script.strip():
        return False
    n = len(script)
    i = 0
    while i < n:
        while i < n and script[i] in " \t\r\n;{}":
            i += 1
        if i >= n:
            break

        # Skip optional address specification before command char.
        while i < n:
            ch = script[i]
            if ch in "0123456789$,+~! \t":
                i += 1
            elif ch == "/":
                end = _scan_sed_delimited(script, i + 1, "/")
                if end < 0:
                    return False
                i = end
            elif ch == "\\" and i + 1 < n:
                delim = script[i + 1]
                if delim in "\r\n":
                    return False
                end = _scan_sed_delimited(script, i + 2, delim)
                if end < 0:
                    return False
                i = end
            else:
                break

        if i >= n:
            break
        if script[i] in ";}\r\n":
            i += 1
            continue

        cmd = script[i]
        i += 1
        if cmd in ("s", "y"):
            if i >= n or script[i] in " \t\r\n":
                return False
            delim = script[i]
            i += 1
            end_pat = _scan_sed_delimited(script, i, delim)
            if end_pat < 0:
                return False
            end_rep = _scan_sed_delimited(script, end_pat, delim)
            if end_rep < 0:
                return False
            i = end_rep
            while i < n and script[i] not in ";}\r\n":
                flag = script[i]
                if cmd == "s" and flag in ("e", "w", "W"):
                    return False
                i += 1
        elif cmd in _SED_ALLOWED_SINGLE_CMDS:
            while i < n and script[i] in " \t0123456789":
                i += 1
            if i < n and script[i] not in ";}\r\n":
                return False
        else:
            return False
    return True


def _is_sed_readonly(args: list[str]) -> bool:
    scripts: list[str] = []
    explicit_scripts = False
    positional_script_seen = False
    after_double_dash = False
    i = 0
    n = len(args)

    while i < n:
        a = args[i]
        if not after_double_dash and a == "--":
            after_double_dash = True
            i += 1
            continue
        if not after_double_dash and a.startswith("-") and len(a) > 1:
            if a in ("-i", "--in-place", "-f", "--file") or a.startswith("--in-place=") or a.startswith("--file="):
                return False
            if a in ("-e", "--expression"):
                if i + 1 >= n:
                    return False
                scripts.append(args[i + 1])
                explicit_scripts = True
                i += 2
                continue
            if a.startswith("--expression="):
                scripts.append(a.split("=", 1)[1])
                explicit_scripts = True
                i += 1
                continue
            if a.startswith("--"):
                if a not in _SED_SAFE_LONG_FLAGS:
                    return False
                i += 1
                continue

            flags = a[1:]
            consumed_next = False
            for idx_ch, ch in enumerate(flags):
                if ch in ("i", "f"):
                    return False
                if ch == "e":
                    rest = flags[idx_ch + 1 :]
                    if rest:
                        scripts.append(rest)
                    elif i + 1 < n:
                        scripts.append(args[i + 1])
                        consumed_next = True
                    else:
                        return False
                    explicit_scripts = True
                    break
                if ch not in ("n", "r", "E", "u", "z", "s", "b"):
                    return False
            i += 2 if consumed_next else 1
            continue

        if not explicit_scripts and not positional_script_seen:
            scripts.append(a)
            positional_script_seen = True
        i += 1

    return bool(scripts) and all(_is_sed_script_readonly(s) for s in scripts)


def _is_awk_readonly(args: list[str]) -> bool:
    for a in args:
        if a == "--":
            break
        if a in ("-f", "--file", "-i", "--include", "-l", "--load", "-o", "--pretty-print", "-E", "--exec"):
            return False
        if a.startswith(("--file=", "--include=", "--load=", "--pretty-print=", "--exec=")):
            return False
        if a.startswith("-") and not a.startswith("--") and len(a) > 1:
            for ch in a[1:]:
                if ch in ("F", "v"):
                    break
                if ch in ("f", "i", "l", "o", "E"):
                    return False

    text = " ".join(args)
    if re.search(r"\bsystem\s*\(", text):
        return False
    if re.search(r"\bgetline\b", text):
        return False
    if re.search(r"(?<!\|)\|(?!\|)", text):
        return False
    if ">>" in text:
        return False
    if re.search(r"\bprintf?\b[^;}\n]*>", text):
        return False
    if re.search(r">\s*[\"'/]", text):
        return False
    return True


def _is_segment_readonly(segment: str) -> bool:
    tokens = _tokenize(segment)
    if not tokens:
        return False

    # Privilege escalation or env assignment is never auto-classified as safe.
    first_base = os.path.basename(tokens[0])
    if first_base in ("sudo", "su", "doas", "tee", "xargs", "eval", "exec"):
        return False
    if _ENV_ASSIGN_RE.match(tokens[0]):
        return False

    cmd = first_base
    args = tokens[1:]

    if cmd == "sed":
        return _is_sed_readonly(args)
    if cmd == "find":
        return not any(
            a in ("-delete", "-exec", "-execdir", "-ok", "-okdir", "-fprint", "-fprint0", "-fprintf", "-fls")
            for a in args
        )
    if cmd == "awk":
        return _is_awk_readonly(args)
    if cmd == "sort":
        return not any(
            a in ("-o", "--output")
            or a.startswith("--output=")
            or (a.startswith("-") and not a.startswith("--") and "o" in a[1:])
            for a in args
        )
    if cmd == "rg":
        return not any(
            a in ("--pre", "--pre-glob") or a.startswith(("--pre=", "--pre-glob="))
            for a in args
        )

    if cmd in _SAFE_UNCONDITIONAL_BINS:
        return True

    if cmd == "top":
        joined = " ".join(args)
        has_b = "-b" in args or any(a.startswith("-") and "b" in a and "n" in a for a in args)
        has_n = "-n" in args or "-n1" in joined or bool(re.search(r"-\S*b\S*n", joined))
        return has_b and has_n

    if cmd == "ip":
        non_flags = [a for a in args if not a.startswith("-")]
        if not non_flags or non_flags[0] not in _READONLY_IP_OBJECTS:
            return False
        return not any(a in ("set", "add", "del", "delete", "change", "replace", "flush") for a in non_flags[1:])

    if cmd == "systemctl":
        if any(a == "--failed" for a in args):
            return True
        non_flags = [a for a in args if not a.startswith("-")]
        return bool(non_flags) and non_flags[0] in _READONLY_SYSTEMCTL_ACTIONS

    if cmd == "dpkg":
        return any(a in ("-l", "--list", "-s", "--status", "-L", "--listfiles") for a in args)

    if cmd == "apt":
        non_flags = [a for a in args if not a.startswith("-")]
        return bool(non_flags) and non_flags[0] in ("list", "show", "policy", "search")

    if cmd == "apt-cache":
        non_flags = [a for a in args if not a.startswith("-")]
        return bool(non_flags) and non_flags[0] in ("policy", "show", "search", "depends", "madison")

    if cmd == "rpm":
        return any(a.startswith("-q") or a == "--query" for a in args)

    if cmd in ("nginx", "apache2ctl", "sshd"):
        return any(a in ("-t", "-T", "-v", "-V") for a in args)

    if cmd == "mount":
        return len(args) == 0

    if cmd == "ping":
        return "-c" in args or any(a.startswith("-c") for a in args)

    if cmd == "curl":
        has_head = any(a in ("-I", "--head") for a in args)
        mutating = any(a in ("-X", "--request", "-d", "--data", "--data-raw", "-F", "--form", "-o", "-O", "--output") for a in args)
        return has_head and not mutating

    return False


def classify_command_risk(command: str) -> tuple[RiskLevel, list[str]]:
    """Classify shell command risk deterministically on the server side."""
    raw = (command or "").strip()
    if not raw:
        return "caution", ["Empty command"]

    reasons: list[str] = []
    if _PIPE_REMOTE_SH_RE.search(raw):
        reasons.append("Remote script piped directly to shell")
    if _FORK_BOMB_RE.search(raw):
        reasons.append("Fork bomb pattern detected")
    if _DEV_REDIRECT_RE.search(raw):
        reasons.append("Redirection to block device")
    if _SENSITIVE_REDIRECT_RE.search(raw):
        reasons.append("Redirection to sensitive auth file")

    segments = _split_shell_segments(raw)
    for seg in segments:
        reasons.extend(_check_segment_destructive(seg))

    if reasons:
        # Preserve order while deduplicating
        deduped = list(dict.fromkeys(reasons))
        return "destructive", deduped

    if "\n" not in raw and not _has_unsafe_shell_syntax(raw) and segments:
        if all(_is_segment_readonly(seg) for seg in segments):
            return "safe", []

    return "caution", ["State-changing or unverified command"]


def merge_risk_level(model_risk: str, server_risk: str) -> RiskLevel:
    """Return the higher (stricter) risk level between model and server assessments."""
    m_key = model_risk if model_risk in _RISK_RANK else "caution"
    s_key = server_risk if server_risk in _RISK_RANK else "caution"
    if _RISK_RANK[m_key] >= _RISK_RANK[s_key]:
        return m_key  # type: ignore[return-value]
    return s_key  # type: ignore[return-value]


def sanitize_console_output(raw: str, max_chars: int = 8000) -> str:
    """Strip ANSI/OSC escapes and control characters; truncate long outputs cleanly."""
    text = raw or ""
    text = _OSC_RE.sub("", text)
    text = _CSI_RE.sub("", text)
    text = _ESC_2_RE.sub("", text)
    text = text.replace("\r\n", "\n")

    # Apply bare \r line overwrites per line.
    cleaned_lines: list[str] = []
    for line in text.split("\n"):
        if "\r" in line:
            line = line.split("\r")[-1]
        cleaned_lines.append(line)
    text = "\n".join(cleaned_lines)
    text = _CTRL_RE.sub("", text).strip()

    if len(text) > max_chars:
        head_len = max_chars // 2 - 40
        tail_len = max_chars - head_len - 60
        omitted = len(text) - head_len - tail_len
        text = f"{text[:head_len]}\n...(truncated {omitted} chars)...\n{text[-tail_len:]}"
    return text
