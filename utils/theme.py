"""Cyber Lab terminal theme for NetDevBot-CLI.

The theme is inspired by a black/green Matrix-style Termux dashboard:
hooded ASCII art, live system information, a two-column status panel,
an ethical-hacking tagline, and an optional Termux configuration
installer for colours, prompt and extra keys.

Developed by MEHEBUB HASAN SHIMUL.
Authorized & educational use only.
"""

from __future__ import annotations

import os
import platform
import re
import shutil
import socket
import subprocess
from dataclasses import dataclass
from pathlib import Path

from rich.align import Align
from rich.console import Console
from rich.markup import escape
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from core.config import AUTHOR, BASE_DIR, PROJECT_NAME, VERSION

MATRIX_GREEN = "bright_green"
CYBER_CYAN = "bright_cyan"

HOODED_MATRIX_ART = r"""
                               $$$$$$$$$$
                            $$$$$$$$$$$$$$$$
 $                        $$$$$$$$$$$$$$$$$$$$
 $                      $$$$$$$$$$$$$$$$$$$$$$$$          $
 $       $             $$$$$$$$$$$$  $$$$$$$$$$$$         $
 $       $            $$$$$$$$$$        $$$$$$$$$$        $
 $       $           $$$$$$$$$            $$$$$$$$$       $       $
                    $$$$$$$$$              $$$$$$$$$              $
                    $$$$$$$$$              $$$$$$$$$              $
                    $$$$$$$$                $$$$$$$$
     $              $$$$$$$$                $$$$$$$$
     $              $$$$$$$$   $$      $$   $$$$$$$$
     $              $$$$$$$$                $$$$$$$$          $
     $              $$$$$$$$                $$$$$$$$          $
                    $$$$$$$$                $$$$$$$$          $
                     $$$$$$$$              $$$$$$$$           $       $
             $        $$$$$$$    $$$$$$    $$$$$$$            $       $
             $         $$$$$$$            $$$$$$$                     $
             $          $$$$$$$$        $$$$$$$$                      $
             $            $$$$$$$$$  $$$$$$$$$
 $                    $$$$$$$$$$$$$$$$$$$$$$$$$$$$
 $                 $$$$$$$$$$$$$$$$$$$$$$$$$$$$$$$$$$
 $              $$$$$$$$$$$$$              $$$$$$$$$$$$$
 $           $$$$$$$$$$$$$$$$$            $$$$$$$$$$$$$$$$$
            $$$$$$$$$$$$$$$$$$            $$$$$$$$$$$$$$$$$$          $
          $$$$$$$$$$$$$$$$$$$$$          $$$$$$$$$$$$$$$$$$$$$        $
         $$$$$$$$$$$$$$$$$$$$$$          $$$$$$$$$$$$$$$$$$$$$$       $
       $$$$$$$$$$$$$$$$$$$$$$$$$        $$$$$$$$$$$$$$$$$$$$$$$$$     $
      $$$$$$$$$$$$$$$$$$$$$$$$$$        $$$$$$$$$$$$$$$$$$$$$$$$$$    $
      $$$$$$$$$$$$$$$$$$$$$$$$$$$      $$$$$$$$$$$$$$$$$$$$$$$$$$$
     $$$$$$$$$$$$$$$$$$$$$$$$$$$$      $$$$$$$$$$$$$$$$$$$$$$$$$$$$
     $$$$$$$$$$$$$$$$$$$$$$$$$$$$$    $$$$$$$$$$$$$$$$$$$$$$$$$$$$$
    $$$$$$$$$$$$$$$$$$$$$$$$$$$$$$    $$$$$$$$$$$$$$$$$$$$$$$$$$$$$$
    $$$$$$$$$$$$$$$$$$$$$$$$$$$$$$$  $$$$$$$$$$$$$$$$$$$$$$$$$$$$$$$
""".strip("\n")

EXTRA_KEYS_LINE = "extra-keys = [['ESC','CTRL','ALT','HOME','END','PGUP','PGDN']]"
THEME_MARKER_START = "# >>> NetDevBot-CLI Cyber Lab theme >>>"
THEME_MARKER_END = "# <<< NetDevBot-CLI Cyber Lab theme <<<"


@dataclass(frozen=True)
class SystemInfo:
    """Display-ready system information for the Cyber Lab dashboard."""

    os_label: str
    termux_label: str
    kernel: str
    uptime: str
    shell: str
    cpu: str
    ram: str
    storage: str
    network: str
    modules: str
    prompt: str


def _run(command: list[str], timeout: float = 0.7) -> str:
    """Run a short local command and return stdout, or an empty string."""
    try:
        completed = subprocess.run(
            command,
            check=False,
            capture_output=True,
            text=True,
            timeout=timeout,
        )
    except (OSError, subprocess.TimeoutExpired):
        return ""
    return completed.stdout.strip()


def _getprop(name: str) -> str:
    """Read an Android system property when running under Termux/Android."""
    if not shutil.which("getprop"):
        return ""
    return _run(["getprop", name])


def _is_termux() -> bool:
    prefix = os.getenv("PREFIX", "")
    return "com.termux" in prefix or bool(os.getenv("TERMUX_VERSION"))


def _format_uptime(seconds: float) -> str:
    total = max(0, int(seconds))
    hours, remainder = divmod(total, 3600)
    minutes, secs = divmod(remainder, 60)
    return f"{hours:02d}:{minutes:02d}:{secs:02d}"


def _uptime_label() -> str:
    try:
        raw = Path("/proc/uptime").read_text(encoding="utf-8").split()[0]
        return _format_uptime(float(raw))
    except (OSError, ValueError, IndexError):
        return "—"


def _shell_label() -> str:
    shell_path = os.getenv("SHELL", "")
    shell_name = Path(shell_path).name if shell_path else "bash"
    if shell_path and Path(shell_path).exists():
        version_output = _run([shell_path, "--version"], timeout=0.7)
        match = re.search(r"version\s+([0-9]+(?:\.[0-9]+)+)", version_output)
        if match:
            return f"{shell_name} {match.group(1)}"
    return shell_name


def _ram_label() -> str:
    try:
        values: dict[str, int] = {}
        for line in Path("/proc/meminfo").read_text(encoding="utf-8").splitlines():
            key, _, rest = line.partition(":")
            if key in {"MemTotal", "MemAvailable", "MemFree"}:
                values[key] = int(rest.strip().split()[0]) * 1024
        total = values.get("MemTotal", 0)
        available = values.get("MemAvailable", values.get("MemFree", 0))
        if total > 0:
            used = max(0, total - available)
            return f"{used / 1024**3:.2f} GB / {total / 1024**3:.2f} GB"
    except (OSError, ValueError, IndexError):
        pass
    return "—"


def _storage_label() -> str:
    try:
        usage = shutil.disk_usage(Path.home())
    except OSError:
        return "—"
    used_gb = usage.used / 1024**3
    total_gb = usage.total / 1024**3
    if total_gb >= 10:
        return f"{used_gb:.0f} GB / {total_gb:.0f} GB"
    return f"{used_gb:.2f} GB / {total_gb:.2f} GB"


def _network_label(probe_network: bool = True) -> str:
    operator = _getprop("gsm.operator.alpha")
    network_type = _getprop("gsm.network.type")
    if operator and network_type:
        return f"{operator} {network_type}"
    if network_type:
        return network_type
    if operator:
        return operator
    if not probe_network:
        return "Connected"
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(0.35)
            if sock.connect_ex(("1.1.1.1", 53)) == 0:
                return "Connected"
    except OSError:
        pass
    return "Offline"


def _module_count() -> int:
    modules_dir = BASE_DIR / "modules"
    try:
        return sum(
            1
            for path in modules_dir.glob("*.py")
            if path.name != "__init__.py"
        )
    except OSError:
        return 0


def _prompt_label() -> str:
    raw_name = os.getenv("NETDEVBOT_PROMPT_NAME", "MEHEBUB").strip().upper()
    prompt_name = re.sub(r"[^A-Z0-9_-]", "", raw_name) or "MEHEBUB"
    host = "Termux" if _is_termux() else "NetDevBot"
    return f"{prompt_name}@{host}:~$"


def collect_system_info(probe_network: bool = True) -> SystemInfo:
    """Collect the live values shown in the Cyber Lab dashboard."""
    machine = platform.machine() or "unknown"
    android_release = _getprop("ro.build.version.release")
    if android_release:
        os_label = f"Android {android_release} ({machine})"
    else:
        system = platform.system() or "Linux"
        release = platform.release()
        os_label = f"{system} {release} ({machine})".strip()

    termux_version = os.getenv("TERMUX_VERSION", "").strip()
    if termux_version:
        termux_label = f"v{termux_version.lstrip('v')}"
    elif _is_termux():
        termux_label = "Termux"
    else:
        termux_label = "Linux terminal"

    cpu_count = os.cpu_count() or 0
    cpu_label = f"{cpu_count} Cores" if cpu_count else "—"

    return SystemInfo(
        os_label=os_label,
        termux_label=termux_label,
        kernel=platform.release() or "—",
        uptime=_uptime_label(),
        shell=_shell_label(),
        cpu=cpu_label,
        ram=_ram_label(),
        storage=_storage_label(),
        network=_network_label(probe_network=probe_network),
        modules=f"{_module_count()} Active",
        prompt=_prompt_label(),
    )


def render_cyber_lab(
    console: Console,
    info: SystemInfo | None = None,
    *,
    probe_network: bool = True,
) -> None:
    """Render the full Matrix Cyber Lab dashboard."""
    info = info or collect_system_info(probe_network=probe_network)

    console.print(
        Panel(
            Align.center(
                Text(HOODED_MATRIX_ART, style=f"bold {MATRIX_GREEN}")
            ),
            border_style=MATRIX_GREEN,
            style="on black",
            expand=True,
            padding=(0, 1),
        )
    )
    console.print(f"[bold {MATRIX_GREEN}]{escape(info.prompt)}[/bold {MATRIX_GREEN}]")
    console.print(
        Panel(
            Text(
                f"== {AUTHOR}  •  CYBER LAB ==",
                style=f"bold {MATRIX_GREEN}",
                justify="center",
            ),
            border_style=MATRIX_GREEN,
            style="on black",
            expand=True,
            padding=(0, 1),
        )
    )

    system_table = Table.grid(expand=True, padding=(0, 1))
    system_table.add_column(style=f"bold {CYBER_CYAN}", no_wrap=True)
    system_table.add_column(style="white")
    system_table.add_column(style=f"bold {CYBER_CYAN}", no_wrap=True)
    system_table.add_column(style="white")
    rows = [
        ("🐧 OS", info.os_label, "💻 CPU", info.cpu),
        ("📱 Termux", info.termux_label, "🧠 RAM", info.ram),
        ("⚙️ Kernel", info.kernel, "💾 Storage", info.storage),
        ("⏱️ Uptime", info.uptime, "📶 Net", info.network),
        ("🐚 Shell", info.shell, "🛡️ Mode", "Defensive"),
    ]
    for left_label, left_value, right_label, right_value in rows:
        system_table.add_row(
            escape(left_label),
            escape(left_value),
            escape(right_label),
            escape(right_value),
        )
    console.print(
        Panel(
            system_table,
            border_style=MATRIX_GREEN,
            style="on black",
            expand=True,
            padding=(0, 1),
        )
    )

    console.print(
        Panel(
            Text(
                ">>> Ethical Hacking | Linux | Networking | Cyber Security <<<",
                style=f"bold {MATRIX_GREEN}",
                justify="center",
            ),
            border_style=MATRIX_GREEN,
            style="on black",
            expand=True,
            padding=(0, 1),
        )
    )

    status_table = Table.grid(expand=True, padding=(0, 1))
    status_table.add_column(style="white")
    status_table.add_column(style="white")
    status_table.add_row(
        f"[bold {MATRIX_GREEN}]✅ Tools Loaded[/bold {MATRIX_GREEN}]  :  "
        f"{escape(PROJECT_NAME)} v{escape(VERSION)}",
        "[bold yellow]🚀 Ready for Next Mission...[/bold yellow]",
    )
    status_table.add_row(
        f"[bold {MATRIX_GREEN}]✅ Modules[/bold {MATRIX_GREEN}]       :  "
        f"{escape(info.modules)}",
        '[italic white]"Think Different... Hack Better..."[/italic white]',
    )
    status_table.add_row(
        f"[bold magenta]🟪 Network[/bold magenta]       :  {escape(info.network)}",
        f"[dim]Developed by {escape(AUTHOR)}[/dim]",
    )
    console.print(
        Panel(
            status_table,
            border_style=MATRIX_GREEN,
            style="on black",
            expand=True,
            padding=(0, 1),
        )
    )
    console.print(
        "[yellow]Authorized & educational use only — only check targets you own "
        "or have explicit written permission to test.[/yellow]"
    )


def _backup_once(path: Path) -> Path | None:
    """Create a one-time .bak backup before modifying an existing file."""
    if not path.exists():
        return None
    backup = path.with_name(path.name + ".bak")
    if not backup.exists():
        shutil.copy2(path, backup)
    return backup


def _write_text(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")


def _merge_property_file(path: Path, updates: dict[str, str]) -> None:
    """Merge key=value settings into a Termux properties file."""
    existing = path.read_text(encoding="utf-8") if path.exists() else ""
    lines = existing.splitlines()
    seen: set[str] = set()
    merged: list[str] = []

    for line in lines:
        stripped = line.strip()
        key = stripped.split("=", 1)[0].strip() if "=" in stripped else ""
        if key in updates:
            if key not in seen:
                merged.append(updates[key])
                seen.add(key)
            continue
        merged.append(line)

    for key, value in updates.items():
        if key not in seen:
            merged.append(value)

    new_content = "\n".join(merged).rstrip() + "\n"
    if new_content != existing:
        _backup_once(path)
        _write_text(path, new_content)


def _theme_shell_script() -> str:
    return """# NetDevBot-CLI Cyber Lab prompt theme.
# Developed by MEHEBUB HASAN SHIMUL.
export PS1='\\[\\e[1;32m\\]MEHEBUB@Termux\\[\\e[0m\\]:\\[\\e[1;36m\\]\\w\\[\\e[0m\\]\\$ '
alias netdevbot='python "$HOME/NetDevBot-CLI/main.py" --cli'
alias cyberlab='python "$HOME/NetDevBot-CLI/main.py" --theme'
"""


def _ensure_shell_source(rc_path: Path) -> None:
    """Add an idempotent source block for the Cyber Lab prompt theme."""
    existing = rc_path.read_text(encoding="utf-8") if rc_path.exists() else ""
    if THEME_MARKER_START in existing:
        return
    block = (
        f"\n{THEME_MARKER_START}\n"
        '[ -f "$HOME/.netdevbot-theme.sh" ] && . "$HOME/.netdevbot-theme.sh"\n'
        f"{THEME_MARKER_END}\n"
    )
    _backup_once(rc_path)
    _write_text(rc_path, existing.rstrip() + "\n" + block)


def install_termux_theme(home: Path | None = None) -> dict[str, Path]:
    """Install the optional Termux colours, extra keys and prompt theme.

    Existing files are merged where possible and backed up once with a
    ``.bak`` suffix. The function is idempotent: running it again does
    not duplicate the extra-keys line or shell source block.
    """
    home_dir = (home or Path.home()).expanduser()
    termux_dir = home_dir / ".termux"
    properties_path = termux_dir / "termux.properties"
    colors_path = termux_dir / "colors.properties"
    theme_script_path = home_dir / ".netdevbot-theme.sh"
    bashrc_path = home_dir / ".bashrc"

    _merge_property_file(
        properties_path,
        {"extra-keys": EXTRA_KEYS_LINE},
    )
    _merge_property_file(
        colors_path,
        {
            "background": "background=#000000",
            "foreground": "foreground=#00FF41",
            "cursor": "cursor=#00FF41",
            "color0": "color0=#000000",
            "color1": "color1=#FF003C",
            "color2": "color2=#00FF41",
            "color3": "color3=#F5FF00",
            "color4": "color4=#00E5FF",
            "color5": "color5=#FF00E5",
            "color6": "color6=#00FFD5",
            "color7": "color7=#E8FFE8",
            "color8": "color8=#005F1F",
            "color9": "color9=#FF4D6D",
            "color10": "color10=#39FF14",
            "color11": "color11=#FFFF66",
            "color12": "color12=#33CCFF",
            "color13": "color13=#FF66FF",
            "color14": "color14=#66FFE3",
            "color15": "color15=#FFFFFF",
        },
    )

    theme_script = _theme_shell_script()
    if (
        not theme_script_path.exists()
        or theme_script_path.read_text(encoding="utf-8") != theme_script
    ):
        _backup_once(theme_script_path)
        _write_text(theme_script_path, theme_script)
    theme_script_path.chmod(0o644)

    _ensure_shell_source(bashrc_path)
    zshrc_path = home_dir / ".zshrc"
    if zshrc_path.exists():
        _ensure_shell_source(zshrc_path)

    return {
        "termux_properties": properties_path,
        "colors": colors_path,
        "theme_script": theme_script_path,
        "bashrc": bashrc_path,
    }
