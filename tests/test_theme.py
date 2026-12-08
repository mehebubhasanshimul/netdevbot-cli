"""Unit tests for the Cyber Lab Matrix Termux theme."""

from io import StringIO

from rich.console import Console

from utils.theme import (
    EXTRA_KEYS_LINE,
    HOODED_MATRIX_ART,
    THEME_MARKER_START,
    SystemInfo,
    collect_system_info,
    install_termux_theme,
    render_cyber_lab,
)


def _sample_info() -> SystemInfo:
    return SystemInfo(
        os_label="Android 14 (aarch64)",
        termux_label="v0.118.0",
        kernel="6.1.75-android14",
        uptime="00:21:17",
        shell="bash 5.2.37",
        cpu="8 Cores",
        ram="1.04 GB / 3.68 GB",
        storage="28 GB / 45 GB",
        network="Connected",
        modules="12 Active",
        prompt="MEHEBUB@Termux:~$",
    )


def test_collect_system_info_has_dashboard_fields():
    info = collect_system_info(probe_network=False)
    assert info.os_label
    assert info.kernel
    assert info.uptime
    assert info.shell
    assert info.cpu
    assert info.modules.endswith("Active")
    assert "@" in info.prompt


def test_hooded_matrix_art_is_human_bust_sized_for_termux():
    lines = HOODED_MATRIX_ART.splitlines()
    assert len(lines) >= 30
    assert max(len(line) for line in lines) <= 72
    # Face shadow with eyes, plus broad shoulders near the bottom.
    assert "$$      $$" in HOODED_MATRIX_ART
    assert lines[-1].count("$") >= 55


def test_render_cyber_lab_contains_theme_features():
    output = StringIO()
    console = Console(file=output, width=100, force_terminal=False)
    render_cyber_lab(console, _sample_info(), probe_network=False)
    text = output.getvalue()

    assert "MEHEBUB@Termux:~$" in text
    assert "MEHEBUB HASAN SHIMUL" in text
    assert "CYBER LAB" in text
    assert "Android 14 (aarch64)" in text
    assert "Ethical Hacking | Linux | Networking | Cyber Security" in text
    assert "Tools Loaded" in text
    assert "Ready for Next Mission" in text
    assert "Authorized & educational use only" in text


def test_install_termux_theme_writes_extra_keys_colours_and_prompt(tmp_path):
    paths = install_termux_theme(tmp_path)

    properties = paths["termux_properties"].read_text(encoding="utf-8")
    colors = paths["colors"].read_text(encoding="utf-8")
    theme_script = paths["theme_script"].read_text(encoding="utf-8")
    bashrc = paths["bashrc"].read_text(encoding="utf-8")

    assert EXTRA_KEYS_LINE in properties
    assert "background=#000000" in colors
    assert "foreground=#00FF41" in colors
    assert "MEHEBUB@Termux" in theme_script
    assert THEME_MARKER_START in bashrc
    assert ".netdevbot-theme.sh" in bashrc


def test_install_termux_theme_is_idempotent_and_preserves_settings(tmp_path):
    termux_dir = tmp_path / ".termux"
    termux_dir.mkdir()
    properties_path = termux_dir / "termux.properties"
    properties_path.write_text(
        "bell-character=ignore\n"
        "extra-keys = [['TAB']]\n",
        encoding="utf-8",
    )
    bashrc_path = tmp_path / ".bashrc"
    bashrc_path.write_text("export EDITOR=nano\n", encoding="utf-8")

    install_termux_theme(tmp_path)
    install_termux_theme(tmp_path)

    properties = properties_path.read_text(encoding="utf-8")
    bashrc = bashrc_path.read_text(encoding="utf-8")

    assert "bell-character=ignore" in properties
    assert properties.count("extra-keys =") == 1
    assert EXTRA_KEYS_LINE in properties
    assert "export EDITOR=nano" in bashrc
    assert bashrc.count(THEME_MARKER_START) == 1
    assert (termux_dir / "termux.properties.bak").exists()
    assert (tmp_path / ".bashrc.bak").exists()
