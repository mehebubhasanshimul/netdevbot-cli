"""Tests for the Telegram inline button menu."""


from bot.handlers import (
    _TOOL_HANDLERS,
    CREDIT_NAME,
    PROMPTS,
    back_keyboard,
    developer_card,
    developer_keyboard,
    main_menu_keyboard,
    monitor_menu_keyboard,
    welcome_box,
)


def _all_buttons(markup):
    return [b for row in markup.inline_keyboard for b in row]


def _callback_datas(markup):
    return [b.callback_data for b in _all_buttons(markup) if b.callback_data]


def test_main_menu_has_every_tool_plus_developer():
    datas = _callback_datas(main_menu_keyboard())
    for tool in ("check", "ssl", "headers", "port", "ping", "ipinfo",
                 "scrape", "osint", "password", "export", "monitor",
                 "developer", "help", "share"):
        assert f"menu:{tool}" in datas, tool


def test_back_keyboard_returns_to_main_menu():
    assert _callback_datas(back_keyboard()) == ["menu:main"]


def test_monitor_menu_has_list_add_remove_and_back():
    datas = _callback_datas(monitor_menu_keyboard())
    assert "monitor:list" in datas
    assert "monitor:add" in datas
    assert "monitor:remove" in datas
    assert "menu:main" in datas


def test_developer_keyboard_has_project_links():
    urls = [b.url for b in _all_buttons(developer_keyboard()) if b.url]
    assert any("bd-automated-tools.vercel.app" in u for u in urls)
    assert any("github.com/mehebubhasanshimul" in u for u in urls)
    assert any("wa.me" in u for u in urls)


def test_developer_card_has_name_and_credit():
    card = developer_card()
    assert CREDIT_NAME in card
    assert "Shibnath Telecom" in card


def test_every_menu_tool_has_prompt_and_handler():
    for tool in ("check", "ssl", "headers", "port", "ping", "ipinfo",
                 "scrape", "osint", "password"):
        assert tool in PROMPTS, tool
        assert tool in _TOOL_HANDLERS, tool
    assert "monitor_add" in PROMPTS and "monitor_remove" in PROMPTS


def test_welcome_box_mentions_buttons():
    assert "বাটন" in welcome_box()


def test_callback_data_within_telegram_limit():
    for markup in (main_menu_keyboard(), back_keyboard(),
                   monitor_menu_keyboard(), developer_keyboard()):
        for data in _callback_datas(markup):
            assert len(data.encode()) <= 64, data
