import socket
import sys

import pytest

import tokendiet
from tokendiet import __main__ as cli


def test_version(capsys):
    with pytest.raises(SystemExit) as stop:
        cli.main(["--version"])
    assert stop.value.code == 0 and tokendiet.__version__ in capsys.readouterr().out


def test_missing_folder(tmp_path, capsys):
    assert cli.main([str(tmp_path / "nope"), "--no-open"]) == 2
    assert "не найдена" in capsys.readouterr().err


def test_file_instead_of_folder(tmp_path):
    (tmp_path / "a.txt").write_text("x")
    assert cli.main([str(tmp_path / "a.txt"), "--no-open"]) == 2


def test_port_is_loopback_and_exclusive():
    first = cli.bind(None)
    try:
        host, port = first.getsockname()
        assert host == "127.0.0.1" and cli.FIRST_PORT <= port < cli.FIRST_PORT + cli.PORT_ATTEMPTS
        with pytest.raises(SystemExit):
            cli.bind(port)
        second = cli.bind(None)
        assert second.getsockname()[1] > port
        second.close()
        if sys.platform == "win32":
            with socket.socket() as thief:
                thief.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                with pytest.raises(OSError):
                    thief.bind((host, port))
    finally:
        first.close()


@pytest.mark.parametrize("value", ["0", "70000", "x"])
def test_bad_port(value):
    with pytest.raises(SystemExit):
        cli.parse_args(["--port", value])


def test_window_falls_back_to_browser(monkeypatch):
    opened = []
    monkeypatch.setattr(cli.webbrowser, "open", opened.append)
    monkeypatch.setattr(cli, "find_browser", lambda: None)
    cli.open_window("http://127.0.0.1:1/", tab=False)
    monkeypatch.setattr(cli, "find_browser", lambda: pytest.fail("--tab не ищет браузер"))
    cli.open_window("http://127.0.0.1:2/", tab=True)
    assert opened == ["http://127.0.0.1:1/", "http://127.0.0.1:2/"]
