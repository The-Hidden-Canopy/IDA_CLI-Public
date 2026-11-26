"""Static public metadata; no workspace or network access."""
import json
from ask_ida_cli import __version__
from ask_ida_cli import cli

def test_about_returns_only_static_metadata(monkeypatch, capsys):
    def forbidden(*args, **kwargs):
        raise AssertionError("about must not resolve settings")
    monkeypatch.setattr(cli, "_settings", forbidden)
    assert cli.main(["about", "--json"]) == 0
    assert json.loads(capsys.readouterr().out) == {
        "schema": "ida-cli-about.v1", "product": "IDA_CLI-Public",
        "version": __version__, "interface": "command_line",
        "release_status": "not_checked",
    }

def test_about_human_does_not_claim_latest(capsys):
    assert cli.main(["about"]) == 0
    assert "Release status: not checked" in capsys.readouterr().out
