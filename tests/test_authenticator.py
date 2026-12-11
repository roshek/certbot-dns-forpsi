from importlib.metadata import version

from certbot_dns_forpsi import Authenticator
from certbot_dns_forpsi import __version__


def test_version_comes_from_package_metadata() -> None:
    assert __version__ == version("certbot-dns-forpsi")


def test_plugin_describes_forpsi() -> None:
    assert "Forpsi" in Authenticator.description
