"""Multi-language IBM z/OS Cryptography Bill of Materials (CBOM) platform."""

from importlib.metadata import PackageNotFoundError, version

try:
    __version__ = version("cbom-zos")
except PackageNotFoundError:
    __version__ = "0.0.0.dev0"

__all__ = ["__version__"]
