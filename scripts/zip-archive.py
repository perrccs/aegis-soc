"""Create a matching Linux ZIP from a trusted, freshly built release tarball."""
from pathlib import Path
import stat
import sys
import tarfile
import zipfile


def package(base):
    # Use the tar manifest and normalized modes so both formats ship identical files.
    with tarfile.open(base + ".tar.gz", "r:gz") as source, zipfile.ZipFile(
        base + ".zip", "x", compression=zipfile.ZIP_DEFLATED
    ) as dest:
        for member in source:
            if member.isdir():
                continue
            path = Path(member.name)
            if not member.isfile() or path.is_absolute() or ".." in path.parts:
                raise ValueError(f"unexpected archive entry: {member.name}")
            entry = zipfile.ZipInfo(member.name)
            entry.create_system = 3  # Unix
            entry.external_attr = (stat.S_IFREG | (member.mode & 0o777)) << 16
            with source.extractfile(member) as stream:
                dest.writestr(entry, stream.read(), compress_type=zipfile.ZIP_DEFLATED)


if __name__ == "__main__":
    package(sys.argv[1])
