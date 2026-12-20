"""Build the copyable ThreadCast executable using only the standard library."""
import tempfile
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def build(output):
    output.parent.mkdir(parents=True, exist_ok=True)
    package = ROOT / "threadcast_core"
    # Include code and its licence: never bundle a deployment INI, credentials or caches.
    with tempfile.TemporaryDirectory(dir=output.parent) as tmp:
        staged = Path(tmp) / "threadcast.pyz"
        with zipfile.ZipFile(staged, "w", compression=zipfile.ZIP_DEFLATED) as archive:
            for source in sorted(package.rglob("*.py")):
                archive.write(source, source.relative_to(ROOT))
            archive.write(ROOT / "LICENSE", "LICENSE")
            archive.writestr("__main__.py", "import sys\nfrom pathlib import Path\n"
                             "from threadcast_core.cli import main\n"
                             "raise SystemExit(main(default_config=Path(sys.argv[0]).resolve()"
                             ".with_name('threadcast.ini')))\n")
        staged.replace(output)


if __name__ == "__main__":
    target = ROOT / "dist" / "threadcast.pyz"
    build(target)
    print(target)
