"""Include the dependency license metadata and published license files in the OCI image."""

import json
import shutil
import sys
from pathlib import Path


def collect(metadata_path: Path, destination: Path) -> None:
    metadata = json.loads(metadata_path.read_text(encoding="utf-8"))
    resolved = {package["id"] for package in metadata["resolve"]["nodes"]}
    destination.mkdir(parents=True, exist_ok=True)
    licenses = ["Package\tVersion\tLicense\tSource"]
    for package in sorted(metadata["packages"], key=lambda item: (item["name"], item["version"])):
        if package["id"] not in resolved or not package["source"]:
            continue
        name, version = package["name"], package["version"]
        licenses.append(
            "\t".join((name, version, package["license"] or "See license file", package["source"]))
        )
        root = Path(package["manifest_path"]).parent
        files = {
            entry
            for entry in root.iterdir()
            if entry.is_file()
            and entry.name.upper().startswith(("LICENSE", "LICENCE", "COPYING", "NOTICE", "COPYRIGHT", "UNLICENSE"))
        }
        license_file = package.get("license_file")
        if license_file:
            files.add(root / license_file)
        if files:
            directory = destination / (name + "-" + version)
            directory.mkdir()
            for file in sorted(files):
                shutil.copyfile(file, directory / file.name)
    (destination / "dependencies.tsv").write_text("\n".join(licenses) + "\n", encoding="utf-8")


if __name__ == "__main__":
    collect(Path(sys.argv[1]), Path(sys.argv[2]))
