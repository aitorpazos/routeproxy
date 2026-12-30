"""Package the locked TUN adapter's upstream license/notice files without fetching."""

import json
from pathlib import Path
import shutil
import sys


metadata = json.load(sys.stdin)
adapters = [p for p in metadata["packages"] if p["name"] == "ipstack" and p["version"] == "1.0.0"]
if len(adapters) != 1 or not (adapters[0]["source"] or "").startswith("registry+"):
    raise SystemExit("Expected one registry-pinned ipstack 1.0.0 in the integrated lockfile")
package = adapters[0]
license_name = package["license"] or ""
allowed = {"MIT", "Apache-2.0", "BSD-2-Clause", "BSD-3-Clause"}
if not set(license_name.replace("/", " OR ").replace(" AND ", " OR ").split(" OR ")) <= allowed:
    raise SystemExit(f"Review the ipstack license before packaging: {license_name}")
manifest_dir = Path(package["manifest_path"]).parent
legal = {p for p in manifest_dir.iterdir() if p.is_file() and p.name.upper().startswith(("LICENSE", "COPYING", "NOTICE"))}
if package["license_file"]:
    legal.add(manifest_dir / package["license_file"])
if not legal:
    raise SystemExit("No ipstack license files found in the pre-provisioned Cargo source")
destination = Path(sys.argv[1]) / "third-party" / "ipstack-1.0.0"
destination.mkdir(parents=True, exist_ok=True)
for path in sorted(legal):
    shutil.copyfile(path, destination / path.name)
(destination / "ATTRIBUTION.txt").write_text(f"ipstack 1.0.0\nLicense: {license_name}\n", encoding="utf-8")
