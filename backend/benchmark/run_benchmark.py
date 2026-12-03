import json
from pathlib import Path

from app.services.scan_service import scan_path

APP_DIR = Path(__file__).resolve().parent / "vulnerable_app"


def main():
    expected = json.loads((APP_DIR / "expected.json").read_text())
    result = scan_path(APP_DIR)

    found = {(f.file_path, f.line_number, f.tool) for f in result.findings}
    wanted = {(e["file"], e["line"], e["tool"]) for e in expected}

    detected = wanted & found
    missed = wanted - found
    extra = {x for x in found - wanted if x[2] != "osv" or x[0] != "requirements.txt"}

    print(f"Planted flaws:  {len(wanted)}")
    print(f"Detected:       {len(detected)}")
    print(f"Missed:         {len(missed)}")
    print(f"Extra findings: {len(extra)}")
    print(f"Recall:         {len(detected) / len(wanted):.0%}")
    print(f"Tool errors:    {result.errors or 'none'}")
    for m in sorted(missed, key=str):
        print("  MISSED:", m)
    for x in sorted(extra, key=str):
        print("  EXTRA: ", x)


if __name__ == "__main__":
    main()