"""Read timestamp attributes from allocated system file metadata only."""

from datetime import datetime, timezone
from io import BytesIO
import re

from dissect.ntfs import NTFS

SLUG = "disk"
TITLE = "NTFS · System file timestamps"
SOURCES = {
    "mft": {
        "title": "Plaso · NTFS Master File Table sample",
        "url": "https://raw.githubusercontent.com/log2timeline/plaso/34d63daad1beee52006f93de75ff17934700e3af/test_data/MFT",
        "sha256": "c78f4968345b70783fbf6573d86c4bf300295ae26ddde4033dd1037b802e13c1",
        "description": "Allocated DLL and driver records in MFT segments 178–254. Each attribute retains four timestamps.",
    }
}
LIMITATIONS = [
    "This is a bounded metadata sample. No file contents, full paths or user records are extracted.",
    "Timestamp differences alone establish neither execution nor intentional manipulation.",
    "Times may predate the volume. Normalized UTC truncates to microseconds. Original 100 ns ticks are preserved.",
]
FIELDS = {"created": "creation_time_ns", "modified": "last_modification_time_ns",
          "changed": "last_change_time_ns", "accessed": "last_access_time_ns"}


def _time(ns: int):
    seconds, rem = divmod(ns, 10**9)
    stamp = datetime.fromtimestamp(seconds, timezone.utc).strftime("%Y-%m-%dT%H:%M:%S")
    return f"{stamp}.{rem // 100:07d}Z"


def project(inputs):
    volume = NTFS(mft=BytesIO(inputs["mft"]))
    output = []
    for record in volume.mft.segments(178, 254):
        attr = record.attributes
        if not record.header.Flags & 1 or not attr.STANDARD_INFORMATION or not attr.FILE_NAME:
            continue
        name = attr.FILE_NAME[0].file_name
        if not re.fullmatch(r"[a-zA-Z0-9_]+[.](dll|sys)", name, re.IGNORECASE):
            continue
        for family, data in (("$STANDARD_INFORMATION", attr.STANDARD_INFORMATION[0]),
                             ("$FILE_NAME", attr.FILE_NAME[0])):
            for label, field in FIELDS.items():
                ns = getattr(data, field)
                output.append({
                    "host": "VOLUME-01", "source": SLUG, "kind": "file_metadata",
                    "object": name, "timestamp": _time(ns), "time_meaning": f"{family} {label}",
                    "details": {"input_key": "mft", "source_locator": f"record:{record.segment}/{family}[0]/{label}",
                                "attribute": family, "record": record.segment, "sequence": record.header.SequenceNumber,
                                "field": label, "unix_ns": str(ns)},
                })
    return output
