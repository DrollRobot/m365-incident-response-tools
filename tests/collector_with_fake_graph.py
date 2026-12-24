"""The collector process with a fake tenant: ``python -m tests.collector_with_fake_graph FOLDER``.

The tenant is in ``tenant.json``, next to the folder that holds the cases.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

from m365_incident_response_tools.collector.__main__ import main
from tests.fake_graph import FakeSession

if __name__ == "__main__":
    folder = Path(sys.argv[1])
    tenant = json.loads((folder.parent.parent / "tenant.json").read_text("utf-8"))
    sys.exit(main([str(folder)], make_session=lambda _: FakeSession(**tenant)))
