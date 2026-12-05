import json
import sys
import time

MANIFEST = {
    "name": "faulty",
    "version": "0.1.0",
    "contract": 1,
    "layer": "test",
    "event_types": ["test.decision"],
    "config_keys": [],
}


if sys.argv[-1:] == ["manifest"]:
    manifest = dict(MANIFEST)
    if sys.argv[1] == "mismatch":
        manifest["contract"] = 2
    print(json.dumps(manifest))
    raise SystemExit(0)

mode = sys.argv[1]
for line in sys.stdin:
    request = json.loads(line)
    if mode == "crash":
        raise SystemExit(1)
    if mode == "timeout":
        time.sleep(10)
        continue
    if mode == "bad-json":
        print("{invalid", flush=True)
        continue
    if mode == "wrong-id":
        print(
            json.dumps(
                {
                    "type": "status_result",
                    "id": "wrong-id",
                    "status": "ready",
                }
            ),
            flush=True,
        )
        continue
    if request["type"] == "start":
        response = {"type": "status_result", "id": request["id"], "status": "ready"}
    elif mode == "bad-event":
        response = {
            "type": "decision",
            "id": request["id"],
            "decision": [],
            "rule_id": None,
            "reason": "bad",
            "events": [],
        }
    elif mode == "oversized":
        response = {"type": "status_result", "id": request["id"], "status": "x" * 512}
    elif request["type"] == "status":
        response = {"type": "status_result", "id": request["id"], "status": "ready"}
    elif request["type"] == "stop":
        response = {"type": "stopped", "id": request["id"]}
    else:
        response = {
            "type": "decision",
            "id": request["id"],
            "decision": "deny",
            "rule_id": None,
            "reason": "fixture",
            "events": [],
        }
    print(json.dumps(response), flush=True)
    if request["type"] == "stop":
        break
