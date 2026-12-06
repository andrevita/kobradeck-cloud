"""Tests for the Maker Vita ACE colour-mapping additions.

Run: python3 -I tests/ace_test.py
"""

import importlib.util
import os
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import orca_stub  # noqa: E402

sys.modules["orca"] = orca_stub
spec = importlib.util.spec_from_file_location(
    "anycubic_plugin_ace", os.path.join(os.path.dirname(HERE), "plugin.py"))
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)
TMP = tempfile.mkdtemp()
m.STATE_PATH = os.path.join(TMP, "state.json")
m.LIBRARY_PATH = os.path.join(TMP, "library.json")
m.QUEUE_PATH = os.path.join(TMP, "queue.json")
m.COSTS_PATH = os.path.join(TMP, "costs.json")
m.PENDING_PATH = os.path.join(TMP, "pending.json")
m.LIVE_PATH = os.path.join(TMP, "live.json")
m.LEADER_LOCK_PATH = os.path.join(TMP, ".conexao.lock")

X1 = {"id": 1, "name": "X-1", "multi_color_box": [{"slots": [
    {"index": 0, "type": "PLA", "color": [33, 39, 33], "consumables_percent": 100},
    {"index": 1, "type": "PLA", "color": [239, 240, 241]},
    {"index": 2, "type": "PLA Silk", "color": [253, 219, 39]},
    {"index": 3, "type": "PETG", "color": [33, 39, 33]},
]}]}

SINGLE_PETG = (b"; HEADER_BLOCK_START\n; filament: 1\n; HEADER_BLOCK_END\nG28\nG1 X1\n"
               b"; filament_colour = #26A69A\n; filament_type = PETG\n"
               b"; filament used [g] = 143.31\n"
               b'; filament_settings_id = "Generic PETG @Anycubic Kobra X 0.4 nozzle"\n')

FOUR = (b"; filament: 1,2,3,4\nG28\nT1\nG1\nT2\nT3\n"
        b"; filament_colour = #FFFFFF;#202020;#F5D020;#1E90FF\n"
        b"; filament_type = PLA;PLA;PLA Silk;PLA\n"
        b"; filament used [g] = 10.5, 3.2, 1.1, 0.4\n")

UNUSED = (b"G28\nT0\nT2\n; filament_colour = #FF0000;#00FF00;#0000FF\n"
          b"; filament_type = PLA;PLA;PLA\n; filament used [g] = 5, 0, 2\n")


def main():
    slots = m.ace_slots(X1)
    assert [s["index"] for s in slots] == [0, 1, 2, 3], slots
    assert slots[3]["type"] == "PETG" and slots[3]["loaded"], slots

    fil = m.gcode_filaments(SINGLE_PETG)
    assert len(fil) == 1 and fil[0]["type"] == "PETG" and fil[0]["grams"] == 143.31, fil
    assert m.suggest_mapping(fil, slots) == [3], "PETG must go to the PETG slot"
    info = m.build_ams_info(fil, [3], slots)
    entry = info["ams_box_mapping"][0]
    assert info["use_ams"] is True
    assert entry["paint_index"] == 0 and entry["ams_index"] == 3, entry
    assert entry["material_type"] == "PETG" and entry["ams_color"] == [33, 39, 33], entry
    print("single PETG → slot 4: OK")

    four = m.gcode_filaments(FOUR)
    assert [f["paint_index"] for f in four] == [0, 1, 2, 3], four
    mapping = m.suggest_mapping(four, slots)
    assert mapping[:3] == [1, 0, 2], mapping
    warns = m.mapping_warnings(four, slots, mapping)
    assert any("Cor 4" in w for w in warns), warns
    print("four colours:", mapping, "warnings:", len(warns), "OK")

    unused = m.gcode_filaments(UNUSED)
    assert [f["paint_index"] for f in unused] == [0, 2], unused
    print("unused filament skipped: OK")

    assert m.build_ams_info(fil, [m.EXTERNAL_SLOT], slots) is None
    assert m.gcode_filaments(b"G28\n") == []
    print("external / no colours: OK")

    # pending flow (cloud calls stubbed)
    calls = []
    m.get_printers = lambda: [dict(X1, device_status=1), {"id": 2, "name": "X-2", "device_status": 1,
                              "multi_color_box": X1["multi_color_box"]}]
    m.get_projects = lambda limit=20: []
    m._send_start_order = lambda file_id, printer, token, ams_info=None: (
        calls.append((file_id, printer["id"], ams_info)) or (True, "ok"))
    with m.STATE.lock:
        m.STATE.printer = dict(X1)
        m.STATE.workbench_token = "t"
        m.STATE.token_exp = 4102444800
    pend = m.queue_pending_print(77, "suporte.gcode", SINGLE_PETG)
    snap = m.pending_snapshot()
    assert snap["mapping"] == [3], snap
    ok, msg = m.confirm_pending("wrong-id", [3])
    assert not ok
    ok, msg = m.confirm_pending(pend["id"], [3])
    assert ok and "slot 4" in msg, msg
    assert calls[-1][0] == 77 and calls[-1][2]["ams_box_mapping"][0]["ams_index"] == 3, calls
    assert m.pending_snapshot() is None
    print("pending confirm: OK")

    # library: the upload was filed, with the confirmed mapping remembered
    items = m.library_items()
    assert len(items) == 1 and items[0]["file_id"] == 77 and items[0]["mapping"] == [3], items
    assert items[0]["prints"] == 1
    lib_id = items[0]["id"]
    m.library_add(78, "suporte.gcode", SINGLE_PETG)      # re-upload replaces, no duplicate
    assert len(m.library_items()) == 1 and m.library_items()[0]["file_id"] == 78
    print("library add/dedupe/mapping memory: OK")

    # queue: saved mapping fits → starts directly on X-2 without changing selection
    ok, _ = m.queue_add(lib_id, target="2", copies=2)
    assert ok and m.queue_items()[0]["copies"] == 2
    ok, msg = m.queue_release(2)
    assert ok and calls[-1][1] == 2 and calls[-1][0] == 78, (msg, calls)
    assert m.queue_items()[0]["copies"] == 1
    assert m.STATE.printer["id"] == 1, "release must not change the selected printer"
    # busy printer refuses
    m.get_projects = lambda limit=20: [{"printer_id": 2, "print_status": 1, "settings": "{\"progress\": 40}"}]
    ok, msg = m.queue_release(2)
    assert not ok and "imprimindo" in msg, msg
    m.get_projects = lambda limit=20: []
    # mapping no longer valid (slot 4 now PLA) → colour card instead of printing
    changed = {"id": 2, "name": "X-2", "device_status": 1, "multi_color_box": [{"slots": [
        {"index": 0, "type": "PLA", "color": [1, 1, 1]}, {"index": 1, "type": "PETG", "color": [9, 9, 9]},
        {"index": 2, "type": "PLA", "color": [2, 2, 2]}, {"index": 3, "type": "PLA", "color": [3, 3, 3]}]}]}
    m.get_printers = lambda: [dict(X1, device_status=1), changed]
    n = len(calls)
    ok, msg = m.queue_release(2)
    assert ok and len(calls) == n and m.pending_snapshot()["mapping"] == [1], (msg, m.pending_snapshot())
    ok, msg = m.confirm_pending(m.pending_snapshot()["id"], [1])
    assert ok and calls[-1][1] == 2 and m.queue_items() == [], (msg, m.queue_items())
    print("queue release/busy/changed mapping: OK")

    assert m._parse_duration("3h 58m 42s") == 14322
    assert m.library_delete(lib_id) and m.library_items() == []
    assert m.cancel_pending() is False
    print("duration + delete: OK")
    # switching printers drops the previous printer's MQTT reports
    with m.STATE.lock:
        m.STATE.printer = {"id": 1, "name": "X-1"}
        m.STATE.print_payload = {"filename": "other.gcode"}
        m.STATE.status_payload = {"x": 1}
    m.select_printer({"id": 2, "name": "X-2"})
    assert m.STATE.print_payload is None and m.STATE.status_payload is None
    print("printer switch clears stale reports: OK")
    # MQTT connects without the ('', 0) bind OrcaSlicer cannot remember
    import socket as _socket
    seen = []

    class FakeClient:
        _host, _port, _connect_timeout = "mqtt.example", 8883, 5.0
        _bind_address, _bind_port = "", 0

        def _get_proxy(self):
            return None

        def _create_socket_connection(self):
            seen.append("original")

    saved = _socket.create_connection
    _socket.create_connection = lambda addr, timeout=None, source_address=None: seen.append(
        (addr, source_address))
    try:
        fake = FakeClient()
        m._skip_wildcard_bind(fake)
        fake._create_socket_connection()
    finally:
        _socket.create_connection = saved
    assert seen == [(("mqtt.example", 8883), None)], seen
    print("mqtt connects without empty bind: OK")
    # cost calculator: Maker Vita defaults (R$100/kg, 10% falha, markup 3x)
    c = m.cost_of(143.31, 18360)
    assert c["material"] == 14.33 and c["gross"] == 15.76 and c["price"] == 47.29, c
    m.cost_update({"power_w": "150", "kwh_price": "1,10", "deprec_per_hour": 0.5,
                   "markup": -2, "bogus": 1})
    cfg = m.cost_settings()
    assert cfg["markup"] == 3.0 and "bogus" not in cfg and cfg["kwh_price"] == 1.1, cfg
    c = m.cost_of(143.31, 18360)
    assert c["energy"] == 0.84 and c["deprec"] == 2.55 and c["price"] == 58.48, c
    print("cost calculator: OK")
    # slice event → cost card data
    import types, time as _time
    fixture = os.path.join(HERE, "fixtures", "sample.3669.1.gcode")
    if os.path.exists(fixture):
        m.orca.LifecycleEvent = types.SimpleNamespace(SliceStarted="start", GCodeExportFinished="done")
        m.orca.LifecycleEvtCode = types.SimpleNamespace(Ok="ok", Error="err")
        page = m.AnycubicCloudPage()
        page._posted_local = []
        page.on_lifecycle_event("start", types.SimpleNamespace(code="ok", msg="", name=""))
        assert m.STATE.last_slice.get("slicing") is True
        page.on_lifecycle_event("done", types.SimpleNamespace(code="ok", msg=fixture, name="CUBO INFINITO 2"))
        deadline = _time.time() + 5
        while _time.time() < deadline and not (m.STATE.last_slice or {}).get("path"):
            _time.sleep(0.05)
        sl = m.STATE.last_slice
        assert sl["plate"] == 1 and sl["seconds"] == 14322 and sl["grams"] == 69.04, sl
        assert sl["name"] == "CUBO INFINITO 2" and sl["thumb"].startswith("data:image/png") and not sl["slicing"]
        assert m.build_status()["last_slice"]["grams"] == 69.04
        print("slice event cost card: OK")
    else:
        print("slice event cost card: skipped (no fixture)")
    # per-object split: 2 identical keychains + 1 bigger stand, shared purge
    lines = ["M83", "G1 X0 Y0 E20 ; purge outside objects"]
    for name, mm in (("chaveiro.stl id:0 copy 0", 10), ("chaveiro.stl id:1 copy 0", 10),
                     ("suporte.stl id:2 copy 0", 30)):
        lines += ["; printing object " + name, "G1 X1 Y1 E%d" % mm, "G1 E-0.8", "G1 E0.8",
                  "; stop printing object " + name]
    objs = m.gcode_objects("\n".join(lines).encode(), 100.0, 5000)
    by = {o["name"]: o for o in objs}
    assert by["chaveiro"]["count"] == 2 and by["chaveiro"]["grams"] == 20.0, objs
    assert by["suporte"]["count"] == 1 and by["suporte"]["grams"] == 60.0, objs
    assert by["suporte"]["seconds"] == 3000, objs
    assert objs[0]["name"] == "chaveiro"            # most copies first
    abs_lines = ["M82", "G92 E0", "; printing object a id:0 copy 0", "G1 X1 E5",
                 "; stop printing object a id:0 copy 0", "; printing object b id:1 copy 0",
                 "G1 X2 E15", "; stop printing object b id:1 copy 0"]
    objs = m.gcode_objects("\n".join(abs_lines).encode(), 30.0, None)
    assert [o["grams"] for o in sorted(objs, key=lambda o: o["name"])] == [10.0, 20.0], objs
    print("per-object cost split: OK")
    # switching printers stops the old printer's camera first
    import time as _t2
    order = []
    saved = (m.webcam_active, m.webcam_stop, m.select_printer_by_id, m.start_monitoring_for_selection)
    m.webcam_active = lambda: True
    m.webcam_stop = lambda: order.append(("stop", m.STATE.printer.get("id")))
    m.select_printer_by_id = lambda pid: order.append(("select", pid)) or {"id": pid, "name": "X-2"}
    m.start_monitoring_for_selection = lambda: (True, "ok")
    try:
        with m.STATE.lock:
            m.STATE.printer = {"id": 1, "name": "X-1"}
        pg = m.AnycubicCloudPage()
        pg._posted_local = []
        pg._pick_printer_async(2)
        deadline = _t2.time() + 3
        while _t2.time() < deadline and len(order) < 2:
            _t2.sleep(0.02)
        assert order == [("stop", 1), ("select", 2)], order
        assert any(isinstance(x, dict) and x.get("type") == "webcam" and x.get("state") == "idle"
                   for x in pg._posted_local)
    finally:
        m.webcam_active, m.webcam_stop, m.select_printer_by_id, m.start_monitoring_for_selection = saved
    print("camera stops on printer switch: OK")
    # ---- two OrcaSlicer windows ------------------------------------------------
    import subprocess, json as _json
    m.get_printers = lambda: [dict(X1, device_status=1)]
    m.get_projects = lambda limit=20: []
    starts = []
    m.start_print_on = lambda pid, fid, ams_info=None: starts.append(fid) or (True, "ok")
    with m.STATE.lock:
        m.STATE.printer = dict(X1)
    pend = m.create_pending(501, "duas_janelas.gcode", m.gcode_filaments(SINGLE_PETG), printer_id=1)
    with m.STATE.lock:
        m.STATE.pending = None            # "the other window" never saw it in memory
    assert m.pending_snapshot()["id"] == pend["id"], "pending must be shared through the file"
    ok, msg = m.confirm_pending(pend["id"], [3])
    assert ok and starts == [501], (ok, msg, starts)
    ok, msg = m.confirm_pending(pend["id"], [3])
    assert not ok and "outra janela" in msg and starts == [501], msg
    assert m.pending_snapshot() is None
    pend = m.create_pending(502, "falha.gcode", [], printer_id=1)
    m.start_print_on = lambda pid, fid, ams_info=None: (False, "offline")
    ok, msg = m.confirm_pending(pend["id"], [])
    assert not ok and m.pending_snapshot()["id"] == pend["id"], "a failed start keeps the print held"
    m.cancel_pending()
    print("pending shared between windows (single start): OK")

    with open(m.LIBRARY_PATH, "w", encoding="utf-8") as fh:
        _json.dump([{"id": "ext1", "name": "da outra janela", "file_id": 9, "filaments": []}], fh)
    os.utime(m.LIBRARY_PATH, None)
    assert any(it["id"] == "ext1" for it in m.library_items()), m.library_items()
    with open(m.COSTS_PATH, "w", encoding="utf-8") as fh:
        _json.dump({"markup": 4.5}, fh)
    os.utime(m.COSTS_PATH, (os.stat(m.COSTS_PATH).st_atime, os.stat(m.COSTS_PATH).st_mtime + 2))
    assert m.cost_settings()["markup"] == 4.5, m.cost_settings()
    print("library/costs follow the other window: OK")

    assert m.is_leader() is True
    child = subprocess.run([sys.executable, "-c",
        "import fcntl,os,sys; fd=os.open(sys.argv[1], os.O_RDWR|os.O_CREAT)\n"
        "try:\n fcntl.flock(fd, fcntl.LOCK_EX|fcntl.LOCK_NB); print('got')\n"
        "except OSError:\n print('busy')", m.LEADER_LOCK_PATH], capture_output=True, text=True)
    assert child.stdout.strip() == "busy", child.stdout + child.stderr
    print("one live connection per computer (lock): OK")

    svc = m.MqttService()
    svc.running = True
    svc._quick_drops = []
    for _ in range(3):
        svc._connected_at = m._now()
        svc._on_disconnect(None, None, None, 7)
    assert "Slicer Next" in m.STATE.mqtt_error, m.STATE.mqtt_error
    with m.STATE.lock:
        m.STATE.mqtt_error = ""
    print("kick detection (Slicer Next open): OK")

    with open(m.LIVE_PATH, "w", encoding="utf-8") as fh:
        _json.dump({"printer_id": 1, "printer_name": "X-1", "connected": True, "error": "",
                    "last_message_ts": m._now(), "status_payload": {"a": 1},
                    "print_payload": {"filename": "x"}, "written": m._now()}, fh)
    with m.STATE.lock:
        m.STATE.printer = dict(X1)
    m._read_live_into_state()
    assert m.STATE.print_payload == {"filename": "x"} and m.STATE.mqtt_connected
    with m.STATE.lock:
        m.STATE.printer = {"id": 2, "name": "X-2"}
    m._read_live_into_state()
    assert not m.STATE.mqtt_connected and "X-1" in m.STATE.live_note
    print("follower mirrors the leader's live data: OK")
    print("ACE CHECKS PASSED")


if __name__ == "__main__":
    main()
