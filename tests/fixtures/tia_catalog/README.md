# TIA Portal V21.1 CPU catalog

`TIA_V21.1_CPU_Catalog.csv` lists every S7-1200, S7-1200 G2, S7-1500, ET 200SP and
ET 200pro CPU, drive controller and S7-1500 software controller in the device catalog of
TIA Portal V21.1: order number, name, the firmware versions TIA Portal offers for it, and
its catalog family. Matthias Maier exported it from TIA Portal V21.1 and shared it in the
python-snap7 Slack on 2026-12-18. It is kept as exported, except that the line endings are
LF.

`tests/test_s7_devices.py` checks `s7commplus/devices.py` and the S7-1200 G2 rule in
`s7commplus/legitimation.py` against it. Order numbers, names and firmware lists only;
no device sent these strings, so which legitimation a CPU really accepts is not shown here.
