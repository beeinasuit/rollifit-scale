# Rollifit F8 scale — Web Bluetooth app

A replacement for the discontinued Rolli-Fit app for the **RolliBot Rollifit F8** body-fat scale.

**Use it:** open the GitHub Pages URL for this repo in [Bluefy](https://apps.apple.com/app/bluefy/id1492822055) on iPhone
(or Chrome/Edge on desktop/Android), step on the scale, tap **Connect scale**.

- Live weight, locked reading + impedance
- Body fat, lean mass, water (Sun et al. 2003 NHANES III BIA), skeletal muscle (Janssen 2000),
  BMR (Katch-McArdle), BMI; bone mass and visceral index are rough estimates
- Multiple people, history, trend charts, CSV export, JSON backup/restore
- Data stays in your browser (localStorage); nothing is sent anywhere

Protocol notes: [PROTOCOL.md](PROTOCOL.md). Capture tool: [tools/ble_capture.py](tools/ble_capture.py) (`pip install bleak`).
