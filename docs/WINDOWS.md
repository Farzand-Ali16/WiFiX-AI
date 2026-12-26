# Windows setup

1. Install Python from python.org and tick **Add python.exe to PATH**.
2. Right-click the ZIP, choose **Extract All** (do not run from inside the ZIP), then double-click `run_windows.bat`.
3. Open http://localhost:8501.

## Live Wi-Fi scan
- Turn Wi-Fi on.
- Windows 11 may require **Settings > Privacy & security > Location** to be enabled, including
  access for desktop apps.
- Test with `netsh wlan show networks mode=bssid`. The parser expects English output.

## Saved Wi-Fi password recovery
1. Start with `run_windows.bat` (it keeps the dashboard on localhost).
2. Tick the sidebar consent box, open **Password Recovery** and tick the second box.
3. Choose a saved network and click **Reveal password**.

If the key is not revealed, open Command Prompt with **Run as administrator**, `cd` to the
project folder and run `run_windows.bat`. English Windows output is required.

## Device discovery
Install [Npcap](https://npcap.com) and run the launcher as Administrator.

## Not supported
Passive beacon capture (needs Linux monitor mode).

## Problems
| Symptom | Fix |
|---|---|
| `python` not found | Reinstall with the PATH option, or use `py` |
| No networks | Enable Location services and Wi-Fi |
| Port in use | `streamlit run app.py --server.port 8502` |
