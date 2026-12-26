# Linux setup (Ubuntu, Debian, Kali)

```bash
sudo apt update && sudo apt install python3 python3-venv python3-pip network-manager
bash run_linux.sh
```

## Live scan
Uses NetworkManager: `nmcli device wifi list`. No root is normally needed.

## Device discovery (ARP) needs raw sockets
After the first install, run:
```bash
sudo .venv/bin/python -m streamlit run app.py
```
This runs the whole dashboard as root, so stop it when finished. Files it creates in `database/`
will be root-owned; `sudo chown -R $USER database` restores them.

## Passive beacon capture
Requires an adapter and driver with monitor mode, on your own lab equipment:
```bash
sudo ip link set wlan0 down
sudo iw dev wlan0 set type monitor
sudo ip link set wlan0 up
```
Enter the interface name in Discovery. Capture stays on the current channel
(`sudo iw dev wlan0 set channel 6` to change it). Restore with `type managed`. NetworkManager may
need to release the interface: `sudo nmcli device set wlan0 managed no`.
