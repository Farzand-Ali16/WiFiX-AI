# Password recovery

Only for networks you own or have permission to access. A network owner's permission does not
cover reading another person's computer.

| Method | How | Limits |
|---|---|---|
| Windows saved profile | `netsh wlan show profile name=... key=clear` on the local PC | Only networks this PC saved; English Windows; may need Administrator |
| Backup file | OpenWrt config or `.tar.gz`, hostapd.conf, Windows profile XML | No decryption of vendor or DPAPI-protected data |
| Router admin | You sign in through your browser and read the Wireless page | The app does not automate logins |

Passwords are shown on screen only: not written to the database, log or PDF. They leave the app's
session when you press Hide or move to another page (this is not secure memory erasure). Nothing
here can obtain the password of a network you have never had access to.
