# Responsible Use and Disclosure Policy

## Responsible use
Use WiFiX AI only on networks and devices you own or are explicitly authorized, in writing, to test.
Record the scope, dates and the person who authorized the work. The consent checkbox is a reminder
and an audit record; it does not grant legal permission.

The project contains no deauthentication, handshake capture, cracking of external hashes,
credential exfiltration or evasion features. Contributions adding them will not be accepted.
Password recovery reads only the local Windows PC or a file the user supplies, and never stores
or logs the password. Permission from a network owner does not extend to other people's computers
or accounts.

## Reporting a vulnerability in WiFiX AI
1. Use GitHub's private vulnerability reporting ("Security" tab). Do not open a public issue.
2. Include the version, operating system, reproduction steps and impact.
3. Test only against your own installation.

Maintainer targets: acknowledge within 7 days, fix or give a plan within 90 days, then disclose
together with credit to the reporter. Good-faith research following this policy is welcome.

## If you find a weakness in someone else's network
Stop testing, do not access data, and tell the owner privately.

## Known security notes
- The dashboard has no login. It binds to localhost; do not expose it to a network.
- The audit log hash chain reveals edits and mid-chain deletions, not truncation of the newest
  entries or a full rewrite by someone with file access.
- The model file is a joblib pickle. Never load one from an untrusted source.
- The database stores SSIDs, MAC addresses and device IPs in plain text. Protect and delete it
  according to your privacy obligations.
