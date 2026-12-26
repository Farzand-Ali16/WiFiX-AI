"""WiFiX AI dashboard. Run: streamlit run app.py

Untrusted values (SSIDs, hostnames) are only shown with st.dataframe / st.text,
never as Markdown or HTML.
"""
import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
import pandas as pd
import streamlit as st

from ai_engine import assistant
from ai_engine.model import StrengthModel
from config.settings import APP_NAME, RESPONSIBLE_USE
from config.validation import ValidationError, csv_safe
from database.db import Database
from monitoring import monitor
from password_analyzer import wpa2_lab
from password_analyzer.analyzer import analyze
from password_analyzer.generator import passphrase, random_password
from password_analyzer.lab import audit as lab_audit
from password_analyzer.lab import create_accounts
from password_recovery import windows_profiles
from password_recovery.backup_parser import BackupError, parse_backup
from reports.pdf import build_report
from scanner import lan, wifi
from security_auditor.auditor import ROUTER_CHECKLIST, audit_network, audit_router

st.set_page_config(page_title=APP_NAME, page_icon="🛡️", layout="wide")


@st.cache_resource
def get_db() -> Database:
    return Database()


@st.cache_resource(show_spinner="Loading models...")
def get_model() -> StrengthModel:
    return StrengthModel()


def show(rows, empty="Nothing to show yet."):
    if rows:
        st.dataframe(pd.DataFrame(rows).map(csv_safe), hide_index=True, width="stretch")
    else:
        st.info(empty)


def dark_chart(labels, values, ylabel, height=3.0):
    fig, ax = plt.subplots(figsize=(8, height))
    fig.patch.set_facecolor("#0b1220")
    ax.set_facecolor("#131d31")
    bar_colors = ["#2dd4bf" if v >= 75 else "#fbbf24" if v >= 50 else "#f87171" for v in values]
    ax.bar(range(len(values)), values, color=bar_colors)
    ax.set_xticks(range(len(labels)), [str(x).replace("$", "\\$") for x in labels],
                  rotation=20, ha="right")
    ax.set_ylabel(ylabel)
    ax.set_ylim(0, 100)
    ax.tick_params(colors="#e5edf7")
    ax.yaxis.label.set_color("#e5edf7")
    for spine in ax.spines.values():
        spine.set_color("#334155")
    st.pyplot(fig)
    plt.close(fig)


db = get_db()
state = st.session_state


def store_scan(networks, source):
    results = [{"network": n.to_dict(), "result": audit_network(n)} for n in networks]
    state.audits, state.source = results, source
    if source == "demo":  # synthetic data never enters the inventory or history
        state.alerts = []
        return
    state.alerts = monitor.observe_networks(db, networks)
    for a in results:
        n, r = a["network"], a["result"]
        db.save_audit(source, n["ssid"], n["bssid"], n["security"], r["score"], r["findings"])
    db.log("scan", f"{source} scan: {len(networks)} access points")


# ---------------------------------------------------------------- sidebar
st.sidebar.title("🛡️ WiFiX AI")
page = st.sidebar.radio("Navigate", [
    "Overview", "Discovery", "Security Audit", "Password Recovery", "AI Password Analyzer",
    "Password Strength Prediction", "Security Testing Lab", "Monitoring", "AI Assistant",
    "Security Reports"])
if page != "Password Recovery":  # drop recovered secrets when leaving the page
    for secret_key in ("recovered", "backup_entries"):
        st.session_state.pop(secret_key, None)
st.sidebar.divider()
authorized = st.sidebar.checkbox("I own, or am authorized to test, this network", key="auth")
if authorized and not state.get("auth_logged"):
    db.log("consent", "User confirmed authorization")
    state.auth_logged = True
st.sidebar.caption(RESPONSIBLE_USE)

if "audits" not in state:
    store_scan(wifi.scan_demo(), "demo")

st.title(page)
if state.source == "demo" and page in ("Overview", "Discovery", "Security Audit"):
    st.caption("🧪 Demo mode: synthetic networks. Run a live scan on the Discovery page.")

# ---------------------------------------------------------------- pages
if page == "Overview":
    audits = state.audits
    findings = [f for a in audits for f in a["result"]["findings"]]
    router = state.get("router")
    avg = round(sum(a["result"]["score"] for a in audits) / len(audits)) if audits else 0
    c = st.columns(4)
    c[0].metric("Access points", len(audits))
    c[1].metric("Average security score", f"{avg}/100")
    c[2].metric("Critical + High findings", sum(f["severity"] in ("Critical", "High") for f in findings))
    c[3].metric("Router self-check", f"{router['score']}/100" if router else "Not done")
    st.subheader("Security score by network")
    dark_chart([a["network"]["ssid"] for a in audits], [a["result"]["score"] for a in audits], "Score")
    st.subheader("Top recommendations")
    show(assistant.recommendations(findings + (router["findings"] if router else [])),
         "No issues found.")

elif page == "Discovery":
    mode = st.radio("Source", ["Demo", "Live (this computer)", "Passive beacons (Linux, root)"],
                    horizontal=True)
    interface = ""
    if mode.startswith("Passive"):
        interface = st.text_input("Monitor-mode interface", "wlan0mon")
    needs_auth = mode != "Demo"
    refresh = st.toggle("Auto-refresh every 30 seconds", disabled=not (authorized and
                        mode.startswith("Live")))

    def run_scan():
        try:
            if mode == "Demo":
                store_scan(wifi.scan_demo(), "demo")
            elif mode.startswith("Live"):
                store_scan(wifi.scan_live(), "live")
            else:
                from scanner.beacon import sniff_beacons
                found = sniff_beacons(interface)
                if not found:
                    raise wifi.ScanError("No beacons captured. Is the interface in monitor mode?")
                store_scan(found, "beacon")
            state.scan_error = None
        except PermissionError:
            state.scan_error = "Permission denied. Passive capture needs root."
        except (wifi.ScanError, ValidationError, OSError, ValueError) as exc:
            state.scan_error = str(exc)

    if st.button("Scan now", type="primary", disabled=needs_auth and not authorized):
        with st.spinner("Scanning..."):
            run_scan()

    @st.fragment(run_every=30 if refresh else None)
    def results_panel():
        if refresh:
            run_scan()
        if state.get("scan_error"):
            st.error("Scan did not complete.")
            st.text(state.scan_error)
        rows = [a["network"] for a in state.audits]
        st.caption(f"Showing {state.source} results")
        show(rows)
        for severity, message in state.get("alerts", []):
            st.warning(f"{severity} alert (details below)")
            st.text(message)

    results_panel()

elif page == "Security Audit":
    audits = state.audits
    idx = st.selectbox("Network", range(len(audits)),
                       format_func=lambda i: f"{audits[i]['network']['ssid']} "
                                             f"[{audits[i]['network']['bssid']}]")
    result = audits[idx]["result"]
    c = st.columns(2)
    c[0].metric("Score", f"{result['score']}/100")
    c[1].metric("Grade", result["grade"])
    st.progress(result["score"] / 100)
    if result["unverified"]:
        st.caption(f"Not observable by this scan: {', '.join(result['unverified'])}. "
                   "Use the router self-check below.")
    show(result["findings"], "No weaknesses in the observable settings.")

    st.subheader("Router self-check")
    with st.form("router_form"):
        answers = {k: st.radio(v[0], ["Yes", "No", "Not sure"], index=2, horizontal=True, key=f"r_{k}")
                   for k, v in ROUTER_CHECKLIST.items()}
        if st.form_submit_button("Score my router"):
            state.router = audit_router(answers)
            db.log("audit", f"Router self-check score {state.router['score']}")
    if state.get("router"):
        st.metric("Router score", f"{state.router['score']}/100")
        show(state.router["findings"], "All checks passed.")

    st.subheader("Router exposure check")
    st.caption("Tests a few management ports on your own router. No login is attempted.")
    router_ip = st.text_input("Router IP", "192.168.1.1")
    if st.button("Check ports", disabled=not authorized):
        try:
            ports = lan.check_router(router_ip, authorized)
            db.log("audit", f"Port check on {router_ip.strip()}: {len(ports)} open")
            show(ports, "None of the checked ports answered.")
        except (ValidationError, PermissionError, OSError) as exc:
            st.error(str(exc))

elif page == "Password Recovery":
    st.warning("Recover only passwords for networks you own or have permission to access. "
               "Passwords are shown on screen and never saved or logged.")
    # Refuse to reveal secrets if the dashboard could be reached from another machine.
    local_only = st.get_option("server.address") in ("localhost", "127.0.0.1")
    confirmed = st.checkbox("This computer, router or backup is mine, or its owner has "
                            "given me permission")
    allowed = authorized and confirmed
    if not allowed:
        st.info("Tick both authorization boxes (here and in the sidebar) to continue.")
        state.pop("recovered", None)
        state.pop("backup_entries", None)
    tabs = st.tabs(["Windows saved networks", "Router backup file", "Router admin page"])

    with tabs[0]:
        if not windows_profiles.is_supported():
            st.info("Available only when WiFiX AI runs on Windows.")
        elif not local_only:
            st.error("Disabled: start the app from its folder (run_windows.bat) so it listens "
                     "on localhost only.")
        elif allowed:
            try:
                names = windows_profiles.list_profiles(allowed)
                if not names:
                    st.info("No saved profiles found (English Windows output is required).")
                else:
                    name = st.selectbox("Saved network on this PC", names)
                    if st.button("Reveal password", type="primary"):
                        state.recovered = {"name": name, **windows_profiles.recover(name, allowed)}
                        db.log("recovery", f"Saved profile viewed: {name}", "MEDIUM")
            except (windows_profiles.RecoveryError, PermissionError) as exc:
                st.error(str(exc))
            found = state.get("recovered")
            if found:
                st.text(f"Network: {found['name']}  |  {found['authentication']}")
                if found["key"]:
                    st.code(found["key"], language=None)
                    report = analyze(found["key"][:128], get_model())
                    st.write(f"Strength: **{report['label']}**, about "
                             f"**{report['pattern_bits']} bits**")
                    for reason in report["reasons"]:
                        st.write("• " + reason)
                elif found["key_present"]:
                    st.info("A key is saved but Windows did not reveal it. Run as Administrator.")
                else:
                    st.info("This profile has no saved key (open or enterprise network).")
                if st.button("Hide password"):
                    state.pop("recovered")
                    st.rerun()

    with tabs[1]:
        st.caption("OpenWrt wireless config or .tar.gz backup, hostapd.conf, or Windows WLAN "
                   "profile XML. Encrypted vendor backups are not decrypted.")
        upload = st.file_uploader("Your own backup file", disabled=not allowed)
        if upload and allowed and st.button("Read backup"):
            try:
                state.backup_entries = parse_backup(upload.getvalue())
                db.log("recovery", f"Backup read: {len(state.backup_entries)} network(s)", "MEDIUM")
            except BackupError as exc:
                state.pop("backup_entries", None)
                st.error(str(exc))
        for entry in state.get("backup_entries", []):
            st.text(f"Network: {entry['ssid']}  |  {entry['security']}")
            if entry["key"]:
                st.code(entry["key"], language=None)
            else:
                st.caption("No readable key in this file.")

    with tabs[2]:
        st.markdown("""
You sign in yourself; WiFiX AI never asks for or stores your router admin login.

1. Connect to your router by Wi-Fi or cable.
2. On Windows run `ipconfig` and note the **Default Gateway**.
3. Open that address in your browser and sign in with the router's admin account.
4. Open **Wireless** (or **WLAN**) **> Security** to view or change the password.
5. If the admin login is lost and the router is yours, factory-reset it and use the label defaults.
6. Change the password if other people no longer need access.
""")

elif page == "Password Strength Prediction":
    st.caption("Class probabilities from the Decision Tree and Random Forest. Nothing is saved.")
    pw = st.text_input("Password to classify", type="password", max_chars=128)
    if pw:
        probs = pd.DataFrame(get_model().probabilities(pw))
        table = probs.pivot(index="class", columns="model", values="probability")
        table = table.reindex(["Weak", "Medium", "Strong"]).fillna(0)
        st.metric("Final verdict (models plus safety rules)", analyze(pw, get_model())["label"])
        cols = st.columns(len(table.columns))
        for col, name in zip(cols, table.columns):
            with col:
                st.subheader(name.title())
                for label, value in table[name].items():
                    st.progress(float(value), text=f"{label}: {value:.0%}")
    st.subheader("What the Random Forest relies on")
    importance = get_model().metrics()["feature_importance"]
    show([{"feature": k, "importance": v} for k, v in
          sorted(importance.items(), key=lambda kv: -kv[1])[:8]])
    st.caption("Trained on synthetic data: treat predictions as a teaching aid.")

elif page == "AI Password Analyzer":
    st.caption("Analysed in memory on this computer. Passwords are never saved or logged.")
    pw = st.text_input("Password to analyse", type="password", max_chars=128)
    if pw:
        r = analyze(pw, get_model())
        c = st.columns(3)
        c[0].metric("Verdict", r["label"])
        c[1].metric("Strength score", f"{r['score']}/100")
        c[2].metric("Estimated entropy", f"{r['pattern_bits']} bits")
        st.progress(r["score"] / 100)
        st.write(f"Naive entropy (assumes randomness): **{r['naive_bits']} bits**")
        st.write(f"Illustrative average crack time: WPA2 offline **{r['offline_time']}**, "
                 f"fast unsalted hash **{r['fast_hash_time']}**")
        show([{"model": k.replace("_", " "), "prediction": v["label"],
               "confidence": f"{v['confidence']:.0%}"} for k, v in r["predictions"].items()])
        if r["reasons"]:
            st.subheader("Why it is weak or could be better")
            for reason in r["reasons"]:
                st.write("• " + reason)
        for tip in r["suggestions"]:
            st.info(tip)

    st.subheader("Generate a stronger password")
    c = st.columns(2)
    if c[0].button("Random passphrase"):
        state.generated = passphrase()
    if c[1].button("Random 20 characters"):
        state.generated = random_password()
    if state.get("generated"):
        st.code(state.generated, language=None)

    with st.expander("Model evaluation (synthetic data)"):
        metrics = get_model().metrics()
        rows = []
        for name, m in metrics["models"].items():
            for label in metrics["labels"]:
                rep = m["report"][label]
                rows.append({"model": name, "class": label,
                             "precision": round(rep["precision"], 3),
                             "recall": round(rep["recall"], 3), "f1": round(rep["f1-score"], 3)})
        show(rows)
        st.caption("High scores reflect how well the models learn the synthetic generator, "
                   "not accuracy on real human passwords.")

elif page == "Security Testing Lab":
    wpa2_tab, basic_tab = st.tabs(["WPA2 simulation", "Account guessing"])
    with wpa2_tab:
        st.info("Closed simulation using real WPA2 key derivation on fake SIM-WIFI networks. "
                "It cannot target real networks or load handshakes.")
        custom = st.text_input("Optional: add your own made-up test password (8-63 characters)",
                               type="password", max_chars=63)
        wpa_budget = st.slider("Dictionary guesses per network", 100, wpa2_lab.MAX_BUDGET, 1500,
                               step=100)
        if st.button("Run WPA2 simulation", type="primary"):
            try:
                networks = wpa2_lab.create_networks(custom)
            except ValueError as exc:
                st.error(str(exc))
            else:
                bar = st.progress(0.0, text="Testing simulated networks...")
                results = []
                for i, network in enumerate(networks, 1):
                    results.append(wpa2_lab.attack(network, wpa_budget))
                    bar.progress(i / len(networks), text=f"{i}/{len(networks)} tested")
                bar.empty()
                state.wpa2 = results
                db.log("lab", f"WPA2 simulation: {sum(r['result'] == 'Guessed' for r in results)}/"
                              f"{len(results)} simulated networks guessed")
        if state.get("wpa2"):
            st.subheader("Password resistance")
            dark_chart([r["password type"] for r in state.wpa2],
                       [min(100, r["entropy bits"] / 80 * 100) for r in state.wpa2],
                       "Resistance score")
            show(state.wpa2)
            st.caption("'Resisted' means not found by this small dictionary and budget, "
                       "not that the password is unbreakable.")
    with basic_tab:
        st.info("Closed simulation: fake accounts created in memory. It cannot target real networks, "
                "hashes or capture files.")
        budget = st.slider("Guess budget per account", 100, 20000, 10000, step=100)
        if st.button("Create accounts and run audit", type="primary"):
            results = [lab_audit(a, budget) for a in create_accounts()]
            state.lab = results
            db.log("lab", f"Simulation run: {sum(not r['resisted'] for r in results)}/"
                          f"{len(results)} accounts guessed")
        show(state.get("lab"), "Run the simulation to compare password types.")
        if state.get("lab"):
            st.caption("'Resisted' means not found within this small wordlist and budget. "
                       "It does not prove the password is strong.")

elif page == "Monitoring":
    st.subheader("Authorized device discovery")
    subnet = st.text_input("Your LAN subnet (/24 or smaller)", "192.168.1.0/24")
    if st.button("Discover devices", disabled=not authorized):
        try:
            with st.spinner("Sending ARP requests..."):
                devices = lan.discover_devices(subnet, authorized)
            state.device_alerts = monitor.observe_devices(db, devices)
            db.log("devices", f"ARP discovery: {len(devices)} devices")
        except PermissionError:
            st.error("Permission denied. Run as root (Linux) or Administrator (Windows).")
        except (ValidationError, OSError, RuntimeError) as exc:
            st.error("Discovery failed. On Windows, install Npcap.")
            st.text(str(exc))
    for severity, message in state.get("device_alerts", []):
        st.warning(f"{severity}: {message}")
    st.subheader("Device inventory")
    show([{**v} for v in db.inventory("device").values()], "No devices recorded.")
    st.subheader("Network inventory and configuration (live scans only)")
    show(list(db.inventory("network").values()), "Run a live scan to build a baseline.")
    if st.button("Reset inventory baseline"):
        db.clear_inventory()
        db.log("monitoring", "Inventory reset by user", "MEDIUM")
        st.rerun()

elif page == "AI Assistant":
    st.caption("Offline knowledge-base assistant. No data leaves this computer.")
    findings = [f for a in state.audits for f in a["result"]["findings"]]
    with st.expander("Recommendations for the current scan", expanded=True):
        show(assistant.recommendations(findings), "No issues found.")
    question = st.chat_input("Ask about Wi-Fi security")
    if question:
        state.setdefault("chat", []).extend(
            [("user", question), ("assistant", assistant.answer(question))])
    for role, text in state.get("chat", []):
        with st.chat_message(role):
            st.text(text) if role == "user" else st.write(text)

else:
    st.subheader("PDF report")
    events = db.events()
    st.download_button("Download PDF report", type="primary",
                       data=build_report(state.audits, state.get("router"), events, state.source,
                                         state.get("wpa2")),
                       file_name="wifix_report.pdf", mime="application/pdf")
    st.subheader("Audit history (live and beacon scans)")
    show([{k: a[k] for k in ("ts", "source", "ssid", "bssid", "security", "score")}
          for a in db.audits()], "No live audits recorded yet.")
    st.subheader("Security event log")
    if db.verify_log():
        st.success("Log integrity check passed.")
    else:
        st.error("Log integrity check FAILED: entries were altered.")
    show(events)
