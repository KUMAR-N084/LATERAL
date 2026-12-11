# Running the LATERAL demo on your own network

This is for the live demo: the laptop runs LATERAL, and a phone (or a second computer) uses the Corvane intranet over
Wi-Fi. Only the intranet is opened to the network. MongoDB, the API and the console stay on the laptop.

## 1. Use a network you control

Use your phone's hotspot or your own home router. College Wi-Fi often stops devices from reaching each other ("client
isolation"), and monitoring a network you don't run, or people who haven't agreed, is not allowed. Everyone who
signs in to the intranet should know it is a monitored demo; the sign-in page says so.

## 2. The laptop's address

Once step 4 is done, `start.bat` prints the address to open on the phone, for example
`http://192.168.43.20:5000`. The address can change each time the laptop joins the network, so use the one printed
by the latest start. (If more than one is printed, the first is usually the Wi-Fi; `ipconfig` in a Command Prompt shows
the "Wireless LAN adapter Wi-Fi" IPv4 address if you need to check.)

## 3. Mark the network as private

Settings → Network & internet → Wi-Fi → the network's name → Network profile type → **Private**. The firewall rule
below applies to private networks only, so on a public network (a café, the college) the intranet stays closed.

## 4. Let the intranet listen on the network

In `operational\.env` change one line:

    LATERAL_PORTAL_HOST=0.0.0.0

Then stop LATERAL (`stop.bat`, or Ctrl+C in its window) and start it again (`start.bat`).

## 5. Open port 5000 for private networks

The first time, Windows may show "Windows Defender Firewall has blocked some features". Tick **Private networks** only
and click Allow. If no such window appears, open a Command Prompt with "Run as administrator" and run:

    netsh advfirewall firewall add rule name="Corvane intranet (LATERAL demo)" dir=in action=allow protocol=TCP localport=5000 profile=private

To close it again after the demo:

    netsh advfirewall firewall delete rule name="Corvane intranet (LATERAL demo)"

Do not open 27017 (MongoDB), 8000 (API) or 8501 (console). If a collector on another computer ever has to reach the API,
open 8000 for private networks only, set `LATERAL_API_HOST=0.0.0.0` and `LATERAL_API_DOCS=false`, and register that
computer's name with its source so its key cannot be used for another computer.

## 6. Try it from the phone

On the phone, on the same network, open the address `start.bat` printed (step 2) and sign in with one
of the demo accounts that setup printed. Within a few seconds the sign-in appears on the console's Live dashboard
on the laptop (`http://127.0.0.1:8501`).

If the phone cannot open the page:
- open `http://<laptop address>:5000` in the laptop's own browser first; if that fails, step 4 is not active (restart);
- check that both are on the same network, that it is marked Private, and that the rule from step 5 exists;
- some hotspots keep devices apart too: try another phone's hotspot or a home router.

## Signing out a phone

The intranet's My account page lists every browser signed in to that account, with "Sign out everywhere else". An
intranet administrator can sign a person out on every device from the People page. After the demo, sign the phone out
there if you lent it to someone.

## A note on HTTP

The intranet uses plain HTTP on your network, so its passwords cross the Wi-Fi unencrypted. That is acceptable for
made-up demo accounts on your own network, not for real ones. A real deployment would put HTTPS in front of it and
set `LATERAL_PORTAL_COOKIE_SECURE=true`.

## The Windows collector (optional)

`start_collector.bat`, run as administrator, sends this laptop's logons, failed logons and program starts to LATERAL.
It reads the logs only and changes no setting. What it can see depends on Windows' own settings:

- **Logons and failed logons (4624, 4625)** are recorded by Windows by default.
- **Program starts (4688)** are recorded only if Windows audits process creation, which is usually off. The collector's
  line on the console's Devices and sources page says "none seen yet" when it is off. To turn it on (your decision;
  administrator Command Prompt; works in any Windows language):

      auditpol /set /subcategory:{0CCE922B-69AE-11D9-BED3-505054503030} /success:enable

  and to turn it off again:

      auditpol /set /subcategory:{0CCE922B-69AE-11D9-BED3-505054503030} /success:disable

- **Sysmon**, if you install it from Microsoft (Sysinternals), adds program starts with command lines, network
  connections and DNS lookups. It reports which program connected where, not bytes or packets. The collector uses it
  automatically when it is present. Command lines are scrubbed of anything that looks like a password before they
  are sent, but the scrubbing is best effort.
- **Choosing what is collected.** In `operational\.env`, `LATERAL_COLLECT_PROCESSES`, `LATERAL_COLLECT_NETWORK`,
  `LATERAL_COLLECT_DNS` and `LATERAL_COLLECT_COMMAND_LINES` (all `true` by default) switch each kind off; restart the
  collector afterwards. A kind switched off never leaves the laptop, and the Devices and sources page lists what is not
  collected. The DNS and connection rules name the sites and addresses your laptop used in their reasons; switch DNS
  and network off if you do not want those in the console or in screenshots.

To try a failed-logon alert safely: lock the laptop (Windows key + L), choose "Sign-in options" → password, and type a
wrong password five times, then the right one. Use your own account only, and stop well below ten wrong tries: Windows 11
locks a local account for a while after ten. A wrong PIN (Windows Hello) may not be recorded as a failed logon in the
same way; that has not been checked yet, so test with the password.
