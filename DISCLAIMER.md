# Responsible Use & Scope Disclaimer

**netrecon is for authorized testing of systems you own, only.**

This tool performs active network reconnaissance and vulnerability scanning. Running it
against systems you do not own or do not have **explicit written permission** to test is
illegal in most jurisdictions (e.g. the German Strafgesetzbuch §202a–c, the US Computer
Fraud and Abuse Act, the UK Computer Misuse Act) and may cause service disruption.

## The rules this project follows
1. **Only the isolated lab.** All scanning targets live on a host-only / isolated virtual
   network with **no route to the public internet**. Confirm isolation before scanning.
2. **Scope is enforced in code.** `netrecon/safety.py` checks every target against the
   `lab.subnets` allow-list in `netrecon.toml` and aborts on anything outside it. Do not
   widen that allow-list to include networks you do not own.
3. **No third-party or internet targets. Ever.** Not "just one host", not a friend's box,
   not a cloud VM you didn't create for this purpose.
4. **Published artifacts are sanitised.** Sample reports in this repo use lab IPs only.

## Lab-only by design
The deliberately-vulnerable target (e.g. Metasploitable2) is intentionally insecure and
**must never be exposed to the internet or a production network**. Keep it host-only.

By using this tool you accept sole responsibility for ensuring your scanning is authorized.
