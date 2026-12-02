# Custom Wazuh Rule Development & Detection Validation

## Objective
Design, deploy, and validate custom detection and correlation rules in Wazuh SIEM (`etc/rules/local_rules.xml`) across both Windows and Linux endpoints to detect unauthorized `Guest` account activation (`Rule 100100`) and repeated SSH login failures from the same source IP (`Rule 100101`).

### Skills Learned
- Authoring custom XML detection and frequency-based correlation rules in Wazuh (`local_rules.xml`).
- Mapping custom detections to MITRE ATT&CK techniques (`T1078` and `T1110`) and SIEM alert groups.
- Validating rule behavior end-to-end from endpoint attack simulation to Threat Hunting timeline analysis and Active Response verification.

### Tools Used
- Wazuh SIEM (Ruleset Manager, Threat Hunting & Active Response)
- XML Rule Configuration (`etc/rules/local_rules.xml`)
- Windows Endpoint (`BEKI-WINDOW`, `192.168.183.130`) & Ubuntu Linux Endpoint (`BEKI-Linux`, `192.168.183.129`)

---

## Part 1: Windows Guest Account Activation Detection (`Rule 100100`)

*Ref 1: Custom Ruleset & XML Definition (`Rule 100100`)*
<img width="1269" height="619" alt="image" src="https://github.com/user-attachments/assets/606d3345-3549-4ebf-8037-6d2ed9f476d2" />
Shows `Rule 100100` (Level `12`, MITRE **T1078**) configured in `etc/rules/local_rules.xml` to trigger when Windows Security Event ID `4722` occurs for the `Guest` account.



*Ref 2: Simulated Windows Guest Account Activation (`BEKI-WINDOW`)*
<img width="991" height="703" alt="image" src="https://github.com/user-attachments/assets/f55a1cc6-3927-467b-ae0a-09ed30030e95" />
Demonstrates enabling the built-in `Guest` account on `BEKI-WINDOW` via `Computer Management` (`Local Users and Groups` > `Users`), generating Windows Security Event ID `4722`.



*Ref 3: Threat Hunting Query & Alert Hit (`BEKI-WINDOW`)*
<img width="1813" height="784" alt="image" src="https://github.com/user-attachments/assets/ddb96774-dd5b-4d5a-9a92-5c48b3031084" />
Captures the matching security event (`1 hit`) on `BEKI-WINDOW` (`192.168.183.130`) initiated by `subjectUserName: beki`.



*Ref 4: Alert Document Details (`Rule 100100`)*
<img width="1778" height="706" alt="image" src="https://github.com/user-attachments/assets/ff3d602f-017b-4fa1-960c-9db1bcd4a4b3" />
Confirms custom rule attribution (`rule.id: 100100`, `BEKI-Beki Windows Guest account was enabled.`) and classification under `account_enabled` and `guest_account`.

---

## Part 2: SSH Brute-Force Correlation Detection (`Rule 100101`)

*Ref 1: Custom Correlation Rule Definition (`Rule 100101`)*
<img width="1038" height="408" alt="image" src="https://github.com/user-attachments/assets/9ba96be5-d5f3-420a-a892-e42261f27fd3" />
Shows `Rule 100101` (Level `10`, MITRE **T1110**) configured with `frequency="3"`, `timeframe="120"`, `<if_matched_sid>5760</if_matched_sid>`, and `<same_source_ip />` to correlate repeated SSH authentication failures from a single source IP.




*Ref 2: Simulated Failed SSH Authentication Attempts*
<img width="765" height="433" alt="image" src="https://github.com/user-attachments/assets/a2413b2e-7c3c-4fb0-a559-acb4330eb4c4" />

Simulates three consecutive failed SSH login attempts against `BEKI-Linux` (`192.168.183.129`) within the 120-second correlation window.



*Ref 3: Threat Hunting Event Timeline & Active Response Sequence*
<img width="1863" height="907" alt="image" src="https://github.com/user-attachments/assets/bf948236-012d-4037-b029-83888b3226d6" />
Illustrates the full detection-to-response chain on `BEKI-Linux`: initial authentication failures (`Rule 5760`), custom correlation trigger (`Rule 100101`, Level `10`), built-in brute-force alert (`Rule 2502`), and automated `firewall-drop` containment (`Rule 651`).




*Ref 4: Alert Correlation Details (`Rule 100101`)*
<img width="1856" height="841" alt="image" src="https://github.com/user-attachments/assets/7d1ff1af-df02-42b7-ab4f-683cf80d4a00" />

Verifies `rule.id: 100101`, `rule.frequency: 3`, `rule.level: 10`, and `previous_output` logs showing failed SSH attempts from source IP `192.168.183.1` targeting `BEKI-Linux` (`192.168.183.129`).
