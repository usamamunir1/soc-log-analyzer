# SOC Log Analyzer — Concepts & Logic

## Core Concept: Logs = Saboot (Evidence)
Har server har login attempt ko log file mein likhta hai. Attacker jab password guess karta hai to woh apne peeche nishan chor jata hai — failed login lines. SOC analyst ka kaam in nishanon ko parh kar attack pehchanna hai.

## Concept 1: Brute-Force Attack
Attacker ek hi account par hazaron passwords try karta hai. Nishani: ek hi IP se boht saare "Failed password" events, aksar admin/root jaise usernames par.

## Concept 2: Threshold-Based Detection
Har failed login attack nahi hota — insaan bhi password bhool sakta hai. Is liye rule hai: 5+ failures = alert. Yeh SOC ki sab se basic detection logic hai, SIEM rules bhi isi tarah bante hain.

## Concept 3: Success After Failures = Possible Compromise
Agar failures ke baad usi IP se login success ho jaye to matlab attacker ko sahi password mil gaya. Yeh high-severity alert hai.

## Concept 4: Regex Parsing
Log lines unstructured text hoti hain. Regex pattern se hum IP address aur username nikaalte hain:
- `Failed password for (invalid user )?(\S+) from (\d+\.\d+\.\d+\.\d+)`
- `Accepted password for (\S+) from (\d+\.\d+\.\d+\.\d+)`

## Script ki Logic (step by step)
1. Log file ki har line parho
2. Regex se check karo: failed login hai ya successful?
3. Failed ho to us IP ka counter barhao (dictionary/Counter)
4. Successful ho aur us IP ke pehle failures hon to foran alert do
5. End par: jin IPs ke failures threshold (5) se zyada hon, un par brute-force alert do
6. Summary print karo: total, failed, successful, top suspicious IPs

## Real SOC se connection
- Yeh script ek mini-SIEM rule jaisa hai
- Real tools: Splunk, Wazuh, Microsoft Sentinel, QRadar
- SOC Tier 1 analyst roz aise hi alerts triage karta hai: true positive hai ya false positive?
- MITRE ATT&CK mein yeh technique hai: T1110 Brute Force

## Interview mein kaise explain karein?
"Maine ek Python-based SOC log analyzer banaya jo SSH authentication logs parse karke brute-force attacks detect karta hai. Yeh threshold-based detection use karta hai — 5 se zyada failed logins par alert — aur successful login after failures ko high severity flag karta hai, jo possible account compromise indicate karta hai."
