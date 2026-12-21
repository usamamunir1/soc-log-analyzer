# SOC Log Analyzer — User Manual

## 1. Yeh project kya hai?
SOC Log Analyzer ek Python tool hai jo server ke authentication logs parh kar suspicious login activity detect karta hai. SOC ka matlab hai Security Operations Center — woh team jo kisi company ke systems par attacks monitor karti hai.

## 2. Requirements
- Python 3 installed ho
- Koi extra library nahi chahiye (sirf built-in `re`, `sys`, `collections`)

## 3. Run kaise karein?
```bash
python3 soc_analyzer.py sample_auth.log
```
Apni log file ke liye:
```bash
python3 soc_analyzer.py /var/log/auth.log
```

## 4. Output samajhna
- `[ALERT] Possible brute-force attack from <IP>` — ek IP se 5 ya zyada failed logins hue.
- `[ALERT] Successful login after failures` — jis IP se pehle failures hue, usi se login success ho gaya. Yeh sab se dangerous signal hai.
- Summary: total lines, failed logins, successful logins, top suspicious IPs.

## 5. Threshold change karna
Script mein `BRUTE_FORCE_THRESHOLD = 5` wali value change kar dein. Chhoti value = zyada alerts (zyada false positives), bari value = kam alerts.

## 6. SOC analyst is alert par kya karega?
1. IP ko check karega (known attacker? foreign country? Tor exit node?)
2. User se confirm karega ke login usi ne kiya tha ya nahi
3. Agar unauthorized hai: password reset, sessions revoke, IP block
4. Incident ticket mein findings document karega

## 7. Limitations
- Sirf SSH-style "Failed password" / "Accepted password" lines parse karta hai
- Time-window based detection abhi nahi hai (5 failures chahe 1 minute mein hon ya 1 saal mein)
- Real SOC mein yeh kaam SIEM (Splunk, Wazuh, Microsoft Sentinel) karta hai — yeh project usi concept ki chhoti si practice hai
