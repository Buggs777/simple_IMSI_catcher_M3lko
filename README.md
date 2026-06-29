## GSM IMSI Catcher (Passive / Listening-Only)

An educational reproduction of [Oros42's IMSI-catcher](https://github.com/Oros42/IMSI-catcher), made to learn about GSM networks and cellular protocol signaling.

By focusing entirely on passive listening, this tool helps to understand how the GSM Layer 3 protocol handles Mobility Management (MM) and Radio Resource (RR) management without emitting any signal.

### Requirements

- An RTL-SDR dongle (or any compatible SDR supported by gr-gsm)
- GNU Radio & `gr-gsm`
- Python 3.x
- Scapy (`pip install scapy`)