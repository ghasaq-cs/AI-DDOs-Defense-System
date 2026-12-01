# AI-Assisted DDoS Traffic Detection

An educational cybersecurity prototype exploring network packet capture, traffic-feature extraction, and machine-learning-assisted classification with Python. This is a learning project, not a production-ready security system.

> Safety: The current defense script can modify and flush Linux firewall rules. Do not run it on a personal computer, shared network, or production system. Any testing must be done only in an isolated lab with authorization.

## Technologies explored

- Python
- Scapy packet capture
- Network-flow statistics and CSV
- scikit-learn
- Linux networking and firewall concepts
- Defensive cybersecurity

## Repository contents

- `defense.py` — experimental monitoring, classification, and firewall logic
- `collect_data.py` — packet and flow collection
- `analyzer.py` — prototype security-event report
- `attack_data.csv` — tracked traffic-data file

## Current status

This project is not yet reproducible end to end:

- The training script and model file expected by `defense.py` are not included.
- The collector and defense script use different feature-set sizes.
- The analyzer expects a different log filename/format.
- The project does not yet include automated tests or a repeatable setup guide.
- The previous 100% accuracy claim is omitted because the training and evaluation steps needed to verify it are not in this repository.

## Roadmap

- Align data-collection, training, and inference features.
- Remove hard-coded paths and add dependency documentation.
- Add repeatable model training and evaluation with appropriate metrics.
- Make firewall behavior safe by default and add tests that do not change system rules.
- Correct the event-log format and add a safe demo.

## Relevance to vocational training

This project demonstrates practical interest in Python, Linux, networking, data handling, and cybersecurity. It is an ongoing learning project and should not be presented as a finished production system.

## Kurzbeschreibung

Dieses Lernprojekt untersucht Netzwerkverkehr mit Python, Scapy und maschinellem Lernen. Es ist ein Prototyp und nicht für den Einsatz in produktiven Netzwerken geeignet.

## Author

**Ghasq** — Computer Engineering | Cybersecurity
