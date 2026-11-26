# Automatic MITRE ATT&CK Extraction

**CS213 Advanced Java Programming | SRM University-AP, Amaravati (2026)**

A Java Swing desktop application and NLP/heuristic extraction engine that automatically identifies **MITRE ATT&CK Enterprise techniques**, **Indicators of Compromise (IOCs)**, and **Kill-Chain coverage** from unstructured Cyber Threat Intelligence (CTI) reports.

## Team
- Mayookh A (`AP25110070193`)
- Shruti Semwal (`AP25110070293`)
- Paras Singh (`AP25110070944`)
- Shambhavi Shree (`AP25110070916`)
- Kanish Kumar (`AP25110070017`)

## Features
- **MITRE ATT&CK Extraction Engine** (`MitreExtractionEngine.java`):
  - Explicit technique ID detection (`Txxxx` / `Txxxx.xxx`)
  - Word-boundary-safe indicator & phrase matching across 32 techniques and 11 tactics
  - Sentence-level evidence extraction & confidence scoring
  - Automatic IOC extraction (CVEs, IPv4 addresses, Windows Registry keys, MD5/SHA-256 hashes)
  - Precision, Recall, and F1-score benchmark evaluation
- **Interactive Dark SOC GUI** (`MitreExtractorFrame.java`, `TacticHeatmapPanel.java`):
  - Dataset report browser + `.txt`/`.md` file import + custom text analyzer
  - Live syntax-highlighted threat report viewer
  - Filterable Extracted Techniques table with mitigation & evidence inspector
  - Custom `Graphics2D` Kill-Chain Coverage Matrix
  - Export to **CSV** and **MITRE ATT&CK Navigator v4.5 JSON**
- **Human-Readable Datasets** (`data/`):
  - `data/mitre_attack_techniques.csv` — 32 MITRE ATT&CK techniques with keywords & mitigations
  - `data/sample_threat_reports.csv` — 8 labeled threat advisories for evaluation

## How to Compile and Run

```bash
javac -d out *.java
java -cp out project              # Launch the GUI
java -cp out project --benchmark  # Run CLI evaluation benchmark
```
