# NetGuard — Intelligent Edge Intrusion Detection System

> A real IDS running on a ₹500 Raspberry Pi Zero W. Monitors your network, detects attacks, and explains them in plain English.

## What makes this interesting

Most IDS systems require dedicated hardware and complex setup. NetGuard runs on the most constrained device that could handle the pipeline — a Raspberry Pi Zero W with 512MB RAM. The constraint is the point: if it works here, it works anywhere.

## How it works

```
Network Interface (promiscuous mode)
         │
         ▼
    Scapy Packet Capture
         │
    [60-second sliding window]
         │
         ▼
    Feature Extraction (17 features)
    ┌─────────────────────────────────────┐
    │ ARP ratio      │ DNS entropy       │
    │ ICMP ratio     │ Port scan rate    │
    │ Packet rate    │ Unique dest ports │
    │ Payload size   │ SYN/ACK ratio     │
    │ ... 9 more features               │
    └─────────────────────────────────────┘
         │
         ▼
    Isolation Forest (unsupervised ML)
    - Learns what "normal" looks like
    - Flags deviations as anomalies
    - No labelled attack data needed
         │
         ▼
    Per-device Trust Score
    (adjusts over time — reduces false positives)
         │
         ▼
    GPT-4o-mini Plain-English Summary
    + Telegram Alert (< 5 seconds)
```

## Why Isolation Forest?

Supervised classifiers need labelled attack data — hard to get for home networks. Isolation Forest is unsupervised: it learns what normal traffic looks like by randomly splitting data points and noting that anomalies get isolated in fewer splits. No attack labels required.

The trade-off: higher false positive rate than supervised methods. The per-device trust score addresses this — a device that occasionally spikes (like a backup running at midnight) builds up trust and stops triggering alerts.

## Detected Attack Types

- **ARP Spoofing** — gratuitous ARP flood, MAC address conflicts
- **DNS Exfiltration** — query entropy spike, unusual subdomain patterns
- **ICMP Flood** — packet rate spike, disproportionate ICMP ratio
- **Port Scanning** — rapid sequential port probing from single source

## Hardware Requirements

- Raspberry Pi Zero W (512MB RAM, ~₹500)
- microSD card (8GB+)
- WiFi adapter in monitor mode (or built-in WiFi)

## Setup

```bash
# On the Raspberry Pi
git clone https://github.com/vedantkamble/netguard
cd netguard
pip install -r requirements.txt --break-system-packages
cp .env.example .env   # add TELEGRAM_BOT_TOKEN, OPENAI_API_KEY
sudo python netguard.py --interface wlan0
```

## What I learned

Running this on constrained hardware taught me things that cloud projects never would. The feature extraction had to be rewritten twice to fit within the memory budget. The 17 features I settled on were chosen because they're statistically informative and computationally cheap — not because they're the "best" features in the literature.
