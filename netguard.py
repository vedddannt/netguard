"""
netguard.py — NetGuard IDS core

Runs on Raspberry Pi Zero W (512MB RAM).
Captures packets with Scapy, extracts 17 statistical features per
60-second window, and uses Isolation Forest for anomaly detection.
"""
from __future__ import annotations

import time
import numpy as np
from collections import defaultdict
from dataclasses import dataclass, field
from sklearn.ensemble import IsolationForest
import threading


@dataclass
class Window:
    """60-second sliding window of packet statistics."""
    packets: list = field(default_factory=list)
    start_time: float = field(default_factory=time.time)

    def add(self, pkt_info: dict):
        self.packets.append(pkt_info)

    def is_complete(self) -> bool:
        return time.time() - self.start_time >= 60

    def extract_features(self) -> np.ndarray:
        """Extract 17 statistical features from the window."""
        if not self.packets:
            return np.zeros(17)

        total = len(self.packets)
        protocols = defaultdict(int)
        dest_ports = set()
        src_ips = defaultdict(int)
        payload_sizes = []
        arp_count = syn_count = ack_count = icmp_count = dns_count = 0

        for p in self.packets:
            protocols[p.get("protocol", "other")] += 1
            if p.get("dst_port"):
                dest_ports.add(p["dst_port"])
            src_ips[p.get("src_ip", "")] += 1
            payload_sizes.append(p.get("payload_size", 0))
            arp_count   += 1 if p.get("protocol") == "ARP"  else 0
            syn_count   += 1 if p.get("flags") == "S"       else 0
            ack_count   += 1 if p.get("flags") == "A"       else 0
            icmp_count  += 1 if p.get("protocol") == "ICMP" else 0
            dns_count   += 1 if p.get("dst_port") == 53     else 0

        sizes = np.array(payload_sizes) if payload_sizes else np.array([0])

        return np.array([
            total,                                      # 1. Total packet count
            arp_count / total,                          # 2. ARP ratio
            icmp_count / total,                         # 3. ICMP ratio
            dns_count / total,                          # 4. DNS ratio
            syn_count / max(ack_count, 1),              # 5. SYN/ACK ratio
            len(dest_ports),                            # 6. Unique destination ports
            len(src_ips),                               # 7. Unique source IPs
            max(src_ips.values()) / total,              # 8. Top source IP ratio
            float(np.mean(sizes)),                      # 9. Mean payload size
            float(np.std(sizes)),                       # 10. Payload size std dev
            float(np.max(sizes)),                       # 11. Max payload size
            float(np.min(sizes)),                       # 12. Min payload size
            total / 60.0,                               # 13. Packets per second
            len([s for s in sizes if s == 0]) / total, # 14. Empty payload ratio
            len(dest_ports) / max(len(src_ips), 1),    # 15. Port diversity ratio
            float(protocols.get("TCP", 0)) / total,    # 16. TCP ratio
            float(protocols.get("UDP", 0)) / total,    # 17. UDP ratio
        ])


class NetGuardIDS:
    def __init__(self, contamination: float = 0.1):
        self.model = IsolationForest(
            contamination=contamination,
            n_estimators=100,
            random_state=42,
        )
        self.device_trust: dict[str, float] = {}
        self.trained = False
        self._training_windows: list[np.ndarray] = []

    def add_training_window(self, features: np.ndarray):
        """Collect normal traffic for initial model fitting."""
        self._training_windows.append(features)
        if len(self._training_windows) >= 10:
            self._fit()

    def _fit(self):
        X = np.array(self._training_windows)
        self.model.fit(X)
        self.trained = True

    def predict(self, features: np.ndarray, src_ip: str) -> dict:
        """Returns anomaly score and whether this window is suspicious."""
        if not self.trained:
            return {"anomaly": False, "score": 0.0, "reason": "Collecting baseline"}

        score = self.model.score_samples(features.reshape(1, -1))[0]
        trust = self.device_trust.get(src_ip, 0.5)

        # Higher trust = higher anomaly threshold
        threshold = -0.3 - (trust * 0.15)
        is_anomaly = score < threshold

        # Update trust score
        if not is_anomaly:
            self.device_trust[src_ip] = min(1.0, trust + 0.02)
        else:
            self.device_trust[src_ip] = max(0.0, trust - 0.1)

        return {
            "anomaly": is_anomaly,
            "score": round(float(score), 4),
            "trust": round(self.device_trust[src_ip], 3),
            "threshold": round(threshold, 4),
        }
