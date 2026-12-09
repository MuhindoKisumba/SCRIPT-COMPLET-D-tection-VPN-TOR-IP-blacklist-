############################################################
# VPN / TOR / BLACKLIST DETECTION ENGINE
############################################################

import pandas as pd
import requests
import time

############################################################
# CONFIGURATION
############################################################

class ThreatConfig:

    # APIs gratuites (changer si besoin)
    IP_API = "http://ip-api.com/json/"
    ABUSEIPDB_API = "https://api.abuseipdb.com/api/v2/check"

    ABUSEIPDB_KEY = "YOUR_API_KEY"  #  à remplacer

    VPN_SCORE_THRESHOLD = 0.6

############################################################
# THREAT INTEL
############################################################

class ThreatIntel:

    @staticmethod
    def check_ip(ip):

        result = {
            "ip": ip,
            "country": None,
            "proxy": 0,
            "hosting": 0,
            "tor": 0,
            "abuse_score": 0
        }

        ####################################################
        # 1. IP-API (proxy / hosting)
        ####################################################
        try:
            r = requests.get(ThreatConfig.IP_API + ip, timeout=5).json()

            result["country"] = r.get("country")
            result["proxy"] = int(r.get("proxy", False))
            result["hosting"] = int(r.get("hosting", False))

        except:
            pass

        ####################################################
        # 2. AbuseIPDB (blacklist score)
        ####################################################
        try:
            headers = {
                "Key": ThreatConfig.ABUSEIPDB_KEY,
                "Accept": "application/json"
            }

            params = {
                "ipAddress": ip,
                "maxAgeInDays": 90
            }

            r = requests.get(
                ThreatConfig.ABUSEIPDB_API,
                headers=headers,
                params=params,
                timeout=5
            ).json()

            result["abuse_score"] = r["data"]["abuseConfidenceScore"]

        except:
            pass

        ####################################################
        # 3. TOR CHECK (simple heuristique)
        ####################################################
        if result["hosting"] == 1 and result["proxy"] == 1:
            result["tor"] = 1

        return result

############################################################
# DETECTOR
############################################################

class VPNTorDetector:

    def __init__(self, df):

        self.df = df.copy()

    ########################################################
    # ENRICHMENT
    ########################################################

    def enrich(self):

        records = []

        print("[INFO] Analyse des IP...")

        for ip in self.df["ip_address"]:

            info = ThreatIntel.check_ip(ip)

            records.append(info)

            time.sleep(0.5)  # éviter blocage API

        threat_df = pd.DataFrame(records)

        self.df = pd.concat([self.df, threat_df], axis=1)

    ########################################################
    # SCORING
    ########################################################

    def scoring(self):

        self.df["vpn_risk_score"] = (
            self.df["proxy"] * 0.3 +
            self.df["hosting"] * 0.2 +
            self.df["tor"] * 0.3 +
            (self.df["abuse_score"] / 100) * 0.2
        )

        self.df["vpn_flag"] = (
            self.df["vpn_risk_score"] > ThreatConfig.VPN_SCORE_THRESHOLD
        ).astype(int)

    ########################################################
    # ALERTS
    ########################################################

    def alerts(self):

        alerts = self.df[self.df["vpn_flag"] == 1]

        print(" ALERTES VPN / TOR ")
        print(alerts[[
            "ip_address",
            "country",
            "vpn_risk_score",
            "abuse_score"
        ]])

        return alerts

    ########################################################
    # RUN
    ########################################################

    def run(self):

        self.enrich()
        self.scoring()
        alerts = self.alerts()

        return self.df, alerts

############################################################
# EXEMPLE
############################################################

if __name__ == "__main__":

    data = {
        "user_id": [1,2,3,4],
        "ip_address": ["8.8.8.8", "185.220.101.1", "1.1.1.1", "45.95.147.10"]
    }

    df = pd.DataFrame(data)

    detector = VPNTorDetector(df)
    result, alerts = detector.run()

    result.to_csv("vpn_detection.csv", index=False)
