from datetime import datetime

ALERTS_LOG = "alerts.log"
RESPONSE_LOG = "responses.log"

RULES = {
    "ICMP_PING": ("ALERT-101", "Log alert & monitor source IP"),
    "PORT_SCAN": ("ALERT-102", "Flag source IP for rate-limiting / block review"),
    "HTTP_ADMIN": ("ALERT-103", "Raise high-priority security alert & record request"),
}

def run_nids_check(event_type, src_ip, details):
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    if event_type in RULES:
        alert_id, action = RULES[event_type]
        alert_msg = f"[{now}] [{alert_id}] {event_type} from {src_ip} - {details}"
        resp_msg = f"[{now}] [{alert_id}] RESPONSE -> {action} (Source: {src_ip})"

        with open(ALERTS_LOG, "a", encoding="utf-8") as af:
            af.write(alert_msg + "\n")
        with open(RESPONSE_LOG, "a", encoding="utf-8") as rf:
            rf.write(resp_msg + "\n")

        print(alert_msg)
        print("  ", resp_msg)
    else:
        print(f"[{now}] NORMAL traffic from {src_ip} - {details}")

if __name__ == "__main__":
    print("=== NIDS Traffic Monitor & Response Demo ===\n")
    sample_events = [
        ("ICMP_PING", "192.168.1.15", "Echo request burst detected"),
        ("HTTP_ADMIN", "192.168.1.22", "GET /admin/login attempt"),
        ("PORT_SCAN", "192.168.1.45", "Rapid SYN probes across ports"),
    ]
    for ev, ip, info in sample_events:
        run_nids_check(ev, ip, info)