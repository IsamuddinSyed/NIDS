import json
from datetime import datetime

def raise_alert(message):
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    print(f"[{timestamp}] [ALERT] {message}")
    print("[ALERT]", message)
    log_alert(message)

def log_alert(message):
    with open("logs/alerts.json", "a") as file:
        json.dump({
            "timestamp": datetime.utcnow().isoformat(),
            "alert": message
        }, file)
        file.write("\n")